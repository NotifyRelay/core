//! 文件通道：二进制帧、接收端拉取、归档与落盘。
//!
//! 载荷为二进制，不做 Base64；整笔传输复用同一条 QUIC 双向流。
//! 接收端按 FETCH/CHUNK 拉取，天然背压与断点位置。
//! 归档仅在文件数超过 MAX_FILES 时触发，压缩方式为 Stored（不压缩）。

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::quic::{FileWriter, QuicTransport, TransferStream};
use crate::SafeContext;

/// 文件通道的 wire header（header 唯一，操作靠帧内 op 区分）。
pub const WIRE_HEADER: &str = "DATA_FILE";

/// 单次 FETCH 的载荷上限。
pub const CHUNK_SIZE: u32 = 1024 * 1024;

/// 未归档时允许的最大文件数；超出即打包为单一归档。
pub const MAX_FILES: usize = 32;

/// 平台未提供内存预算时的回落值（仅用于推导接收窗口）。
const FALLBACK_TOTAL_MEMORY: u64 = 2 * 1024 * 1024 * 1024;

/// 接收窗口的下限与上限（分块数）：窗口决定同时在途的 FETCH 数量。
const MIN_WINDOW_CHUNKS: u64 = 2;
const MAX_WINDOW_CHUNKS: u64 = 8;

/// 内存预算换算成接收窗口分块数的分母（预算 / 该值 = 分块数）。
const WINDOW_BUDGET_DIVISOR: u64 = 256 * 1024 * 1024;

/// 进度事件的最小间隔；更密的进度只增加回调与界面开销。
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// 单帧等待上限。
const FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// 同一分块的最大重发次数。
const MAX_FETCH_RETRY: u32 = 3;

/// 帧操作码。
pub mod op {
    pub const OFFER: u8 = 1;
    pub const ACCEPT: u8 = 2;
    pub const FETCH: u8 = 3;
    pub const CHUNK: u8 = 4;
    pub const COMPLETE: u8 = 5;
    pub const CANCEL: u8 = 6;
}

/// 失败原因码（与平台侧的展示文案分离）。
pub mod reason {
    pub const NO_DOWNLOAD_DIR: u8 = 1;
    pub const WRITE_FAILED: u8 = 3;
    pub const PEER_OFFLINE: u8 = 4;
    pub const TIMEOUT: u8 = 5;
    pub const CANCELED: u8 = 6;
    pub const BAD_CHUNK: u8 = 7;
    pub const ARCHIVE_FAILED: u8 = 8;
    pub const INTERNAL: u8 = 9;
    pub const NO_SPACE: u8 = 10;

    pub fn code(value: u8) -> &'static str {
        match value {
            NO_DOWNLOAD_DIR => "no_download_dir",
            WRITE_FAILED => "write_failed",
            PEER_OFFLINE => "peer_offline",
            TIMEOUT => "timeout",
            CANCELED => "canceled",
            BAD_CHUNK => "bad_chunk",
            ARCHIVE_FAILED => "archive_failed",
            NO_SPACE => "no_space",
            _ => "internal",
        }
    }
}

/// 文件元数据。
#[derive(Debug, Clone)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub mime: String,
}

/// 平台传入的待发送文件。
#[derive(Debug, Clone)]
struct SendFile {
    meta: FileMeta,
    path: PathBuf,
}

/// 接收侧的一个文件。
struct RecvFile {
    meta: FileMeta,
    part: PathBuf,
    final_path: PathBuf,
    /// 已落盘的区间（按起点升序、互不重叠）；乱序到达的分块只改变区间，不改变落盘顺序。
    covered: Vec<(u64, u64)>,
    /// 从文件开头连续落盘的字节数（进度口径）。
    done: u64,
    /// 拉取期间持有，提交或清理前置 None：Windows 不允许改名或删除仍打开的句柄。
    file: Option<File>,
}

/// 出站传输（本机发送）。
struct Outbound {
    xid: u32,
    peer: String,
    kind: String,
    archive: bool,
    files: Vec<SendFile>,
    total: u64,
    canceled: AtomicBool,
    temp_archive: Option<PathBuf>,
    /// 按 file_index 缓存读句柄：同一文件的分块连续到达时不重复 open。
    readers: Mutex<HashMap<u16, File>>,
}

/// 入站传输（本机接收）。
struct Inbound {
    xid: u32,
    peer: String,
    kind: String,
    archive: bool,
    files: Mutex<Vec<RecvFile>>,
    total: u64,
    tx: Mutex<Option<mpsc::Sender<ChunkMsg>>>,
    canceled: AtomicBool,
    /// 接收窗口字节数：同时在途的 FETCH 请求总量上限。
    window: u64,
}

/// 投递给拉取线程的分块。
struct ChunkMsg {
    file_index: u16,
    position: u64,
    data: Vec<u8>,
}

/// 文件通道状态；线程通过 Arc 共享，不参与上下文锁。
pub struct FileTransferState {
    inner: Arc<Inner>,
}

/// 事件上报句柄：持有上下文地址，在锁外读取回调并发往平台。
#[derive(Clone)]
pub struct FileChannelHandle {
    ctx_ptr: usize,
}

impl FileChannelHandle {
    pub fn new(ctx_ptr: usize) -> Self {
        Self { ctx_ptr }
    }

    fn emit(&self, peer: &str, event: &str, data: &str) {
        fire_event(self.ctx_ptr, peer, event, data);
    }
}

pub(crate) struct Inner {
    download_dir: Mutex<String>,
    cache_dir: Mutex<String>,
    total_memory: AtomicU64,
    outbound: Mutex<HashMap<u32, Arc<Outbound>>>,
    inbound: Mutex<HashMap<u32, Arc<Inbound>>>,
    next_xid: AtomicU32,
}

impl FileTransferState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                download_dir: Mutex::new(String::new()),
                cache_dir: Mutex::new(String::new()),
                total_memory: AtomicU64::new(0),
                outbound: Mutex::new(HashMap::new()),
                inbound: Mutex::new(HashMap::new()),
                next_xid: AtomicU32::new(1),
            }),
        }
    }

    pub(crate) fn inner(&self) -> Arc<Inner> {
        self.inner.clone()
    }
}

impl Default for FileTransferState {
    fn default() -> Self {
        Self::new()
    }
}
// ==================== 初始化 ====================

/// 由 start_core 调用：记录目录与内存预算，清理上次进程遗留的半成品。
pub fn init(state: &FileTransferState, download_dir: &str, cache_dir: &str, total_memory: u64) {
    let inner = state.inner();
    if let Ok(mut guard) = inner.download_dir.lock() {
        *guard = download_dir.to_string();
    }
    if let Ok(mut guard) = inner.cache_dir.lock() {
        *guard = cache_dir.to_string();
    }
    let budget = if total_memory == 0 {
        FALLBACK_TOTAL_MEMORY
    } else {
        total_memory
    };
    inner.total_memory.store(budget, Ordering::Relaxed);

    if !download_dir.is_empty() {
        let dir = Path::new(download_dir);
        if let Err(e) = fs::create_dir_all(dir) {
            log::warn!("文件通道: 创建下载目录失败 {}: {}", download_dir, e);
        }
        remove_stale_files(dir, 0);
    }
    if !cache_dir.is_empty() {
        let dir = Path::new(cache_dir);
        if let Err(e) = fs::create_dir_all(dir) {
            log::warn!("文件通道: 创建缓存目录失败 {}: {}", cache_dir, e);
        }
        remove_stale_files(dir, 0);
    }
    log::info!(
        "文件通道已就绪: download={}, cache={}, memory={}",
        download_dir,
        cache_dir,
        budget
    );
}

/// 删除目录下的 .part 与临时归档（深度受限，避免扫全盘）。
fn remove_stale_files(dir: &Path, depth: u32) {
    if depth > 1 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if is_dir {
            remove_stale_files(&path, depth + 1);
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".part") || (name.starts_with("NotifyRelay_") && name.ends_with(".zip")) {
            let _ = fs::remove_file(&path);
        }
    }
}
// ==================== 帧编解码 ====================

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    let end = *pos + 2;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = *pos + 4;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = *pos + 8;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(slice);
    Some(u64::from_le_bytes(bytes))
}

pub fn encode_offer(meta_json: &str) -> Vec<u8> {
    let bytes = meta_json.as_bytes();
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(op::OFFER);
    put_u32(&mut out, bytes.len() as u32);
    out.extend_from_slice(bytes);
    out
}

pub fn encode_accept(accepted: bool, reason_code: u8) -> Vec<u8> {
    vec![op::ACCEPT, u8::from(accepted), reason_code]
}

pub fn encode_fetch(file_index: u16, position: u64, length: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(15);
    out.push(op::FETCH);
    put_u16(&mut out, file_index);
    put_u64(&mut out, position);
    put_u32(&mut out, length);
    out
}

pub fn encode_chunk(file_index: u16, position: u64, data: &[u8], eof: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.push(op::CHUNK);
    put_u16(&mut out, file_index);
    put_u64(&mut out, position);
    put_u32(&mut out, data.len() as u32);
    out.extend_from_slice(data);
    out.push(u8::from(eof));
    out
}

pub fn encode_complete() -> Vec<u8> {
    vec![op::COMPLETE]
}

pub fn encode_cancel(reason_code: u8) -> Vec<u8> {
    vec![op::CANCEL, reason_code]
}

// ==================== 文件名处理 ====================

/// 跨平台会出问题的字符替换为下划线：Windows 保留字符与控制字符。
pub fn sanitize_name(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_string();
    let mut cleaned: String = base
        .chars()
        .map(|c| {
            let reserved = matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*');
            if reserved || (c as u32) < 0x20 {
                '_'
            } else {
                c
            }
        })
        .collect();
    while cleaned.ends_with('.') || cleaned.ends_with(' ') {
        cleaned.pop();
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        cleaned = format!("file_{}", now_ms());
    }
    cleaned
}

/// 目标目录下不重名的路径：同名加 " (n)" 后缀。
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let candidate = dir.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let path = Path::new(name);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| name.to_string());
    let ext = path.extension().map(|e| e.to_string_lossy().to_string());
    for index in 1..u32::MAX {
        let name = match ext.as_deref() {
            Some(ext) => format!("{stem} ({index}).{ext}"),
            None => format!("{stem} ({index})"),
        };
        let candidate = dir.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!("{stem}_{}", now_ms()))
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
// ==================== 预算与空间 ====================

/// 接收窗口字节数：内存预算的 1/256，钳制在 2–8 个分块。
///
/// 窗口只决定同时在途的分块数；文件大小与窗口无关（分块流式落盘）。
fn window_bytes(total_memory: u64) -> u64 {
    let chunks = (total_memory / WINDOW_BUDGET_DIVISOR).clamp(MIN_WINDOW_CHUNKS, MAX_WINDOW_CHUNKS);
    chunks * u64::from(CHUNK_SIZE)
}

/// 目录所在文件系统的可用字节数；平台无法取得时返回 None（调用方不做预检）。
fn free_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let path = CString::new(dir.as_os_str().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return None;
        }
        return Some(stat.f_bavail as u64 * stat.f_frsize as u64);
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetDiskFreeSpaceExW(
                directory_name: *const u16,
                free_bytes_available: *mut u64,
                total_number_of_bytes: *mut u64,
                total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }

        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut available: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &mut available, &mut total, &mut total_free)
        };
        return (ok != 0).then_some(available);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        None
    }
}
// ==================== 出站 ====================

/// 平台请求发送一批文件。
///
/// files_json 为数组，每项含 name / path / size / mime。
/// 返回 {"ok":bool,"xid":u32,"transferId":..,"errorCode":..,"message":..}。
fn offer(
    inner: &Arc<Inner>,
    handle: &FileChannelHandle,
    transport: &Arc<QuicTransport>,
    target: &str,
    kind: &str,
    files_json: &str,
) -> String {
    let mut files: Vec<SendFile> = match parse_files(files_json) {
        Ok(files) => files,
        Err(message) => return failed_reply("", "internal", &message),
    };
    if files.is_empty() {
        return failed_reply("", "internal", "文件清单为空");
    }
    for file in files.iter_mut() {
        if !file.path.is_file() {
            return failed_reply(
                "",
                "internal",
                &format!("文件不存在: {}", file.path.display()),
            );
        }
        // 平台给出的长度可能缺失或过期：以实际文件长度为准，避免分块越界或整笔传 0 字节
        if let Ok(meta) = fs::metadata(&file.path) {
            file.meta.size = meta.len();
        }
    }

    // 超过 32 个文件时打成单一归档（Stored，不压缩）
    let mut archive = false;
    let mut temp_archive: Option<PathBuf> = None;
    if files.len() > MAX_FILES {
        match build_archive(inner, &files) {
            Ok((path, size)) => {
                let name = format!("NotifyRelay_{}.zip", now_ms());
                files = vec![SendFile {
                    meta: FileMeta {
                        name,
                        size,
                        mime: "application/zip".to_string(),
                    },
                    path: path.clone(),
                }];
                archive = true;
                temp_archive = Some(path);
            }
            Err(code) => {
                let message = if code == "no_space" {
                    "缓存目录空间不足"
                } else {
                    "归档失败"
                };
                return failed_reply("", code, message);
            }
        }
    }

    let total: u64 = files.iter().map(|f| f.meta.size).sum();

    let xid = inner.next_xid.fetch_add(1, Ordering::Relaxed);
    let transfer_id = format!("{}-{}", xid, now_ms());
    let outbound = Arc::new(Outbound {
        xid,
        peer: target.to_string(),
        kind: kind.to_string(),
        archive,
        files: files.clone(),
        total,
        canceled: AtomicBool::new(false),
        temp_archive,
        readers: Mutex::new(HashMap::new()),
    });

    let stream = match transport.open_transfer_stream(target) {
        Ok(stream) => stream,
        Err(e) => {
            if let Some(path) = outbound.temp_archive.as_ref() {
                let _ = fs::remove_file(path);
            }
            return failed_reply("", "peer_offline", &format!("无法建立传输流: {e}"));
        }
    };

    let meta_json = build_meta_json(&outbound);
    if let Err(e) = stream.write_frame(WIRE_HEADER, &encode_offer(&meta_json)) {
        if let Some(path) = outbound.temp_archive.as_ref() {
            let _ = fs::remove_file(path);
        }
        return failed_reply("", "peer_offline", &format!("发送 OFFER 失败: {e}"));
    }

    if let Ok(mut map) = inner.outbound.lock() {
        map.insert(xid, outbound.clone());
    }

    // 等待对端 ACCEPT：接收端同意后才开始回 CHUNK
    let accept = match stream.read_frame(FRAME_TIMEOUT) {
        Ok(Some((_, payload))) => payload,
        Ok(None) => {
            log::warn!("文件通道: 等待接收确认时对端关闭流 peer={target} xid={xid}");
            cleanup_outbound(inner, xid);
            return failed_reply(&transfer_id, "timeout", "等待接收确认时对端关闭流");
        }
        Err(e) => {
            log::warn!("文件通道: 等待接收确认失败 peer={target} xid={xid}: {e}");
            cleanup_outbound(inner, xid);
            return failed_reply(&transfer_id, "peer_offline", "等待接收确认失败");
        }
    };
    let accepted = accept.first() == Some(&op::ACCEPT) && accept.get(1) == Some(&1);
    if !accepted {
        let reason_code = accept.get(2).copied().unwrap_or(reason::INTERNAL);
        log::warn!(
            "文件通道: 对端拒绝接收 peer={target} xid={xid} 首字节={:?} 原因码={reason_code}",
            accept.first()
        );
        cleanup_outbound(inner, xid);
        return failed_reply(&transfer_id, reason::code(reason_code), "对端拒绝接收");
    }
    log::info!("文件通道: 对端已接受 peer={target} xid={xid} total={total}");

    emit(
        handle,
        target,
        "accepted",
        &serde_json::json!({
            "xid": xid,
            "transferId": transfer_id,
            "kind": kind,
            "peer": target,
            "total": total,
            "archive": archive,
            "fileCount": files.len(),
        })
        .to_string(),
    );

    // 服务对端的 FETCH；线程在流上阻塞读帧，不持上下文锁
    let serve_inner = inner.clone();
    let serve_handle = handle.clone();
    let serve_transfer = transfer_id.clone();
    let serve_target = target.to_string();
    let serve_kind = kind.to_string();
    std::thread::Builder::new()
        .name("file-serve".to_string())
        .spawn(move || {
            serve_outbound(
                &serve_inner,
                &stream,
                &serve_handle,
                &serve_transfer,
                &serve_target,
                xid,
                &serve_kind,
                total,
            );
        })
        .ok();

    serde_json::json!({
        "ok": true,
        "xid": xid,
        "transferId": transfer_id,
        "kind": kind,
        "archive": archive,
        "total": total,
    })
    .to_string()
}

fn parse_files(files_json: &str) -> Result<Vec<SendFile>, String> {
    let values: Vec<serde_json::Value> =
        serde_json::from_str(files_json).map_err(|e| format!("文件清单 JSON 无效: {e}"))?;
    Ok(values
        .into_iter()
        .filter_map(|v| {
            let name = v.get("name")?.as_str()?.to_string();
            let path = v.get("path")?.as_str()?.to_string();
            let size = v.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
            let mime = v
                .get("mime")
                .and_then(|m| m.as_str())
                .unwrap_or("application/octet-stream")
                .to_string();
            Some(SendFile {
                meta: FileMeta {
                    name: sanitize_name(&name),
                    size,
                    mime,
                },
                path: PathBuf::from(path),
            })
        })
        .collect())
}
fn serve_outbound(
    inner: &Arc<Inner>,
    stream: &Arc<TransferStream>,
    handle: &FileChannelHandle,
    transfer_id: &str,
    peer: &str,
    xid: u32,
    kind: &str,
    total: u64,
) {
    let mut sent: u64 = 0;
    let mut last_emit = std::time::Instant::now();
    loop {
        let frame = match stream.read_frame(FRAME_TIMEOUT) {
            Ok(Some(frame)) => frame,
            Ok(None) => {
                fail_outbound(
                    inner,
                    handle,
                    transfer_id,
                    peer,
                    xid,
                    kind,
                    "timeout",
                    total,
                );
                break;
            }
            Err(e) => {
                log::warn!("文件通道: 读取对端请求失败: {e}");
                fail_outbound(
                    inner,
                    handle,
                    transfer_id,
                    peer,
                    xid,
                    kind,
                    "peer_offline",
                    total,
                );
                break;
            }
        };
        let (_, payload) = frame;
        let Some(&code) = payload.first() else {
            continue;
        };
        match code {
            op::FETCH => {
                let mut pos = 1usize;
                let parsed = (
                    read_u16(&payload, &mut pos),
                    read_u64(&payload, &mut pos),
                    read_u32(&payload, &mut pos),
                );
                let (Some(file_index), Some(position), Some(length)) = parsed else {
                    fail_outbound(
                        inner,
                        handle,
                        transfer_id,
                        peer,
                        xid,
                        kind,
                        "bad_chunk",
                        total,
                    );
                    break;
                };
                let Some(outbound) = lookup_outbound(inner, xid) else {
                    break;
                };
                if outbound.canceled.load(Ordering::Relaxed) {
                    break;
                }
                let Some(file) = outbound.files.get(file_index as usize) else {
                    fail_outbound(
                        inner,
                        handle,
                        transfer_id,
                        peer,
                        xid,
                        kind,
                        "bad_chunk",
                        total,
                    );
                    break;
                };
                let capped = length.min(CHUNK_SIZE);
                let remaining = file.meta.size.saturating_sub(position);
                let want = u64::from(capped).min(remaining);
                let Some(data) = read_chunk_from(&outbound, file_index, position, want as usize)
                else {
                    fail_outbound(
                        inner,
                        handle,
                        transfer_id,
                        peer,
                        xid,
                        kind,
                        "internal",
                        total,
                    );
                    break;
                };
                let eof = position + want >= file.meta.size;
                let chunk = encode_chunk(file_index, position, &data, eof);
                if let Err(e) = stream.write_frame(WIRE_HEADER, &chunk) {
                    log::warn!("文件通道: 发送分块失败: {e}");
                    fail_outbound(
                        inner,
                        handle,
                        transfer_id,
                        peer,
                        xid,
                        kind,
                        "peer_offline",
                        total,
                    );
                    break;
                }
                sent = sent.saturating_add(want);
                if last_emit.elapsed() >= PROGRESS_INTERVAL {
                    last_emit = std::time::Instant::now();
                    emit(
                        handle,
                        peer,
                        "progress",
                        &serde_json::json!({
                            "xid": xid,
                            "transferId": transfer_id,
                            "kind": outbound.kind,
                            "peer": peer,
                            "fileName": file.meta.name,
                            "fileIndex": file_index,
                            "done": sent.min(total),
                            "total": total,
                        })
                        .to_string(),
                    );
                }
            }
            op::COMPLETE => {
                stream.finish();
                emit(
                    handle,
                    peer,
                    "completed",
                    &serde_json::json!({
                        "xid": xid,
                        "transferId": transfer_id,
                        "kind": kind,
                        "peer": peer,
                        "done": total,
                        "total": total,
                    })
                    .to_string(),
                );
                cleanup_outbound(inner, xid);
                break;
            }
            op::CANCEL => {
                let reason_code = payload.get(1).copied().unwrap_or(reason::CANCELED);
                emit(
                    handle,
                    peer,
                    "canceled",
                    &serde_json::json!({
                        "xid": xid,
                        "transferId": transfer_id,
                        "kind": kind,
                        "peer": peer,
                        "errorCode": reason::code(reason_code),
                    })
                    .to_string(),
                );
                stream.reset();
                cleanup_outbound(inner, xid);
                break;
            }
            _ => {}
        }
    }
}

/// 读取一个分块：按 file_index 复用读句柄，避免每块重新 open。
fn read_chunk_from(
    outbound: &Outbound,
    file_index: u16,
    position: u64,
    want: usize,
) -> Option<Vec<u8>> {
    let mut data = vec![0u8; want];
    let mut readers = outbound.readers.lock().ok()?;
    if let std::collections::hash_map::Entry::Vacant(slot) = readers.entry(file_index) {
        let path = outbound.files.get(file_index as usize)?.path.clone();
        slot.insert(File::open(path).ok()?);
    }
    let mut cursor: &File = readers.get(&file_index)?;
    cursor.seek(SeekFrom::Start(position)).ok()?;
    cursor.read_exact(&mut data).ok()?;
    Some(data)
}

fn lookup_outbound(inner: &Arc<Inner>, xid: u32) -> Option<Arc<Outbound>> {
    inner.outbound.lock().ok()?.get(&xid).cloned()
}

fn cleanup_outbound(inner: &Arc<Inner>, xid: u32) {
    let removed = inner
        .outbound
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&xid));
    if let Some(outbound) = removed {
        if let Ok(mut readers) = outbound.readers.lock() {
            readers.clear();
        }
        if let Some(path) = outbound.temp_archive.as_ref() {
            let _ = fs::remove_file(path);
        }
    }
}

fn fail_outbound(
    inner: &Arc<Inner>,
    handle: &FileChannelHandle,
    transfer_id: &str,
    peer: &str,
    xid: u32,
    kind: &str,
    code: &str,
    total: u64,
) {
    emit(
        handle,
        peer,
        "failed",
        &serde_json::json!({
            "xid": xid,
            "transferId": transfer_id,
            "kind": kind,
            "peer": peer,
            "errorCode": code,
            "total": total,
        })
        .to_string(),
    );
    cleanup_outbound(inner, xid);
}

fn build_meta_json(outbound: &Outbound) -> String {
    let files: Vec<serde_json::Value> = outbound
        .files
        .iter()
        .map(|file| {
            serde_json::json!({
                "name": file.meta.name,
                "size": file.meta.size,
                "mime": file.meta.mime,
            })
        })
        .collect();
    serde_json::json!({
        "kind": outbound.kind,
        "archive": outbound.archive,
        "total": outbound.total,
        "files": files,
    })
    .to_string()
}

fn failed_reply(transfer_id: &str, code: &str, message: &str) -> String {
    serde_json::json!({
        "ok": false,
        "transferId": transfer_id,
        "errorCode": code,
        "message": message,
    })
    .to_string()
}

fn build_archive(inner: &Arc<Inner>, files: &[SendFile]) -> Result<(PathBuf, u64), &'static str> {
    let cache = inner
        .cache_dir
        .lock()
        .map(|d| d.clone())
        .unwrap_or_default();
    if cache.is_empty() {
        return Err("archive_failed");
    }
    let dir = PathBuf::from(cache);
    if fs::create_dir_all(&dir).is_err() {
        return Err("archive_failed");
    }
    // 归档要整份落进缓存目录：空间不足在开始写之前判定，避免留下半成品
    let need: u64 = files.iter().map(|f| f.meta.size).sum();
    if free_bytes(&dir).is_some_and(|free| need > free) {
        return Err("no_space");
    }
    let path = dir.join(format!("NotifyRelay_{}.zip", now_ms()));
    let file = File::create(&path).map_err(|_| "archive_failed")?;
    let mut writer = zip::ZipWriter::new(file);
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for item in files {
        if writer.start_file(item.meta.name.clone(), options).is_err() {
            let _ = fs::remove_file(&path);
            return Err("archive_failed");
        }
        let Ok(mut source) = File::open(&item.path) else {
            let _ = fs::remove_file(&path);
            return Err("archive_failed");
        };
        if std::io::copy(&mut source, &mut writer).is_err() {
            let _ = fs::remove_file(&path);
            return Err("archive_failed");
        }
    }
    if writer.finish().is_err() {
        let _ = fs::remove_file(&path);
        return Err("archive_failed");
    }
    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok((path, size))
}
fn emit(handle: &FileChannelHandle, peer: &str, event: &str, data: &str) {
    handle.emit(peer, event, data);
}

// ==================== 入站 ====================

/// 入站帧入口：6 个 op 的唯一分发点。
///
/// 由 `processing::process_header_frame` 在识别 `DATA_FILE` 后直接调用，
/// 不经过 UTF-8 解码与平台报文分发。
pub fn handle_frame(ctx: &SafeContext, peer: &str, payload: &[u8]) -> i32 {
    if peer.is_empty() {
        log::warn!("文件通道: 入站帧无设备身份，丢弃");
        return -1;
    }
    let Some(&code) = payload.first() else {
        return -1;
    };
    match code {
        op::OFFER => handle_offer(ctx, peer, payload),
        op::CHUNK => handle_chunk(ctx, peer, payload),
        op::CANCEL => {
            handle_cancel(ctx, peer);
            0
        }
        _ => {
            log::debug!("文件通道: 忽略 op={}", code);
            0
        }
    }
}

fn handle_offer(ctx: &SafeContext, peer: &str, payload: &[u8]) -> i32 {
    let mut pos = 1usize;
    let Some(meta_len) = read_u32(payload, &mut pos) else {
        return -1;
    };
    let end = pos + meta_len as usize;
    let Some(meta_bytes) = payload.get(pos..end) else {
        return -1;
    };
    let meta: serde_json::Value = match serde_json::from_slice(meta_bytes) {
        Ok(value) => value,
        Err(e) => {
            log::warn!("文件通道: OFFER 元数据解析失败: {e}");
            return -1;
        }
    };
    let kind = meta
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("file")
        .to_string();
    let archive = meta
        .get("archive")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let total = meta.get("total").and_then(|v| v.as_u64()).unwrap_or(0);
    let entries: Vec<FileMeta> = meta
        .get("files")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let name = item.get("name")?.as_str()?;
                    let size = item.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                    let mime = item
                        .get("mime")
                        .and_then(|m| m.as_str())
                        .unwrap_or("application/octet-stream");
                    Some(FileMeta {
                        name: sanitize_name(name),
                        size,
                        mime: mime.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let (download_dir, budget, writer) = {
        let Ok(guard) = ctx.lock() else {
            return -1;
        };
        let inner = guard.file_transfer.inner();
        let download_dir = inner
            .download_dir
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default();
        let budget = inner.total_memory.load(Ordering::Relaxed);
        let writer = guard
            .quic
            .as_ref()
            .and_then(|quic| quic.take_file_writer(peer));
        (download_dir, budget, writer)
    };
    let handle = FileChannelHandle::new(ctx_ptr_of(ctx));

    // 先分配 xid：此后任何拒绝都要带上它，否则平台侧无法把失败落到传输列表
    let xid = ctx
        .lock()
        .map(|g| {
            g.file_transfer
                .inner()
                .next_xid
                .fetch_add(1, Ordering::Relaxed)
        })
        .unwrap_or(0);

    if entries.is_empty() {
        if let Some(writer) = writer.as_ref() {
            let _ = writer.write_frame(WIRE_HEADER, &encode_accept(false, reason::INTERNAL));
        }
        emit(
            &handle,
            peer,
            "failed",
            &serde_json::json!({
                "xid": xid,
                "kind": kind,
                "peer": peer,
                "errorCode": "internal",
            })
            .to_string(),
        );
        return -1;
    }
    if download_dir.is_empty() {
        if let Some(writer) = writer.as_ref() {
            let _ = writer.write_frame(WIRE_HEADER, &encode_accept(false, reason::NO_DOWNLOAD_DIR));
        }
        emit(
            &handle,
            peer,
            "failed",
            &serde_json::json!({
                "xid": xid,
                "kind": kind,
                "peer": peer,
                "errorCode": "no_download_dir",
            })
            .to_string(),
        );
        return -1;
    }
    let Some(writer) = writer else {
        log::warn!("文件通道: 未找到入站流写侧，无法回 ACCEPT");
        emit(
            &handle,
            peer,
            "failed",
            &serde_json::json!({
                "xid": xid,
                "kind": kind,
                "peer": peer,
                "errorCode": "peer_offline",
            })
            .to_string(),
        );
        return -1;
    };

    let dir = PathBuf::from(&download_dir);
    if fs::create_dir_all(&dir).is_err() {
        let _ = writer.write_frame(WIRE_HEADER, &encode_accept(false, reason::WRITE_FAILED));
        emit(
            &handle,
            peer,
            "failed",
            &serde_json::json!({
                "xid": xid,
                "kind": kind,
                "peer": peer,
                "errorCode": "write_failed",
            })
            .to_string(),
        );
        return -1;
    }
    // 落盘容量决定能否接手：内存与文件大小无关（分块流式落盘），空间不足必须在写之前拒绝
    let need = entries
        .iter()
        .map(|entry| entry.size)
        .sum::<u64>()
        .max(total);
    if free_bytes(&dir).is_some_and(|free| need > free) {
        let _ = writer.write_frame(WIRE_HEADER, &encode_accept(false, reason::NO_SPACE));
        emit(
            &handle,
            peer,
            "failed",
            &serde_json::json!({
                "xid": xid,
                "kind": kind,
                "peer": peer,
                "errorCode": "no_space",
            })
            .to_string(),
        );
        return -1;
    }

    let mut files: Vec<RecvFile> = entries
        .into_iter()
        .map(|entry| {
            let final_path = unique_path(&dir, &entry.name);
            let part = final_path.with_extension(format!(
                "{}.part",
                final_path
                    .extension()
                    .map(|e| e.to_string_lossy().to_string())
                    .unwrap_or_else(|| "tmp".to_string())
            ));
            RecvFile {
                meta: entry,
                part,
                final_path,
                covered: Vec::new(),
                done: 0,
                file: None,
            }
        })
        .collect();
    let mut created = true;
    for file in files.iter_mut() {
        match File::create(&file.part) {
            Ok(handle) => file.file = Some(handle),
            Err(_) => {
                created = false;
                break;
            }
        }
    }
    if !created {
        for file in files.iter_mut() {
            file.file = None;
            let _ = fs::remove_file(&file.part);
        }
        let _ = writer.write_frame(WIRE_HEADER, &encode_accept(false, reason::WRITE_FAILED));
        emit(
            &handle,
            peer,
            "failed",
            &serde_json::json!({
                "xid": xid,
                "kind": kind,
                "peer": peer,
                "errorCode": "write_failed",
            })
            .to_string(),
        );
        return -1;
    }

    let inbound = Arc::new(Inbound {
        xid,
        peer: peer.to_string(),
        kind: kind.clone(),
        archive,
        total,
        files: Mutex::new(files),
        tx: Mutex::new(None),
        canceled: AtomicBool::new(false),
        window: window_bytes(budget),
    });
    {
        let Ok(guard) = ctx.lock() else {
            return -1;
        };
        if let Ok(mut map) = guard.file_transfer.inner().inbound.lock() {
            map.insert(xid, inbound.clone());
        }
    }
    if writer
        .write_frame(WIRE_HEADER, &encode_accept(true, 0))
        .is_err()
    {
        cleanup_inbound(ctx, xid);
        return -1;
    }
    emit(
        &handle,
        peer,
        "offer_received",
        &serde_json::json!({
            "xid": xid,
            "kind": kind,
            "peer": peer,
            "total": total,
            "archive": archive,
        })
        .to_string(),
    );

    // 拉取线程：按窗口持续请求，落盘与请求互不等待
    let pull_ctx = ctx_ptr_of(ctx);
    let pull_inbound = inbound.clone();
    let pull_handle = handle.clone();
    std::thread::Builder::new()
        .name("file-pull".to_string())
        .spawn(move || {
            run_pull(pull_ctx, pull_inbound, writer, pull_handle);
        })
        .ok();
    0
}
fn handle_chunk(ctx: &SafeContext, peer: &str, payload: &[u8]) -> i32 {
    let mut pos = 1usize;
    let parsed = (
        read_u16(payload, &mut pos),
        read_u64(payload, &mut pos),
        read_u32(payload, &mut pos),
    );
    let (Some(file_index), Some(position), Some(data_len)) = parsed else {
        return -1;
    };
    let data_end = pos + data_len as usize;
    let Some(data) = payload.get(pos..data_end) else {
        return -1;
    };
    let eof_flag = payload.get(data_end).copied().unwrap_or(0) == 1;
    if eof_flag && data.is_empty() {
        return -1;
    }

    let Ok(guard) = ctx.lock() else {
        return -1;
    };
    let inner = guard.file_transfer.inner();
    drop(guard);
    let inbound = inner
        .inbound
        .lock()
        .ok()
        .and_then(|map| map.values().find(|i| i.peer == peer).cloned());
    let Some(inbound) = inbound else {
        log::debug!("文件通道: 收到无登记的分块 peer={}", peer);
        return -1;
    };
    if inbound.canceled.load(Ordering::Relaxed) {
        return 0;
    }
    let sender = inbound.tx.lock().ok().and_then(|tx| tx.clone());
    let Some(sender) = sender else {
        log::debug!("文件通道: 拉取线程尚未就绪，丢弃分块");
        return 0;
    };
    let _ = sender.send(ChunkMsg {
        file_index,
        position,
        data: data.to_vec(),
    });
    0
}

fn handle_cancel(ctx: &SafeContext, peer: &str) {
    let Ok(guard) = ctx.lock() else {
        return;
    };
    let inner = guard.file_transfer.inner();
    drop(guard);
    let inbound = inner
        .inbound
        .lock()
        .ok()
        .and_then(|map| map.values().find(|i| i.peer == peer).cloned());
    if let Some(inbound) = inbound {
        inbound.canceled.store(true, Ordering::Relaxed);
        if let Ok(mut tx) = inbound.tx.lock() {
            *tx = None;
        }
    }
}

fn run_pull(ctx_ptr: usize, inbound: Arc<Inbound>, writer: FileWriter, handle: FileChannelHandle) {
    let (tx, rx) = mpsc::channel::<ChunkMsg>();
    if let Ok(mut slot) = inbound.tx.lock() {
        *slot = Some(tx);
    }
    let total_files = inbound.files.lock().map(|f| f.len()).unwrap_or(0);
    let window = inbound.window.max(u64::from(CHUNK_SIZE));
    let mut last_emit = std::time::Instant::now();
    for index in 0..total_files {
        if inbound.canceled.load(Ordering::Relaxed) {
            break;
        }
        let (size, name) = {
            let Ok(files) = inbound.files.lock() else {
                return;
            };
            let Some(file) = files.get(index) else {
                return;
            };
            (file.meta.size, file.meta.name.clone())
        };
        let mut next_position = 0u64;
        let mut done = 0u64;
        // 先填满窗口：等待与落盘同一包时，后续请求已在途，链路不空转
        while next_position < size && next_position - done < window {
            if !send_fetch(&writer, index as u16, &mut next_position, size) {
                finish_inbound(ctx_ptr, &inbound, &handle, "peer_offline", None);
                return;
            }
        }
        while done < size {
            let Some(chunk) = wait_chunk(&inbound, &rx) else {
                finish_inbound(ctx_ptr, &inbound, &handle, "timeout", None);
                return;
            };
            if chunk.file_index as usize != index {
                log::warn!(
                    "文件通道: 忽略不属于当前文件的分块 {} != {}",
                    chunk.file_index,
                    index
                );
                continue;
            }
            let Some(written) = write_chunk(&inbound, &chunk) else {
                finish_inbound(ctx_ptr, &inbound, &handle, "write_failed", None);
                return;
            };
            done = written;
            while next_position < size && next_position.saturating_sub(done) < window {
                if !send_fetch(&writer, index as u16, &mut next_position, size) {
                    finish_inbound(ctx_ptr, &inbound, &handle, "peer_offline", None);
                    return;
                }
            }
            if inbound.canceled.load(Ordering::Relaxed) {
                return;
            }
            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                last_emit = std::time::Instant::now();
                let (done_total, total) = progress_of(&inbound);
                emit(
                    &handle,
                    &inbound.peer,
                    "progress",
                    &serde_json::json!({
                        "xid": inbound.xid,
                        "kind": inbound.kind,
                        "peer": inbound.peer,
                        "fileName": name,
                        "fileIndex": index,
                        "done": done_total,
                        "total": total,
                    })
                    .to_string(),
                );
            }
        }
    }
    let _ = writer.write_frame(WIRE_HEADER, &encode_complete());
    writer.finish();
    let final_path = commit_files(&inbound);
    finish_inbound(ctx_ptr, &inbound, &handle, "", final_path);
}

/// 请求下一包；返回 false 表示流已不可写。
fn send_fetch(writer: &FileWriter, index: u16, next_position: &mut u64, size: u64) -> bool {
    let length = (size - *next_position).min(u64::from(CHUNK_SIZE)) as u32;
    let request = encode_fetch(index, *next_position, length);
    if writer.write_frame(WIRE_HEADER, &request).is_err() {
        return false;
    }
    *next_position += u64::from(length);
    true
}

fn wait_chunk(inbound: &Arc<Inbound>, rx: &Receiver<ChunkMsg>) -> Option<ChunkMsg> {
    for attempt in 0..MAX_FETCH_RETRY {
        match rx.recv_timeout(FRAME_TIMEOUT) {
            Ok(chunk) => return Some(chunk),
            Err(RecvTimeoutError::Timeout) => {
                log::warn!("文件通道: 等待分块超时，第 {} 次", attempt + 1);
                if inbound.canceled.load(Ordering::Relaxed) {
                    return None;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return None,
        }
    }
    None
}

/// 落盘一个分块，返回该文件从头连续落盘到的字节数。
///
/// 多包在途时帧的分派顺序不保证与请求顺序一致，故按位置写入并只把区间合并进度；
/// 读句柄在接手时已打开，按位置 seek 复用。
fn write_chunk(inbound: &Arc<Inbound>, chunk: &ChunkMsg) -> Option<u64> {
    let mut files = inbound.files.lock().ok()?;
    let file = files.get_mut(chunk.file_index as usize)?;
    let handle = file.file.as_ref()?;
    let start = chunk.position;
    let end = start.checked_add(chunk.data.len() as u64)?;
    if end > file.meta.size {
        log::warn!(
            "文件通道: 分块越界 {} + {} > {}",
            start,
            chunk.data.len(),
            file.meta.size
        );
        return None;
    }
    if !chunk.data.is_empty() {
        let mut cursor: &File = handle;
        cursor.seek(SeekFrom::Start(start)).ok()?;
        cursor.write_all(&chunk.data).ok()?;
        file.done = merge_covered(&mut file.covered, start, end);
    }
    Some(file.done)
}

/// 记录已落盘区间并返回从 0 连续到达的末尾。
fn merge_covered(covered: &mut Vec<(u64, u64)>, start: u64, end: u64) -> u64 {
    covered.push((start, end));
    covered.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(covered.len());
    for &(start, end) in covered.iter() {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    *covered = merged;
    covered
        .first()
        .filter(|range| range.0 == 0)
        .map(|range| range.1)
        .unwrap_or(0)
}

fn progress_of(inbound: &Arc<Inbound>) -> (u64, u64) {
    let done = inbound
        .files
        .lock()
        .map(|files| files.iter().map(|f| f.done).sum())
        .unwrap_or(0);
    (done, inbound.total)
}

fn commit_files(inbound: &Arc<Inbound>) -> Option<String> {
    let Ok(mut files) = inbound.files.lock() else {
        return None;
    };
    let mut last = None;
    for file in files.iter_mut() {
        // 句柄必须先释放：Windows 不允许改名或删除仍打开的文件
        file.file = None;
        if fs::rename(&file.part, &file.final_path).is_ok() {
            last = Some(file.final_path.to_string_lossy().to_string());
        } else {
            let _ = fs::remove_file(&file.part);
        }
    }
    last
}

fn finish_inbound(
    ctx_ptr: usize,
    inbound: &Arc<Inbound>,
    handle: &FileChannelHandle,
    error_code: &str,
    path: Option<String>,
) {
    if !error_code.is_empty() {
        if let Ok(mut files) = inbound.files.lock() {
            for file in files.iter_mut() {
                file.file = None;
                let _ = fs::remove_file(&file.part);
            }
        }
        emit(
            handle,
            &inbound.peer,
            "failed",
            &serde_json::json!({
                "xid": inbound.xid,
                "kind": inbound.kind,
                "peer": inbound.peer,
                "errorCode": error_code,
            })
            .to_string(),
        );
    } else {
        emit(
            handle,
            &inbound.peer,
            "completed",
            &serde_json::json!({
                "xid": inbound.xid,
                "kind": inbound.kind,
                "peer": inbound.peer,
                "total": inbound.total,
                "path": path,
            })
            .to_string(),
        );
    }
    if let Ok(mut tx) = inbound.tx.lock() {
        *tx = None;
    }
    if let Some(inner) = state_of(ctx_ptr) {
        if let Ok(mut map) = inner.inbound.lock() {
            map.remove(&inbound.xid);
        }
    }
}

fn cleanup_inbound(ctx: &SafeContext, xid: u32) {
    let inner = {
        let Ok(guard) = ctx.lock() else {
            return;
        };
        guard.file_transfer.inner()
    };
    cleanup_inbound_by_inner(&inner, xid);
}

fn state_of(ctx_ptr: usize) -> Option<Arc<Inner>> {
    if ctx_ptr == 0 {
        return None;
    }
    let ctx = unsafe { &*(ctx_ptr as *const SafeContext) };
    ctx.lock().ok().map(|guard| guard.file_transfer.inner())
}

fn ctx_ptr_of(ctx: &SafeContext) -> usize {
    ctx as *const SafeContext as usize
}

/// 事件上报：由上下文指针构造，供入站路径在锁外使用。
pub fn fire_event(ctx_ptr: usize, peer: &str, event: &str, data: &str) {
    if ctx_ptr == 0 {
        return;
    }
    let ctx = unsafe { &*(ctx_ptr as *const SafeContext) };
    let callback = ctx.lock().ok().and_then(|g| g.router.on_file_event.clone());
    if let Some(callback) = callback {
        callback(peer, event, data);
    }
}
// ==================== 对外入口 ====================

/// 发送入口：从上下文取传输层与通道状态。
pub fn send_offer(ctx: &SafeContext, target: &str, kind: &str, files_json: &str) -> String {
    let (inner, transport) = {
        let Ok(guard) = ctx.lock() else {
            return failed_reply("", "internal", "核心上下文不可用");
        };
        (guard.file_transfer.inner(), guard.quic.clone())
    };
    let Some(transport) = transport else {
        return failed_reply("", "peer_offline", "传输层未就绪");
    };
    let handle = FileChannelHandle::new(ctx_ptr_of(ctx));
    offer(&inner, &handle, &transport, target, kind, files_json)
}

/// 取消一笔传输并通知对端。
pub fn cancel(ctx: &SafeContext, xid: u32) -> bool {
    let (inner, transport) = {
        let Ok(guard) = ctx.lock() else {
            return false;
        };
        (guard.file_transfer.inner(), guard.quic.clone())
    };
    let transport = match transport {
        Some(transport) => transport,
        None => return false,
    };
    let outbound = inner
        .outbound
        .lock()
        .ok()
        .and_then(|m| m.get(&xid).cloned());
    if let Some(outbound) = outbound {
        outbound.canceled.store(true, Ordering::Relaxed);
        if let Ok(stream) = transport.open_transfer_stream(&outbound.peer) {
            let _ = stream.write_frame(WIRE_HEADER, &encode_cancel(reason::CANCELED));
            stream.reset();
        }
        cleanup_outbound(&inner, xid);
        return true;
    }
    let inbound = inner.inbound.lock().ok().and_then(|m| m.get(&xid).cloned());
    if let Some(inbound) = inbound {
        inbound.canceled.store(true, Ordering::Relaxed);
        if let Some(writer) = {
            let Ok(guard) = ctx.lock() else {
                return false;
            };
            guard
                .quic
                .as_ref()
                .and_then(|quic| quic.take_file_writer(&inbound.peer))
        } {
            let _ = writer.write_frame(WIRE_HEADER, &encode_cancel(reason::CANCELED));
            writer.finish();
        }
        cleanup_inbound_by_inner(&inner, xid);
        return true;
    }
    false
}

fn cleanup_inbound_by_inner(inner: &Arc<Inner>, xid: u32) {
    if let Ok(mut map) = inner.inbound.lock() {
        if let Some(inbound) = map.remove(&xid) {
            if let Ok(mut files) = inbound.files.lock() {
                for file in files.iter_mut() {
                    file.file = None;
                    let _ = fs::remove_file(&file.part);
                }
            }
        }
    }
}

/// 进行中传输快照（供平台冷启动对账与页面展示）。
pub fn snapshot(ctx: &SafeContext) -> String {
    let Ok(guard) = ctx.lock() else {
        return "[]".to_string();
    };
    let inner = guard.file_transfer.inner();
    drop(guard);
    let mut items: Vec<serde_json::Value> = Vec::new();
    if let Ok(outbound) = inner.outbound.lock() {
        for transfer in outbound.values() {
            items.push(serde_json::json!({
                "xid": transfer.xid,
                "direction": "out",
                "peer": transfer.peer,
                "kind": transfer.kind,
                "total": transfer.total,
                "archive": transfer.archive,
            }));
        }
    }
    if let Ok(inbound) = inner.inbound.lock() {
        for transfer in inbound.values() {
            let (done, total) = progress_of(transfer);
            items.push(serde_json::json!({
                "xid": transfer.xid,
                "direction": "in",
                "peer": transfer.peer,
                "kind": transfer.kind,
                "done": done,
                "total": total,
                "archive": transfer.archive,
            }));
        }
    }
    serde_json::Value::Array(items).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_removes_reserved_and_trailing() {
        assert_eq!(sanitize_name("a/b:c*d?.txt"), "b_c_d_.txt");
        assert_eq!(sanitize_name("name. "), "name");
        assert_eq!(sanitize_name(".."), sanitize_name(".."));
    }

    #[test]
    fn sanitize_strips_control_chars() {
        assert_eq!(sanitize_name("a\u{1}b.txt"), "a_b.txt");
    }

    #[test]
    fn chunk_roundtrip() {
        let data = b"hello".to_vec();
        let frame = encode_chunk(3, 7, &data, true);
        let mut pos = 1usize;
        let index = read_u16(&frame, &mut pos).unwrap();
        let position = read_u64(&frame, &mut pos).unwrap();
        let len = read_u32(&frame, &mut pos).unwrap();
        assert_eq!(index, 3);
        assert_eq!(position, 7);
        assert_eq!(len, 5);
        assert_eq!(&frame[pos..pos + 5], &data[..]);
        assert_eq!(frame[pos + 5], 1);
    }

    #[test]
    fn fetch_roundtrip() {
        let frame = encode_fetch(2, 1024, 512);
        let mut pos = 1usize;
        assert_eq!(read_u16(&frame, &mut pos).unwrap(), 2);
        assert_eq!(read_u64(&frame, &mut pos).unwrap(), 1024);
        assert_eq!(read_u32(&frame, &mut pos).unwrap(), 512);
    }

    #[test]
    fn window_scales_with_budget_within_bounds() {
        let chunk = u64::from(CHUNK_SIZE);
        assert_eq!(window_bytes(0), MIN_WINDOW_CHUNKS * chunk);
        assert_eq!(window_bytes(512 * 1024 * 1024), MIN_WINDOW_CHUNKS * chunk);
        assert_eq!(window_bytes(1024 * 1024 * 1024), 4 * chunk);
        assert_eq!(
            window_bytes(2 * 1024 * 1024 * 1024),
            MAX_WINDOW_CHUNKS * chunk
        );
        assert_eq!(
            window_bytes(64 * 1024 * 1024 * 1024),
            MAX_WINDOW_CHUNKS * chunk
        );
    }

    #[test]
    fn covered_reports_contiguous_prefix_only() {
        let mut covered: Vec<(u64, u64)> = Vec::new();
        assert_eq!(merge_covered(&mut covered, 1, 2), 0);
        assert_eq!(merge_covered(&mut covered, 3, 4), 0);
        assert_eq!(merge_covered(&mut covered, 0, 1), 2);
        assert_eq!(merge_covered(&mut covered, 2, 3), 4);
        assert_eq!(covered, vec![(0, 4)]);
    }

    #[test]
    fn covered_merges_duplicate_ranges() {
        let mut covered: Vec<(u64, u64)> = Vec::new();
        assert_eq!(merge_covered(&mut covered, 0, 2), 2);
        assert_eq!(merge_covered(&mut covered, 0, 2), 2);
        assert_eq!(merge_covered(&mut covered, 1, 3), 3);
        assert_eq!(covered, vec![(0, 3)]);
    }

    #[test]
    fn reader_handle_is_reused_across_positions() {
        let path = std::env::temp_dir().join(format!("notifyrelay_chunk_{}.bin", now_ms()));
        let mut source = vec![0u8; 4096];
        for (index, byte) in source.iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        fs::write(&path, &source).expect("写入临时文件");
        let outbound = Outbound {
            xid: 1,
            peer: "peer".to_string(),
            kind: "file".to_string(),
            archive: false,
            files: vec![SendFile {
                meta: FileMeta {
                    name: "source.bin".to_string(),
                    size: source.len() as u64,
                    mime: "application/octet-stream".to_string(),
                },
                path: path.clone(),
            }],
            total: source.len() as u64,
            canceled: AtomicBool::new(false),
            temp_archive: None,
            readers: Mutex::new(HashMap::new()),
        };
        let head = read_chunk_from(&outbound, 0, 1024, 512).expect("读取首块");
        let tail = read_chunk_from(&outbound, 0, 3584, 512).expect("读取末块");
        assert_eq!(head, source[1024..1536]);
        assert_eq!(tail, source[3584..4096]);
        assert_eq!(outbound.readers.lock().map(|r| r.len()).unwrap_or(0), 1);
        let _ = fs::remove_file(&path);
    }
}
