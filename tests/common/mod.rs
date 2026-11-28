//! 集成测试的共享脚手架。
//!
//! 每个 `tests/*.rs` 都是独立 crate，共享代码只能以模块形式引入：
//! 各测试文件写 `mod common;` 后即可使用本模块导出的上下文、核心实例与队列句柄。
//!
//! 临时库目录统一以 `nrctx_` 开头，进程退出时按前缀回收，避免在 TEMP 下堆积。

#![allow(dead_code)]

use notify_relay_core::api::Core;
use notify_relay_core::quic::QuicTransport;
use notify_relay_core::{CoreContext, SafeContext};
use std::os::raw::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

static CTX_SEQ: AtomicUsize = AtomicUsize::new(0);
/// 进程内已创建的临时库目录；进程退出时统一清理，避免在 TEMP 下堆积。
static CTX_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// 清理本进程及历史遗留的全部测试临时库目录。
fn prune_temp_dirs() {
    if let Ok(mut dirs) = CTX_DIRS.lock() {
        for dir in dirs.drain(..) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("nrctx_") {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// 注册进程退出清理（只注册一次）。
fn register_cleanup_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        extern "C" fn on_exit() {
            prune_temp_dirs();
        }
        // SAFETY: 回调只做文件删除，不访问其他全局状态
        unsafe { libc::atexit(on_exit) };
    });
}

/// 建立一套临时库上下文。
///
/// 每次调用分配独立的临时目录，测试之间互不共享库文件。
pub fn create_ctx() -> SafeContext {
    create_ctx_with_prefix("nrctx")
}

/// 建立一套临时库上下文，临时目录按给定前缀命名。
pub fn create_ctx_with_prefix(prefix: &str) -> SafeContext {
    create_ctx_configured(prefix, |_| {})
}

/// 把上下文按导出层的裸指针口径交出。
pub fn ctx_ptr(ctx: &SafeContext) -> *mut c_void {
    ctx as *const SafeContext as *mut c_void
}

/// 以既有上下文构造导出层实例，不初始化日志桥与后台线程。
pub fn core_of(ctx: &SafeContext) -> Arc<Core> {
    Core::attach_context(ctx_ptr(ctx) as usize)
}

/// 登记一个发送队列句柄，返回其句柄号。
pub fn make_queue_handle() -> u64 {
    let queue = Box::new(notify_relay_core::sender_queue::SenderQueue::new());
    notify_relay_core::handle::put(Box::into_raw(queue) as *mut c_void)
}

/// 把发送队列句柄写入上下文。
///
/// 依赖队列的导出接口从上下文取句柄；未写入时视为核心未启动。
pub fn install_queue(ctx: &SafeContext, handle: u64) {
    let mut guard = ctx.lock().expect("取上下文锁");
    guard.sender_queue = handle;
}

/// 建立一套带可用发送队列的临时上下文，返回上下文与队列句柄。
pub fn create_ctx_with_queue() -> (SafeContext, u64) {
    let ctx = create_ctx();
    let handle = make_queue_handle();
    install_queue(&ctx, handle);
    (ctx, handle)
}

/// 推送一次超级岛全量状态；返回是否已入队。
pub fn push_superisland(
    ctx: &SafeContext,
    queue_handle: u64,
    uuid: &str,
    full_json: &str,
    is_end: bool,
    is_query: bool,
) -> bool {
    install_queue(ctx, queue_handle);
    core_of(ctx)
        .push_superisland_state(uuid.into(), full_json.into(), is_end, is_query)
        .unwrap_or(false)
}

/// 推送一次媒体全量状态；返回是否已入队。
pub fn push_media(
    ctx: &SafeContext,
    queue_handle: u64,
    uuid: &str,
    full_json: &str,
    is_end: bool,
    is_query: bool,
) -> bool {
    install_queue(ctx, queue_handle);
    core_of(ctx)
        .push_media_state(uuid.into(), full_json.into(), is_end, is_query)
        .unwrap_or(false)
}

/// 登记一台已知设备。
pub fn add_known(ctx: &SafeContext, uuid: &str, ip: &str) {
    let mut guard = ctx.lock().expect("取上下文锁");
    notify_relay_core::discovery::add_known_device(&mut guard, uuid, ip);
}

/// 移除一台已知设备。
pub fn remove_known(ctx: &SafeContext, uuid: &str) {
    let mut guard = ctx.lock().expect("取上下文锁");
    notify_relay_core::discovery::remove_known_device(&mut guard, uuid);
}

/// 读取设备列表。
pub fn device_list(ctx: &SafeContext, authed_ms: i64, unauthed_ms: i64) -> serde_json::Value {
    let mut guard = ctx.lock().expect("取上下文锁");
    let json =
        notify_relay_core::device_registry::device_list_json(&mut guard, authed_ms, unauthed_ms);
    serde_json::from_str(&json).unwrap_or_else(|_| panic!("设备列表应为合法 JSON: {}", json))
}

/// 登记进程退出清理回调；同一回调只登记一次。
///
/// 各测试的临时目录前缀不同，清理逻辑由调用方以 `extern "C" fn` 传入，
/// 去重按回调地址进行，调用方无需各自维护 `Once`。
pub fn register_exit_cleanup_once(cleanup: extern "C" fn()) {
    static REGISTERED: std::sync::OnceLock<Mutex<std::collections::HashSet<usize>>> =
        std::sync::OnceLock::new();
    let registered = REGISTERED.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let mut guard = registered
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.insert(cleanup as usize) {
        // SAFETY: 回调只做文件删除，不访问其他全局状态
        unsafe { libc::atexit(cleanup) };
    }
}
/// 建立一套临时库上下文，交给调用方在包装前配置核心实例。
///
/// 临时目录仍以 `nrctx_` 开头，退出时由本模块统一回收。
pub fn create_ctx_configured(
    prefix: &str,
    configure: impl FnOnce(&mut CoreContext),
) -> SafeContext {
    let n = CTX_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{}_{}_{}", prefix, std::process::id(), n));
    if let Ok(mut dirs) = CTX_DIRS.lock() {
        dirs.push(dir.clone());
    }
    register_cleanup_once();
    let mut ctx = CoreContext::with_db_override(dir.join("rust_core.db"));
    configure(&mut ctx);
    Mutex::new(ctx)
}
// ==================== QUIC 传输对测试 ====================

/// 一对互连的 QUIC 传输：客户端已连上服务端，服务端把入站帧投递到通道。
pub struct QuicPair {
    pub server: QuicTransport,
    pub client: QuicTransport,
    pub frames: std::sync::mpsc::Receiver<(String, Vec<u8>)>,
}

/// 建立一对互连的 QUIC 传输；服务端证书指纹用于客户端校验。
pub fn quic_pair() -> QuicPair {
    use notify_relay_core::crypto::{cert, ecdh};

    let (secret_a, _) = ecdh::generate_keypair();
    let (secret_b, _) = ecdh::generate_keypair();
    let cert_a = cert::derive_cert(&secret_a, "device-a").expect("A 证书");
    let cert_b = cert::derive_cert(&secret_b, "device-b").expect("B 证书");
    let fp_b = cert_b.fingerprint.clone();

    let server = QuicTransport::new().expect("创建服务端");
    let (tx, rx) = std::sync::mpsc::channel::<(String, Vec<u8>)>();
    let port = server
        .start_server(
            0,
            cert_b,
            |_, _| {},
            move |_uuid, header, payload| {
                let _ = tx.send((header, payload));
            },
        )
        .expect("启动服务端");

    let client = QuicTransport::new().expect("创建客户端");
    client.set_local_cert(cert_a);
    client
        .connect("device-b", "127.0.0.1", port, Some(&fp_b))
        .expect("连接");

    QuicPair {
        server,
        client,
        frames: rx,
    }
}
// ==================== ECDH 协商 ====================

/// 一对已完成 ECDH 协商的上下文。
///
/// 上下文必须随实例一起存活：导出层实例只保存上下文地址，不持有所有权。
pub struct NegotiatedPair {
    ctx_a: SafeContext,
    ctx_b: SafeContext,
    /// A 侧导出的对端（peer-b）密钥。
    pub key_a: notify_relay_core::api::types::DeviceKey,
    /// B 侧导出的对端（peer-a）密钥。
    pub key_b: notify_relay_core::api::types::DeviceKey,
}

impl NegotiatedPair {
    /// A 侧的导出层实例。
    pub fn core_a(&self) -> std::sync::Arc<Core> {
        core_of(&self.ctx_a)
    }

    /// B 侧的导出层实例。
    pub fn core_b(&self) -> std::sync::Arc<Core> {
        core_of(&self.ctx_b)
    }

    /// 两端派生的 AES 密钥是否一致。
    pub fn keys_agree(&self) -> bool {
        self.key_a.aes_key_b64 == self.key_b.aes_key_b64
    }
}

/// 建立一对上下文并完成一次完整的 ECDH 协商。
pub fn negotiate_pair() -> NegotiatedPair {
    let ctx_a = create_ctx();
    let ctx_b = create_ctx();
    let a = core_of(&ctx_a);
    let b = core_of(&ctx_b);
    a.ecdh_generate_keypair().unwrap();
    b.ecdh_generate_keypair().unwrap();
    let pub_a = a.ecdh_get_public_key().unwrap().unwrap();
    let pub_b = b.ecdh_get_public_key().unwrap().unwrap();
    assert!(a.ecdh_derive_shared_secret("peer-b".into(), pub_b).unwrap());
    assert!(b.ecdh_derive_shared_secret("peer-a".into(), pub_a).unwrap());
    let key_a = a.export_device_key("peer-b".into()).unwrap().unwrap();
    let key_b = b.export_device_key("peer-a".into()).unwrap().unwrap();
    NegotiatedPair {
        ctx_a,
        ctx_b,
        key_a,
        key_b,
    }
}
