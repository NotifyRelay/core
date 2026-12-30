#![allow(clippy::missing_safety_doc)]

pub mod api;
mod app_sync;
mod clipboard;
pub mod crypto;
mod dedup;
pub mod device_registry;
pub mod diff;
pub mod discovery;
pub mod file_transfer;
mod filter;
pub mod handle;
mod heartbeat;
pub mod lifecycle;
mod log_bridge;
pub mod miplay;
mod models;
mod network;
mod notify_forward;
mod pairing_auth;
mod persistence;
mod placeholder_queue;
mod processing;
pub mod protocol;
pub mod quic;
pub mod reconnect;
mod router;
pub mod send;
pub mod sender_queue;
mod service;
mod state_merge;
mod timestamp;
pub mod utils;

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub(crate) const PAIRING_SESSION_TTL: Duration = Duration::from_secs(300);
pub(crate) const MAX_PAIRING_SESSIONS: usize = 128;

pub struct DeviceState {
    pub peer_lt_pub: Option<String>,
}

pub struct CoreContext {
    pub crypto: crypto::CryptoState,
    pub router: router::Router,
    pub heartbeat: heartbeat::HeartbeatState,
    pub discovery: discovery::DiscoveryState,
    pub network: network::NetworkState,
    /// QUIC 传输层（方案 B）：Arc 共享，便于「锁内取句柄、锁外发送」避免持锁做 I/O
    pub quic: Option<std::sync::Arc<quic::QuicTransport>>,
    /// 去重状态：独立锁持有，查重不参与上下文锁竞争
    pub dedup: Arc<Mutex<dedup::DedupState>>,
    pub clipboard: clipboard::ClipboardState,
    /// 文件通道：出站/入站传输登记、下载目录与内存预算
    pub file_transfer: file_transfer::FileTransferState,
    pub app_sync: app_sync::AppSyncState,
    pub filter: filter::FilterState,
    /// 锁屏延迟复刻的占位队列（远端入站登记、本机入队取消）
    pub placeholders: placeholder_queue::PlaceholderQueue,
    /// 设备运行时状态统一注册表
    pub registry: device_registry::DeviceRegistry,
    /// 按对端 uuid 隔离的配对会话：
    /// 并发配对（同时对多个设备发起/响应）时互不覆盖，
    /// ACCEPT 只能命中同一对端的 SPAKE2 会话与 K_s
    pub pairing_sessions: HashMap<String, PairingSession>,
    /// 配对码生成（接收端/初始生成端）
    pub pairing_code: Option<String>,
    /// 配对码过期时间
    pub pairing_code_expiry: Option<Instant>,
    pub broadcast_info: Option<BroadcastInfo>,
    pub broadcast_handle: Option<BroadcastHandle>,
    /// UUID → IP 映射（从 TCP 连接等收集）
    pub device_ips: Mutex<HashMap<String, String>>,
    /// UUID → 该设备 mDNS 通告的全部可用地址（按优先级排序）。
    ///
    /// mDNS 会同时通告 IPv4/IPv6/多网卡地址，其中部分不可达。
    /// 建连时按顺序逐个尝试，任一成功即可——不应只挑一个地址死磕。
    pub device_addrs: Mutex<HashMap<String, Vec<String>>>,
    /// UUID → 已确认不可达的地址集合。
    ///
    /// mDNS 会通告多个地址（含虚拟网卡、跨网段地址），其中部分不可达。
    /// 建连失败后记入此处，后续尝试时排到最后（而非永久拉黑）。
    pub failed_ips: Mutex<HashMap<String, std::collections::HashSet<String>>>,
    /// 建连失败状态：按 uuid 记录当前是否处于失败态，用于首次失败与恢复各记录一次日志。
    pub connect_failed: Mutex<std::collections::HashSet<String>>,
    // 新增字段
    /// 统一心跳调度器句柄（扫描 known_devices 自动启停每设备心跳）
    pub heartbeat_scheduler: u64,
    /// 调度器持有的每设备 HeartbeatHandle（跨轮次持久，由调度线程维护）
    pub heartbeat_scheduler_handles: HashMap<String, heartbeat::HeartbeatHandle>,
    pub offline_detector_handle: u64,
    pub sender_queue: u64,
    pub reconnect_state: u64,
    /// 超级岛 / 媒体 状态合并引擎（diff/merge/ACK/心跳全部在此闭环）
    pub state_merge: state_merge::StateMerge,
    /// 配对成功后延迟应用列表请求互斥标志（防止多次配对时线程堆叠）
    pub applist_delay_pending: Arc<AtomicBool>,
    // ===== 私有持久化（uuid/密钥由 Rust 独自持有）=====
    /// core 私有 SQLite 库（惰性打开）
    pub persistence: Option<persistence::Persistence>,
    /// 已尝试过加载（防重复 open）
    pub persistence_loaded: bool,
    /// 内存状态与库不一致（读取接口前自动落盘）
    pub persistence_dirty: bool,
    /// 持久化已激活（平台端已确认身份来源：get_local_uuid / start_core / 广播）。
    /// 未激活时自动落盘跳过，避免测试等非应用进程在默认路径创建库
    pub persistence_activated: bool,
    /// 本机 UUID（库为准；平台 start_core/广播时同步）
    pub local_uuid: String,
    /// 库内设备行缓存（供 get_device_list 名称/IP 展示）
    pub persisted_devices: std::collections::HashMap<String, persistence::PersistedDevice>,
    /// 待删除设备 UUID（nrc_remove_device 加入，flush_all 事务内执行 DELETE，
    /// 保证 state 更新与行删除原子生效，避免 flush 失败后重启设备"复活"）
    pub pending_device_deletions: Vec<String>,
    /// 持久化库路径覆盖（测试隔离用：每个测试注入独立库文件；生产为 None）
    db_override: Option<std::path::PathBuf>,
}

pub struct PairingContext {
    pub peer_uuid: String,
    pub peer_spake2_pub: String,
    pub peer_lt_pub: Option<String>,
}

/// 单个对端的配对会话（prover / verifier / K_s / 配对上下文 / 期望配对码）
///
/// K_s 仅用于加解密长期公钥 lt_pub 的一次传输：配对完成后清零，
/// 数据通道密钥统一由「本机长期私钥 × 对端长期公钥 → ECDH + HKDF」派生，
/// 与重连路径（process_handshake）保持一致。
///
/// 本机身份字段只由发起方写入：配对结果的等待由 PAIRING_RESP 到达驱动，
/// 收尾阶段已不在发起调用的栈上，须由会话自带的身份编码 ACCEPT。
pub struct PairingSession {
    pub prover: Option<crypto::spake2::Spake2ProverSession>,
    pub verifier: Option<crypto::spake2::Spake2VerifierSession>,
    pub session_key: Option<[u8; 32]>,
    pub pairing_ctx: Option<PairingContext>,
    pub expected_code: Option<String>,
    /// 发起方本机 uuid：ACCEPT 首段，响应方据此匹配会话
    pub local_uuid: Option<String>,
    pub expires_at: Instant,
}

impl PairingSession {
    pub(crate) fn refresh_expiry(&mut self) {
        self.expires_at = Instant::now() + PAIRING_SESSION_TTL;
    }
}

impl Default for PairingSession {
    fn default() -> Self {
        Self {
            prover: None,
            verifier: None,
            session_key: None,
            pairing_ctx: None,
            expected_code: None,
            local_uuid: None,
            expires_at: Instant::now() + PAIRING_SESSION_TTL,
        }
    }
}

impl Drop for PairingSession {
    fn drop(&mut self) {
        if let Some(key) = self.session_key.as_mut() {
            key.zeroize();
        }
        if let Some(code) = self.expected_code.as_mut() {
            code.zeroize();
        }
    }
}

#[derive(Clone)]
pub struct BroadcastInfo {
    pub uuid: String,
    pub name_b64: String,
    pub battery: i32,
    pub device_type: String,
}

pub struct BroadcastHandle {
    pub running: Arc<AtomicBool>,
    /// mDNS 发现句柄（停止时注销并关闭 daemon）
    pub mdns: Option<Arc<std::sync::Mutex<crate::discovery::mdns::MdnsDiscovery>>>,
}

impl CoreContext {
    pub fn new() -> Self {
        Self {
            crypto: crypto::CryptoState::new(),
            router: router::Router::new(),
            heartbeat: heartbeat::HeartbeatState::new(),
            discovery: discovery::DiscoveryState::new(),
            network: network::NetworkState::new(),
            quic: None,
            dedup: Arc::new(Mutex::new(dedup::DedupState::new())),
            clipboard: clipboard::ClipboardState::new(),
            file_transfer: file_transfer::FileTransferState::new(),
            app_sync: app_sync::AppSyncState::new(),
            filter: filter::FilterState::new(),
            placeholders: placeholder_queue::PlaceholderQueue::new(),
            registry: device_registry::DeviceRegistry::new(),
            device_ips: Mutex::new(HashMap::new()),
            device_addrs: Mutex::new(HashMap::new()),
            failed_ips: Mutex::new(HashMap::new()),
            connect_failed: Mutex::new(std::collections::HashSet::new()),
            pairing_sessions: HashMap::new(),
            pairing_code: None,
            pairing_code_expiry: None,
            broadcast_info: None,
            broadcast_handle: None,
            heartbeat_scheduler: 0,
            heartbeat_scheduler_handles: HashMap::new(),
            offline_detector_handle: 0,
            sender_queue: 0,
            reconnect_state: 0,
            state_merge: state_merge::StateMerge::new(),
            applist_delay_pending: Arc::new(AtomicBool::new(false)),
            persistence: None,
            persistence_loaded: false,
            persistence_dirty: false,
            persistence_activated: false,
            local_uuid: String::new(),
            persisted_devices: HashMap::new(),
            pending_device_deletions: Vec::new(),
            db_override: None,
        }
    }

    /// 获取或新建未完成配对会话，并统一执行过期清理与全局数量限制。
    pub(crate) fn pairing_session_mut(&mut self, uuid: &str) -> &mut PairingSession {
        self.prune_expired_pairing_sessions();
        if !self.pairing_sessions.contains_key(uuid)
            && self.pairing_sessions.len() >= MAX_PAIRING_SESSIONS
        {
            if let Some(oldest) = self
                .pairing_sessions
                .iter()
                .min_by_key(|(_, session)| session.expires_at)
                .map(|(uuid, _)| uuid.clone())
            {
                self.pairing_sessions.remove(&oldest);
            }
        }
        let session = self.pairing_sessions.entry(uuid.to_string()).or_default();
        session.refresh_expiry();
        session
    }

    pub(crate) fn prune_expired_pairing_sessions(&mut self) {
        let now = Instant::now();
        self.pairing_sessions
            .retain(|_, session| session.expires_at > now);
    }

    /// 指定持久化库路径构造（测试隔离用：每个测试注入独立库文件）
    pub fn with_db_override(path: std::path::PathBuf) -> Self {
        let mut c = Self::new();
        c.db_override = Some(path);
        c
    }

    fn open_persistence(&self) -> Option<persistence::Persistence> {
        if let Some(p) = self.db_override.as_ref() {
            return persistence::Persistence::open_at(p).ok();
        }
        persistence::Persistence::open().ok()
    }

    fn open_persistence_if_exists(&self) -> Option<persistence::Persistence> {
        if let Some(p) = self.db_override.as_ref() {
            if p.exists() {
                return persistence::Persistence::open_at(p).ok();
            }
            return None;
        }
        persistence::Persistence::open_if_exists().ok().flatten()
    }
}

impl CoreContext {
    /// 惰性加载：库文件已存在才 open+load；全新安装跳过
    /// 区分"文件不存在"（不重试）与"文件存在但打开失败"（保留重试机会）
    pub fn ensure_persistence_loaded(&mut self) {
        if self.persistence.is_some() || self.persistence_loaded {
            return;
        }
        // 先检查库文件是否已存在：不存在则标记已尝试（全新安装不创建库）
        let path_exists = if let Some(p) = self.db_override.as_ref() {
            p.exists()
        } else {
            persistence::Persistence::resolve_db_path()
                .map(|p| p.exists())
                .unwrap_or(false)
        };
        if !path_exists {
            self.persistence_loaded = true;
            log::info!("持久化库不存在（全新安装），跳过加载");
            return;
        }
        // 文件存在：尝试打开，失败不标记（下次重试，应对临时权限/锁问题）
        match self.open_persistence_if_exists() {
            Some(p) => {
                if let Err(e) = persistence::load_all(
                    &p,
                    &mut self.crypto,
                    &mut self.persisted_devices,
                    &mut self.local_uuid,
                ) {
                    // 加载失败（如设备行查询失败）：不置 loaded、不保留连接，下次重试。
                    // 否则后续 flush 的墓碑清理会以「内存缺失」误删库中全部设备行
                    log::error!("持久化加载失败，将在下次调用时重试: {}", e);
                    return;
                }
                log::info!("持久化加载完成 uuid={}", self.local_uuid);
                self.persistence = Some(p);
                self.persistence_loaded = true;
            }
            None => {
                // 文件存在但打开失败：不标记 persistence_loaded，下次重试
                log::warn!("持久化库存在但打开失败，将在下次调用时重试");
            }
        }
    }

    /// 取「mDNS 句柄 + 当前电量」快照，供锁外刷新 TXT 记录。
    ///
    /// mDNS 的 TXT 记录在注册时固化，电量变化必须重注册才会被对端看到。
    /// 重注册是跨线程的传输层操作，必须在释放上下文锁之后执行：
    /// 持锁做 I/O 会让锁在 daemon 阻塞期间不可用，波及全部核心调用。
    pub fn mdns_battery_target(
        &self,
    ) -> Option<(
        Arc<std::sync::Mutex<crate::discovery::mdns::MdnsDiscovery>>,
        i32,
    )> {
        let battery = self.broadcast_info.as_ref().map(|b| b.battery)?;
        let mdns = self.broadcast_handle.as_ref()?.mdns.as_ref()?.clone();
        Some((mdns, battery))
    }

    pub fn mark_persistence_dirty(&mut self) {
        self.persistence_dirty = true;
    }

    /// 确保本机 UUID 就绪：库有则用库值；无则 Rust 生成 v4 UUID 并落库
    /// （平台端不再生成 UUID，仅读取，减少数据流动）
    pub fn ensure_local_uuid(&mut self) -> bool {
        if !self.local_uuid.is_empty() {
            return true;
        }
        if self.persistence.is_none() {
            match self.open_persistence() {
                Some(p) => self.persistence = Some(p),
                None => {
                    log::warn!("持久化打开失败: 无法生成本机 UUID");
                    return false;
                }
            }
        }
        let p = self.persistence.as_ref().unwrap();
        match p.get_local_uuid() {
            Some(u) if !u.is_empty() => {
                self.local_uuid = u;
                true
            }
            _ => {
                let new_uuid = uuid::Uuid::new_v4().to_string();
                if let Err(e) = p.save_local_uuid(&new_uuid) {
                    log::error!("保存本机 UUID 失败: {}", e);
                    return false;
                }
                self.local_uuid = new_uuid;
                // 已生成新 uuid，状态加密密钥随之变化，需要重新落盘
                self.persistence_dirty = true;
                true
            }
        }
    }

    /// 组装库内设备行（密钥来自 crypto，名称/IP 来自库缓存与运行时注册表）
    fn build_device_row(&self, uuid: &str) -> persistence::PersistedDevice {
        let key = self.crypto.device_keys.get(uuid);
        let info = self.persisted_devices.get(uuid);
        let reg = self.registry.get(uuid);
        let now = crate::device_registry::now_sec();
        let created = info.map(|i| i.created_at).unwrap_or(now);
        let display_name = info
            .map(|i| i.display_name.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                reg.as_ref()
                    .map(|r| r.name.clone())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        let last_ip = reg
            .as_ref()
            .map(|r| r.ip.clone())
            .filter(|s| !s.is_empty() && s != "0.0.0.0")
            .or_else(|| info.map(|i| i.last_ip.clone()).filter(|s| !s.is_empty()))
            .unwrap_or_default();
        let last_port = reg
            .as_ref()
            .map(|r| r.port)
            .filter(|&p| p > 0)
            .or_else(|| info.map(|i| i.last_port))
            .unwrap_or(crate::protocol::codec::DEFAULT_TCP_PORT);
        persistence::PersistedDevice {
            uuid: uuid.to_string(),
            public_key: key.map(|k| k.remote_pub_key.clone()).unwrap_or_default(),
            shared_secret: key.map(|k| k.aes_key_b64.clone()).unwrap_or_default(),
            is_accepted: key.is_some() || info.map(|i| i.is_accepted).unwrap_or(false),
            display_name,
            last_ip,
            last_port,
            created_at: created,
            updated_at: now,
        }
    }

    /// 打开（创建）库并写入单个设备行（配对/改名等关键路径用）
    /// 库尚不存在时立即创建写入：配对密钥不依赖「库已预先存在」；
    /// 仅打开失败时为不阻塞配对流程降至 dirty（由后续读取前 flush 兜底）
    pub fn persist_device_row_now(&mut self, uuid: &str) -> bool {
        // 重新写行即撤销该 uuid 的待删除意图：删除失败残留的 pending 不得
        // 在后续 flush 中把「重新配对/改名」的新行删掉（否则 state 有密钥而行缺失）
        self.pending_device_deletions.retain(|u| u != uuid);
        if self.persistence.is_none() {
            match self.open_persistence() {
                Some(p) => self.persistence = Some(p),
                None => {
                    log::warn!("持久化打开失败，标记 dirty 稍后重试");
                    self.mark_persistence_dirty();
                    return false;
                }
            }
        }
        let p = self.persistence.as_ref().unwrap();
        let dev = self.build_device_row(uuid);
        let has_key = self.crypto.device_keys.contains_key(uuid);
        if let Err(e) = p.upsert_device_row(&dev, has_key) {
            log::error!("持久化设备行失败 {}: {}", uuid, e);
            self.mark_persistence_dirty();
            return false;
        }
        // 同步库缓存
        if let Some(info) = self.persisted_devices.get_mut(uuid) {
            info.display_name = dev.display_name.clone();
            info.last_ip = dev.last_ip.clone();
            info.last_port = dev.last_port;
            info.public_key = dev.public_key.clone();
            info.shared_secret = dev.shared_secret.clone();
            info.is_accepted = dev.is_accepted;
            info.updated_at = dev.updated_at;
        }
        true
    }

    /// 打开或创建私有库，供本机持久化数据写入。
    pub fn ensure_persistence_for_write(
        &mut self,
    ) -> Result<&mut persistence::Persistence, String> {
        self.ensure_persistence_loaded();
        if self.persistence.is_none() {
            let store = self
                .open_persistence()
                .ok_or_else(|| "无法打开核心私有数据库".to_string())?;
            self.persistence = Some(store);
            self.persistence_loaded = true;
        }
        Ok(self.persistence.as_mut().expect("persistence 已在上方建立"))
    }

    /// 读取接口前的自动落盘：dirty 且持久化已激活时打开库并写入 uuid/state/设备行
    /// 本机 UUID 由 Rust 生成/持有（ensure_local_uuid），平台端仅读取
    pub fn flush_persistence(&mut self) -> bool {
        if !self.persistence_dirty {
            return true;
        }
        if !self.persistence_activated {
            log::debug!("持久化未激活（平台端身份未确认），跳过自动落盘");
            return true;
        }
        if !self.ensure_local_uuid() {
            log::warn!("本机 UUID 不可用，暂缓持久化落盘");
            return false;
        }
        if self.persistence.is_none() {
            match self.open_persistence() {
                Some(p) => self.persistence = Some(p),
                None => {
                    log::warn!("持久化打开失败，暂缓落盘");
                    return false;
                }
            }
        }
        // ——只读收集（不持有持久化可变借用）——
        // 加密失败即中止本次落盘（保留 dirty/pending 待重试）：
        // 若跳过 state 仅提交行/删除，库中残留的旧 state 会在重启后回灌已删设备密钥
        let encrypted_state = match persistence::encrypt_state(&self.crypto, &self.local_uuid) {
            Ok(s) => Some(s),
            Err(e) => {
                log::error!("加密密钥状态失败（中止落盘，等待重试）: {}", e);
                return false;
            }
        };
        let mut uuids: Vec<String> = self.crypto.device_keys.keys().cloned().collect();
        uuids.extend(self.persisted_devices.keys().cloned());
        uuids.sort();
        uuids.dedup();
        let rows: Vec<(persistence::PersistedDevice, bool)> = uuids
            .iter()
            .map(|uuid| {
                (
                    self.build_device_row(uuid),
                    self.crypto.device_keys.contains_key(uuid),
                )
            })
            .collect();
        // 墓碑清理：库中残留但内存已无的设备行（删除未直删成功/异常时兜底，
        // 防止重启后 load_all 把行内密钥回灌导致设备“复活”）
        // 仅在库内容已成功加载（persistence_loaded）时执行：
        // 加载失败时内存态不完整，误删风险高于残留风险
        let tombstones: Vec<String> = if self.persistence_loaded {
            let p = self.persistence.as_ref().unwrap();
            p.load_device_rows()
                .ok()
                .map(|rows| {
                    rows.into_iter()
                        .filter(|row| {
                            !self.crypto.device_keys.contains_key(&row.uuid)
                                && !self.persisted_devices.contains_key(&row.uuid)
                        })
                        .map(|row| row.uuid)
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        // ——单事务原子写入：state 与设备行要么同时生效要么同时回滚，
        // 避免中间态导致重启后加载旧密钥而忽略更新的设备行——
        let p = self.persistence.as_mut().unwrap();
        match p.flush_all(
            Some(&self.local_uuid),
            encrypted_state.as_deref(),
            &rows,
            &tombstones,
            &self.pending_device_deletions,
        ) {
            Ok(()) => {
                self.persistence_dirty = false;
                self.pending_device_deletions.clear();
                true
            }
            Err(e) => {
                log::error!("持久化落盘失败（保留 dirty，等待重试）: {}", e);
                false
            }
        }
    }
}

impl Default for CoreContext {
    fn default() -> Self {
        Self::new()
    }
}

pub type SafeContext = Mutex<CoreContext>;

/// 测试脚手架：隔离的持久化库路径，供各测试模块共用。
#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;

    /// 进程内唯一的临时库路径；不同 tag 互不冲突。
    pub(crate) fn temp_db_path(tag: &str) -> PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir()
            .join(format!("nr_{}_{}_{}", std::process::id(), tag, nanos))
            .join("rust_core.db")
    }

    /// 指定 tag 的独立上下文。
    pub(crate) fn temp_ctx(tag: &str) -> crate::CoreContext {
        crate::CoreContext::with_db_override(temp_db_path(tag))
    }
}

// UniFFI 脚手架：生成 Kotlin 绑定所需的元数据与符号。
// 由 gobley-uniffi-bindgen 0.3.7 从编译产物中读取。
uniffi::setup_scaffolding!("notify_relay_core");
