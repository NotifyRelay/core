//! QUIC 传输层（方案 B 的传输实现）。
//!
//! 设计要点：
//! - **对外仍是同步 API**：`QuicTransport` 的公开方法全部阻塞返回，
//!   内部通过独立 tokio 运行时 + `block_on` 桥接，现有 `nrc_*` 调用方零改动。
//! - **每条数据通道一条 QUIC 流**：不同 header（通知 / 媒体 / 超级岛 / 控制）
//!   走独立 stream，天然消除「单连接多线程并发处理」导致的乱序下发。
//! - **身份由既有长期密钥承担**：TLS 证书由 `crypto::cert` 从 P-256 长期私钥派生，
//!   配对流程（SPAKE2）与历史密钥均不变。
//! - 应用层分帧：`[u16 header_len][header][u32 payload_len][payload]`。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::runtime::Handle;
use tokio::runtime::Runtime;

use crate::crypto::cert::DerivedCert;

/// QUIC 应用层 ALPN（协议不兼容时握手即失败，与版本绑定同义）。
pub const ALPN: &[u8] = b"notifyrelay/1";

/// 单帧最大载荷（与旧 `binary_codec` 的 16MB 上限对齐）。
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// 文件通道单帧读取块大小（增量解析的读粒度）。
const FRAME_READ_CHUNK: usize = 128 * 1024;

/// 单条 QUIC 流最大读取字节数（一条流承载一个或多个完整帧）。
const MAX_STREAM_LEN: usize = 32 * 1024 * 1024;

/// 单次发送的等待上限。
///
/// 对端进程被强杀时不会发 FIN，流控额度耗尽的连接同样不会自行推进；
/// 缺少上限会让 `block_on` 永久挂起，进而拖住调用方持有的上层锁。
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// 单次拨号握手的等待上限（含 TLS 双向认证）。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// 连接级错误。
#[derive(Debug)]
pub enum QuicError {
    /// 对端未连接
    NotConnected(String),
    /// 连接建立失败
    Connect(String),
    /// 收发失败
    Io(String),
    /// 帧格式非法
    Frame(String),
    /// 未初始化
    NotReady,
}

impl std::fmt::Display for QuicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuicError::NotConnected(u) => write!(f, "设备未连接: {u}"),
            QuicError::Connect(e) => write!(f, "QUIC 连接失败: {e}"),
            QuicError::Io(e) => write!(f, "QUIC 收发失败: {e}"),
            QuicError::Frame(e) => write!(f, "QUIC 帧非法: {e}"),
            QuicError::NotReady => write!(f, "QUIC 传输未初始化"),
        }
    }
}

/// 传输句柄：持有运行时与 endpoint，供 `CoreContext` 存放。
pub struct QuicTransport {
    rt: Runtime,
    /// 服务端 endpoint（监听入站）
    server: Mutex<Option<Endpoint>>,
    /// 客户端 endpoint（发起出站；与 server 分离，避免绑定同一端口）
    client: Mutex<Option<Endpoint>>,
    /// 已建立连接：uuid → Connection
    conns: Arc<Mutex<HashMap<String, Connection>>>,
    /// 本机证书（供入站握手与指纹比对）
    cert: Mutex<Option<DerivedCert>>,
    /// 监听端口（0 表示未启动）
    port: Mutex<u16>,
    /// 入站帧分发池（固定线程数）。
    ///
    /// 入站回调下游可能同步调用 send()，而 send() 走 block_on，
    /// 在 tokio 工作线程上直接执行会 panic；但又不能每帧新建线程——
    /// 实测会累积数十个 quic-dispatch 线程直至耗尽线程资源。
    /// 故用固定大小线程池（有界队列）串行/并行消费。
    dispatch_pool: Arc<Mutex<Option<threadpool::ThreadPool>>>,
    /// 新连接回调（由 start_server 写入）。
    ///
    /// 出站连接同样需要它：主动拨号建立的连接也必须启动流读取循环，
    /// 否则拨号方永远收不到对端回发的消息。
    on_conn_cb: Mutex<Option<Arc<OnConnFn>>>,
    /// 收到完整应用层帧的回调（由 start_server 写入，出站连接复用）。
    on_frame_cb: Mutex<Option<Arc<OnFrameFn>>>,
    /// 文件通道入站流：uuid → 该流的写侧。
    ///
    /// 入站帧由 [conn_reader_loop] 增量派发，写侧必须交给文件通道才能回 FETCH/ACCEPT，
    /// 因此按对端登记一条（单目标传输，同一时刻最多一笔）。
    file_writers: Arc<Mutex<HashMap<String, FileWriter>>>,
}

/// 新连接回调：入参与 start_server 的 on_conn 一致。
type OnConnFn = dyn Fn(String, String) + Send + Sync;

/// 应用层帧回调：入参与 start_server 的 on_frame 一致。
type OnFrameFn = dyn Fn(String, String, Vec<u8>) + Send + Sync;

impl QuicTransport {
    /// 取（必要时创建）入站帧分发池。
    fn dispatch_pool(&self) -> threadpool::ThreadPool {
        let mut guard = self.dispatch_pool.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(threadpool::ThreadPool::new(4));
        }
        guard.as_ref().expect("刚插入").clone()
    }
}

impl QuicTransport {
    /// 创建传输层（不启动监听）。
    pub fn new() -> Result<Self, QuicError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("quic-rt")
            .build()
            .map_err(|e| QuicError::Connect(format!("创建 tokio 运行时失败: {e}")))?;
        Ok(Self {
            rt,
            server: Mutex::new(None),
            client: Mutex::new(None),
            conns: Arc::new(Mutex::new(HashMap::new())),
            cert: Mutex::new(None),
            port: Mutex::new(0),
            dispatch_pool: Arc::new(Mutex::new(None)),
            on_conn_cb: Mutex::new(None),
            on_frame_cb: Mutex::new(None),
            file_writers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// 取并移除指定设备的入站流写侧（文件通道每笔传输只消费一次）。
    pub fn take_file_writer(&self, uuid: &str) -> Option<FileWriter> {
        let mut map = self.file_writers.lock().ok()?;
        map.remove(uuid)
    }

    /// 当前监听端口（未启动为 0）。
    pub fn port(&self) -> u16 {
        *self.port.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 是否已启动。
    pub fn is_running(&self) -> bool {
        self.port() != 0
    }

    /// 设置本机证书（双向认证必需）。
    ///
    /// 证书生命周期独立于监听：纯客户端场景（只需发起连接）也必须先设置，
    /// 否则无法在 mTLS 握手中出示身份。
    pub fn set_local_cert(&self, cert: DerivedCert) {
        *self.cert.lock().unwrap_or_else(|e| e.into_inner()) = Some(cert);
    }

    /// 启动服务端监听。
    ///
    /// `on_conn` 在**新入站连接**建立时回调（参数：对端 uuid、对端地址），
    /// `on_frame` 在收到完整应用层帧时回调（参数：对端 uuid、header、payload）。
    /// 回调在 tokio 工作线程上执行，不得阻塞。
    pub fn start_server<F, G>(
        &self,
        port: u16,
        cert: DerivedCert,
        on_conn: F,
        on_frame: G,
    ) -> Result<u16, QuicError>
    where
        F: Fn(String, String) + Send + Sync + 'static,
        G: Fn(String, String, Vec<u8>) + Send + Sync + 'static,
    {
        // 先落本机证书：connect() 需要它做双向认证
        self.set_local_cert(DerivedCert {
            cert_der: cert.cert_der.clone(),
            key_der: cert.key_der.clone(),
            fingerprint: cert.fingerprint.clone(),
        });
        let server_config = build_server_config(&cert)?;
        let addr: SocketAddr = format!("0.0.0.0:{port}")
            .parse()
            .map_err(|e| QuicError::Connect(format!("监听地址非法: {e}")))?;

        let endpoint = self
            .rt
            .block_on(async { Endpoint::server(server_config, addr) })
            .map_err(|e| QuicError::Connect(format!("创建 QUIC 监听失败: {e}")))?;

        let bound = endpoint
            .local_addr()
            .map_err(|e| QuicError::Connect(format!("读取监听地址失败: {e}")))?
            .port();

        // 保存证书供客户端握手时校验
        *self.cert.lock().unwrap_or_else(|e| e.into_inner()) = Some(cert);

        // 入站连接接受循环
        let endpoint_clone = endpoint.clone();
        let conns = self.conns.clone();
        let on_conn = Arc::new(on_conn);
        let on_frame = Arc::new(on_frame);
        let dispatch_pool = self.dispatch_pool();
        let file_writers = self.file_writers.clone();
        let self_handle = self.rt.handle().clone();
        // 出站连接同样需要回调：主动拨号建立的连接也要启动流读取循环，
        // 否则拨号方永远收不到对端回发的消息。
        *self.on_conn_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_conn.clone());
        *self.on_frame_cb.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_frame.clone());
        self.rt.spawn(async move {
            while let Some(incoming) = endpoint_clone.accept().await {
                let conns = conns.clone();
                let on_conn = on_conn.clone();
                let on_frame = on_frame.clone();
                let dispatch_pool = dispatch_pool.clone();
                let file_writers = file_writers.clone();
                let self_handle = self_handle.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        log::warn!("QUIC 入站握手失败");
                        return;
                    };
                    let peer = conn.remote_address().to_string();

                    // 身份来源优先级：对端证书 CN 中的 uuid > 首帧自报 uuid。
                    // 绝不使用 IP:端口 作为设备身份，避免污染设备表。
                    let resolved_uuid = peer_cert_uuid(&conn);
                    if resolved_uuid.is_none() {
                        log::warn!(
                            "QUIC 入站连接无有效身份证书 peer={}（对端可能未携带 uuid 证书）",
                            peer
                        );
                    }
                    if let Some(uuid) = resolved_uuid.clone() {
                        // 仅在无可用连接时登记：出站连接可能已存在，
                        // 覆盖会让正在使用的那条连接被替换，造成发送失败。
                        if let Ok(mut map) = conns.lock() {
                            let occupied =
                                map.get(&uuid).is_some_and(|c| c.close_reason().is_none());
                            if !occupied {
                                map.insert(uuid.clone(), conn.clone());
                            }
                        }
                        log::info!("QUIC 入站连接已建立: uuid={}, peer={}", uuid, peer);
                        // 同样投递到独立线程：on_conn 下游会登记设备并回调平台，
                        // 平台回调可能再次进入 core（含 send），在运行时线程上会 panic。
                        let on_conn = on_conn.clone();
                        let peer_clone = peer.clone();
                        std::thread::Builder::new()
                            .name("quic-onconn".to_string())
                            .spawn(move || {
                                on_conn(uuid, peer_clone);
                            })
                            .ok();
                    }

                    // 启动流读取循环（入站与出站连接共用同一实现）
                    conn_reader_loop(
                        conn,
                        resolved_uuid,
                        conns,
                        on_conn,
                        on_frame,
                        dispatch_pool,
                        file_writers,
                        self_handle,
                    )
                    .await;
                });
            }
        });

        *self.server.lock().unwrap_or_else(|e| e.into_inner()) = Some(endpoint);
        *self.port.lock().unwrap_or_else(|e| e.into_inner()) = bound;
        log::info!("QUIC 服务端已启动，端口 {}", bound);
        Ok(bound)
    }

    /// 确保与设备之间存在一条**长连接**（幂等）。
    ///
    /// 语义：
    /// - 已存在活跃连接 → 直接返回，不拨号、不建流；
    /// - 不存在 → 按给定地址拨号一次，成功后登记；
    /// - 连接键统一为**设备 uuid**，地址只是拨号参数。
    ///
    /// QUIC 是长连接协议：一条连接可承载任意多条并发流，
    /// 因此探测、心跳、业务发送都应复用同一条连接，只在流上区分。
    /// 反复拨号会带来握手开销、对端连接表抖动与「随机离线」。
    pub fn connect(
        &self,
        uuid: &str,
        ip: &str,
        port: u16,
        expected_fingerprint: Option<&str>,
    ) -> Result<(), QuicError> {
        if self.is_connected(uuid) {
            return Ok(());
        }
        // 该地址上已有到同一设备的活跃连接（可能是对端先连入的入站连接），直接登记别名
        let addr: SocketAddr = format!("{ip}:{port}")
            .parse()
            .map_err(|e| QuicError::Connect(format!("目标地址非法 {ip}:{port}: {e}")))?;
        {
            let mut map = self.conns.lock().map_err(|_| QuicError::NotReady)?;
            let hit = map
                .iter()
                .find(|(_, c)| c.close_reason().is_none() && c.remote_address() == addr)
                .map(|(k, c)| (k.clone(), c.clone()));
            if let Some((key, conn)) = hit {
                map.insert(uuid.to_string(), conn);
                log::debug!("QUIC 复用已连该地址的连接 uuid={} via {}", uuid, key);
                return Ok(());
            }
        }

        let local_cert = {
            let guard = self.cert.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(|c| DerivedCert {
                cert_der: c.cert_der.clone(),
                key_der: c.key_der.clone(),
                fingerprint: c.fingerprint.clone(),
            })
        };
        let Some(local_cert) = local_cert else {
            return Err(QuicError::Connect(
                "本机证书未就绪，无法发起双向认证连接".to_string(),
            ));
        };
        let client_config = build_client_config(expected_fingerprint, &local_cert)?;
        let endpoint = {
            let mut guard = self.client.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                let bind: SocketAddr = "0.0.0.0:0".parse().expect("通配地址恒定合法");
                let mut ep = self
                    .rt
                    .block_on(async { Endpoint::client(bind) })
                    .map_err(|e| QuicError::Connect(format!("创建 QUIC 客户端失败: {e}")))?;
                ep.set_default_client_config(client_config);
                *guard = Some(ep);
            }
            guard.as_ref().expect("刚插入").clone()
        };

        let conn = self.rt.block_on(async {
            let connecting = endpoint
                .connect(addr, "notifyrelay")
                .map_err(|e| QuicError::Connect(format!("发起连接失败: {e}")))?;
            match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
                Ok(r) => r.map_err(|e| QuicError::Connect(format!("QUIC 握手失败: {e}"))),
                Err(_) => Err(QuicError::Connect(format!(
                    "QUIC 握手超时 {}:{port}",
                    addr.ip()
                ))),
            }
        })?;

        // 以对端证书 uuid 作为规范键（与入站侧一致），调用方 uuid 作别名
        let canonical = peer_cert_uuid(&conn).unwrap_or_else(|| uuid.to_string());
        {
            let mut map = self.conns.lock().map_err(|_| QuicError::NotReady)?;
            // 竞态兜底：并发拨号时可能已有别的连接登记进来，保留先到者
            let existing = map
                .get(&canonical)
                .filter(|c| c.close_reason().is_none())
                .cloned();
            if let Some(existing) = existing {
                conn.close(0u32.into(), b"duplicate");
                map.insert(uuid.to_string(), existing);
                return Ok(());
            }
            if canonical != uuid {
                map.insert(uuid.to_string(), conn.clone());
            }
            map.insert(canonical.clone(), conn.clone());
        }
        log::info!("QUIC 长连接已建立 {} ({}:{})", canonical, ip, port);

        // 出站连接必须同样启动流读取循环：QUIC 连接是双向的，
        // 对端在这条连接上回发的消息只有本侧主动 accept_bi 才能读到。
        // 缺失此步会导致「本机连得上、却收不到对端心跳」的单向在线。
        let reader_conn = conn.clone();
        let reader_uuid = Some(canonical.clone());
        let reader_conns = self.conns.clone();
        let on_conn = self
            .on_conn_cb
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let on_frame = self
            .on_frame_cb
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dispatch_pool = self.dispatch_pool();
        let file_writers = self.file_writers.clone();
        let self_handle = self.rt.handle().clone();
        if let (Some(on_conn), Some(on_frame)) = (on_conn, on_frame) {
            self.rt.spawn(async move {
                conn_reader_loop(
                    reader_conn,
                    reader_uuid,
                    reader_conns,
                    on_conn,
                    on_frame,
                    dispatch_pool,
                    file_writers,
                    self_handle,
                )
                .await;
            });
        }
        Ok(())
    }

    /// 取指定设备活跃连接的对端 IP。
    ///
    /// 对端主动连入时本机没有它的发现结果，但连接本身已证明该地址可达，
    /// 回发消息应据此补齐地址，否则会出现「收得到、发不出」的单向在线。
    pub fn peer_ip(&self, uuid: &str) -> Option<String> {
        let map = self.conns.lock().ok()?;
        let conn = map.get(uuid)?;
        if conn.close_reason().is_some() {
            return None;
        }
        Some(conn.remote_address().ip().to_string())
    }

    /// 是否已连接指定设备。
    pub fn is_connected(&self, uuid: &str) -> bool {
        self.conns
            .lock()
            .map(|m| m.get(uuid).is_some_and(|c| c.close_reason().is_none()))
            .unwrap_or(false)
    }

    /// 已连接设备数。
    pub fn connected_count(&self) -> usize {
        self.conns
            .lock()
            .map(|m| m.values().filter(|c| c.close_reason().is_none()).count())
            .unwrap_or(0)
    }

    /// 已连接设备 uuid 列表。
    pub fn connected_uuids(&self) -> Vec<String> {
        self.conns
            .lock()
            .map(|m| {
                m.iter()
                    .filter(|(_, c)| c.close_reason().is_none())
                    .map(|(k, _)| k.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 断开指定设备。
    pub fn disconnect(&self, uuid: &str) {
        let conn = self.conns.lock().ok().and_then(|mut m| m.remove(uuid));
        if let Some(conn) = conn {
            conn.close(0u32.into(), b"disconnect");
        }
    }

    /// 断开全部连接。
    pub fn disconnect_all(&self) {
        let drained: Vec<Connection> = self
            .conns
            .lock()
            .map(|mut m| m.drain().map(|(_, c)| c).collect())
            .unwrap_or_default();
        for conn in drained {
            conn.close(0u32.into(), b"shutdown");
        }
    }

    /// 发送一条消息：为本次发送开一条新 QUIC 流。
    ///
    /// 独立流意味着不同消息互不阻塞、各自有序，
    /// 从结构上消除旧实现「单连接并发处理导致乱序」的可能。
    pub fn send(&self, uuid: &str, header: &str, payload: &[u8]) -> Result<(), QuicError> {
        let conn = {
            let map = self.conns.lock().map_err(|_| QuicError::NotReady)?;
            map.get(uuid)
                .cloned()
                .ok_or_else(|| QuicError::NotConnected(uuid.to_string()))?
        };
        if conn.close_reason().is_some() {
            return Err(QuicError::NotConnected(uuid.to_string()));
        }

        let frame = encode_frame(header, payload)?;
        self.rt.block_on(async {
            let write_all = async {
                let (mut send, _recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| QuicError::Io(format!("打开流失败: {e}")))?;
                send.write_all(&frame)
                    .await
                    .map_err(|e| QuicError::Io(format!("写入流失败: {e}")))?;
                send.finish()
                    .map_err(|e| QuicError::Io(format!("关闭发送侧失败: {e}")))?;
                Ok(())
            };
            match tokio::time::timeout(SEND_TIMEOUT, write_all).await {
                Ok(r) => r,
                Err(_) => Err(QuicError::Io("发送超时".to_string())),
            }
        })
    }
    /// 打开一条长生命周期的双向流，供文件通道整笔传输复用。
    ///
    /// 与 [Self::send] 的差异：此处不 finish，两个方向分别由
    /// [TransferStream::write_frame] 与 [TransferStream::read_frame] 持续使用，
    /// 直到传输结束或超时才关闭。
    pub fn open_transfer_stream(&self, uuid: &str) -> Result<Arc<TransferStream>, QuicError> {
        let conn = {
            let map = self.conns.lock().map_err(|_| QuicError::NotReady)?;
            map.get(uuid)
                .cloned()
                .ok_or_else(|| QuicError::NotConnected(uuid.to_string()))?
        };
        if conn.close_reason().is_some() {
            return Err(QuicError::NotConnected(uuid.to_string()));
        }
        let (send, recv) = self.rt.block_on(async {
            match tokio::time::timeout(SEND_TIMEOUT, conn.open_bi()).await {
                Ok(r) => r.map_err(|e| QuicError::Io(format!("打开双向流失败: {e}"))),
                Err(_) => Err(QuicError::Io("打开双向流超时".to_string())),
            }
        })?;
        Ok(Arc::new(TransferStream {
            handle: self.rt.handle().clone(),
            send: Arc::new(tokio::sync::Mutex::new(send)),
            recv: Arc::new(tokio::sync::Mutex::new(recv)),
            buf: Arc::new(tokio::sync::Mutex::new(Vec::with_capacity(
                FRAME_READ_CHUNK,
            ))),
        }))
    }

    /// 请求-响应：打开一条双向流，写入帧后等待对端在同一流上回复一帧。
    ///
    /// 用于握手探测等「发一帧收一帧」场景，语义等价于旧 oneshot 短连接。
    pub fn request(
        &self,
        uuid: &str,
        header: &str,
        payload: &[u8],
        timeout_ms: u64,
    ) -> Result<Option<(String, Vec<u8>)>, QuicError> {
        let conn = {
            let map = self.conns.lock().map_err(|_| QuicError::NotReady)?;
            map.get(uuid)
                .cloned()
                .ok_or_else(|| QuicError::NotConnected(uuid.to_string()))?
        };
        let frame = encode_frame(header, payload)?;
        let deadline = std::time::Duration::from_millis(timeout_ms);
        self.rt.block_on(async move {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| QuicError::Io(format!("打开双向流失败: {e}")))?;
            send.write_all(&frame)
                .await
                .map_err(|e| QuicError::Io(format!("写入失败: {e}")))?;
            send.finish()
                .map_err(|e| QuicError::Io(format!("关闭发送侧失败: {e}")))?;
            let data = match tokio::time::timeout(deadline, recv.read_to_end(MAX_STREAM_LEN)).await
            {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => return Err(QuicError::Io(format!("读取失败: {e}"))),
                Err(_) => return Ok(None),
            };
            match decode_frame(&data)? {
                Some((h, p, _)) => Ok(Some((h, p))),
                None => Ok(None),
            }
        })
    }

    /// 关闭传输层（停止监听、断开全部连接）。
    pub fn shutdown(&self) {
        self.disconnect_all();
        if let Some(ep) = self.server.lock().unwrap_or_else(|e| e.into_inner()).take() {
            ep.close(0u32.into(), b"shutdown");
        }
        if let Some(ep) = self.client.lock().unwrap_or_else(|e| e.into_inner()).take() {
            ep.close(0u32.into(), b"shutdown");
        }
        *self.port.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        log::info!("QUIC 传输层已关闭");
    }
}

impl Drop for QuicTransport {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// 一条长生命周期双向流：文件通道整笔传输复用同一条流。
///
/// 两个方向各自加锁：写侧由本端按需写入 `CHUNK` / `COMPLETE`，
/// 读侧由本端按需读取对端的 `FETCH` / `CANCEL`。
/// 所有阻塞都在 `tokio` 运行时上完成，调用方线程不持上下文锁。
pub struct TransferStream {
    handle: Handle,
    send: Arc<tokio::sync::Mutex<SendStream>>,
    recv: Arc<tokio::sync::Mutex<RecvStream>>,
    /// 读侧累积缓冲：一次 read_chunk 可能只覆盖半个帧
    buf: Arc<tokio::sync::Mutex<Vec<u8>>>,
}

/// 入站流的写侧：接收方在 `conn_reader_loop` 之外仍需回帧，故与读侧分离持有。
#[derive(Clone)]
pub struct FileWriter {
    handle: Handle,
    send: Arc<tokio::sync::Mutex<SendStream>>,
}

impl FileWriter {
    /// 写入一帧。
    pub fn write_frame(&self, header: &str, payload: &[u8]) -> Result<(), QuicError> {
        let frame = encode_frame(header, payload)?;
        let send = self.send.clone();
        self.handle.block_on(async move {
            let mut guard = send.lock().await;
            match tokio::time::timeout(SEND_TIMEOUT, guard.write_all(&frame)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(QuicError::Io(format!("写入传输流失败: {e}"))),
                Err(_) => Err(QuicError::Io("写入传输流超时".to_string())),
            }
        })
    }

    /// 关闭发送侧。
    pub fn finish(&self) {
        let send = self.send.clone();
        let _ = self
            .handle
            .block_on(async move { send.lock().await.finish() });
    }
}

impl TransferStream {
    /// 取本流的写侧副本。
    pub fn writer(&self) -> FileWriter {
        FileWriter {
            handle: self.handle.clone(),
            send: self.send.clone(),
        }
    }

    /// 写入一帧（`[u16 header_len][header][u32 payload_len][payload]`）。
    pub fn write_frame(&self, header: &str, payload: &[u8]) -> Result<(), QuicError> {
        let frame = encode_frame(header, payload)?;
        let send = self.send.clone();
        self.handle.block_on(async move {
            let mut guard = send.lock().await;
            match tokio::time::timeout(SEND_TIMEOUT, guard.write_all(&frame)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(QuicError::Io(format!("写入传输流失败: {e}"))),
                Err(_) => Err(QuicError::Io("写入传输流超时".to_string())),
            }
        })
    }

    /// 读取一帧；超时或对端关闭返回 `Ok(None)`。
    pub fn read_frame(&self, timeout: Duration) -> Result<Option<(String, Vec<u8>)>, QuicError> {
        if let Some(frame) = self.take_buffered()? {
            return Ok(Some(frame));
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let leftover = deadline.saturating_duration_since(std::time::Instant::now());
            if leftover.is_zero() {
                return Ok(None);
            }
            let recv = self.recv.clone();
            let buf = self.buf.clone();
            let read = self.handle.block_on(async move {
                let mut guard = recv.lock().await;
                let chunk =
                    match tokio::time::timeout(leftover, guard.read_chunk(FRAME_READ_CHUNK, true))
                        .await
                    {
                        Ok(Ok(Some(chunk))) => Some(chunk.bytes.to_vec()),
                        Ok(Ok(None)) => None,
                        Ok(Err(e)) => {
                            return Err(QuicError::Io(format!("读取传输流失败: {e}")));
                        }
                        Err(_) => return Ok(None),
                    };
                let mut buffered = buf.lock().await;
                match chunk {
                    Some(bytes) => {
                        buffered.extend_from_slice(&bytes);
                        match decode_frame(&buffered)? {
                            Some((header, payload, used)) => {
                                buffered.drain(..used);
                                Ok(Some((header, payload)))
                            }
                            None => Ok(None),
                        }
                    }
                    None => Ok(None),
                }
            })?;
            if read.is_some() {
                return Ok(read);
            }
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    /// 关闭本端发送侧（不再写帧）。
    pub fn finish(&self) {
        let send = self.send.clone();
        let _ = self.handle.block_on(async move {
            let mut guard = send.lock().await;
            guard.finish()
        });
    }

    /// 中止本端发送侧（对端读到 RESET_STREAM）。
    pub fn reset(&self) {
        let send = self.send.clone();
        let _ = self.handle.block_on(async move {
            let mut guard = send.lock().await;
            guard.reset(0u32.into())
        });
    }

    fn take_buffered(&self) -> Result<Option<(String, Vec<u8>)>, QuicError> {
        let buf = self.buf.clone();
        self.handle.block_on(async move {
            let mut guard = buf.lock().await;
            match decode_frame(&guard)? {
                Some((header, payload, used)) => {
                    guard.drain(..used);
                    Ok(Some((header, payload)))
                }
                None => Ok(None),
            }
        })
    }
}

/// 连接级流读取循环：持续接受对端打开的流并解码应用层帧。
///
/// 入站连接与出站连接共用本实现。QUIC 连接是双向的，
/// 任何一侧若不主动 accept_bi，对端在该连接上发来的数据都不会被读取；
/// 只给入站连接挂读取循环，会导致「主动拨号方收不到回复」的单向在线。
///
/// 每条流独立并发处理：发送侧每条消息新开一条流，
/// 若串行 await 读取，一条流卡住会让后续消息全部堆积在 QUIC 接收队列里。
#[allow(clippy::too_many_arguments)]
async fn conn_reader_loop<F, G>(
    conn: Connection,
    resolved_uuid: Option<String>,
    conns: Arc<Mutex<HashMap<String, Connection>>>,
    on_conn: Arc<F>,
    on_frame: Arc<G>,
    dispatch_pool: threadpool::ThreadPool,
    file_writers: Arc<Mutex<HashMap<String, FileWriter>>>,
    runtime_handle: Handle,
) where
    F: Fn(String, String) + Send + Sync + 'static + ?Sized,
    G: Fn(String, String, Vec<u8>) + Send + Sync + 'static + ?Sized,
{
    let peer = conn.remote_address().to_string();
    loop {
        match conn.accept_bi().await {
            Ok((send, mut recv)) => {
                let writer = FileWriter {
                    handle: runtime_handle.clone(),
                    send: Arc::new(tokio::sync::Mutex::new(send)),
                };
                let mut resolved = resolved_uuid.clone();
                let conns = conns.clone();
                let on_conn = on_conn.clone();
                let on_frame = on_frame.clone();
                let dispatch_pool = dispatch_pool.clone();
                let file_writers = file_writers.clone();
                let writer = writer.clone();
                let peer = peer.clone();
                let conn = conn.clone();
                tokio::spawn(async move {
                    // 增量解析：每读到一块就派发已完整的帧。
                    // 单帧流（绝大多数报文）行为不变；文件通道的长生命周期流
                    // 因此可以在对端 finish 之前逐帧派发。
                    let mut buf: Vec<u8> = Vec::with_capacity(FRAME_READ_CHUNK);
                    let mut offset = 0usize;
                    loop {
                        let mut finished = false;
                        match recv.read_chunk(FRAME_READ_CHUNK, true).await {
                            Ok(Some(chunk)) => buf.extend_from_slice(&chunk.bytes),
                            // 对端关闭发送侧：派发缓冲里剩余的完整帧后结束
                            Ok(None) => finished = true,
                            Err(e) => {
                                log::debug!("QUIC 流读取结束: {}", e);
                                finished = true;
                            }
                        }
                        while let Ok(Some((header, payload, used))) = decode_frame(&buf[offset..]) {
                            offset += used;
                            // 首帧尚未解析出身份时，尝试从载荷中提取并对齐
                            if resolved.is_none() {
                                if let Some(uuid) = uuid_from_payload(&header, &payload) {
                                    if let Ok(mut map) = conns.lock() {
                                        map.insert(uuid.clone(), conn.clone());
                                    }
                                    log::info!("QUIC 入站身份已确认: uuid={}, peer={}", uuid, peer);
                                    on_conn(uuid.clone(), peer.clone());
                                    resolved = Some(uuid);
                                }
                            }
                            if let Some(uuid) = resolved.as_ref() {
                                // 文件通道需要写侧才能回 FETCH/ACCEPT：按对端登记这条流的写侧
                                if header == crate::file_transfer::WIRE_HEADER {
                                    if let Ok(mut map) = file_writers.lock() {
                                        map.insert(uuid.clone(), writer.clone());
                                    }
                                }
                                // 关键：on_frame 的下游可能同步调用 send()，
                                // 而 send() 内部走 block_on。若在 tokio 工作线程上直接执行，
                                // 会触发 "Cannot start a runtime from within a runtime" 而 panic。
                                // 故投递到固定分发池（不能每帧新建线程，会耗尽线程资源）。
                                let on_frame = on_frame.clone();
                                let uuid = uuid.clone();
                                let pool = dispatch_pool.clone();
                                pool.execute(move || {
                                    on_frame(uuid, header, payload);
                                });
                            } else {
                                log::warn!(
                                    "QUIC 入站帧无法确定设备身份, 已丢弃: header={}",
                                    header
                                );
                            }
                        }
                        // 已派发的字节对后续帧无用：整段消费完后清空缓冲，避免长流无限增长
                        if offset > 0 {
                            buf.drain(..offset);
                            offset = 0;
                            if buf.len() > MAX_STREAM_LEN {
                                log::warn!("QUIC 入站流缓冲超限，停止读取: {}", buf.len());
                                break;
                            }
                        }
                        if finished {
                            break;
                        }
                    }
                });
            }
            Err(e) => {
                log::debug!("QUIC 连接流接受结束: {}", e);
                break;
            }
        }
    }
}

/// 从入站 QUIC 连接的对端证书中解析设备 uuid。
///
/// quinn 在握手完成前不给 `peer_identity`；入站场景下取首条连接的身份。
fn peer_cert_uuid(conn: &Connection) -> Option<String> {
    let identity = conn.peer_identity()?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let first = certs.first()?;
    crate::crypto::cert::device_uuid_from_cert(first.as_ref())
}

/// 从应用层载荷中尝试提取设备 uuid（首帧自报身份兜底路径）。
///
/// 握手/心跳/配对帧都携带 uuid 字段：JSON 载荷取 `uuid` 字段，
/// 文本载荷取首个冒号前的段。
fn uuid_from_payload(header: &str, payload: &[u8]) -> Option<String> {
    // 仅控制帧参与身份推断，业务帧必须已有身份
    crate::processing::control_header_to_type(header)?;
    let text = std::str::from_utf8(payload).ok()?;
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(uuid) = v.get("uuid").and_then(|x| x.as_str()) {
            return (!uuid.is_empty()).then(|| uuid.to_string());
        }
    }
    let first = text.split(':').next().unwrap_or("");
    // 裸文本首段必须像设备标识（含连字符或足够长），避免把无意义片段当 uuid
    (first.len() >= 8 && first.is_ascii()).then(|| first.to_string())
}

/// 编码应用层帧：`[u16 header_len][header][u32 payload_len][payload]`。
pub fn encode_frame(header: &str, payload: &[u8]) -> Result<Vec<u8>, QuicError> {
    let hb = header.as_bytes();
    if hb.len() > u16::MAX as usize {
        return Err(QuicError::Frame("header 过长".into()));
    }
    if payload.len() > MAX_FRAME_LEN {
        return Err(QuicError::Frame(format!(
            "payload 过长: {} > {}",
            payload.len(),
            MAX_FRAME_LEN
        )));
    }
    let mut out = Vec::with_capacity(2 + hb.len() + 4 + payload.len());
    out.extend_from_slice(&(hb.len() as u16).to_le_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// 解码应用层帧，返回 `(header, payload)` 与剩余字节。
pub fn decode_frame(buf: &[u8]) -> Result<Option<(String, Vec<u8>, usize)>, QuicError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let hlen = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + hlen + 4 {
        return Ok(None);
    }
    let header = std::str::from_utf8(&buf[2..2 + hlen])
        .map_err(|e| QuicError::Frame(format!("header 非 UTF-8: {e}")))?
        .to_string();
    let plen =
        u32::from_le_bytes([buf[2 + hlen], buf[3 + hlen], buf[4 + hlen], buf[5 + hlen]]) as usize;
    if plen > MAX_FRAME_LEN {
        return Err(QuicError::Frame(format!("payload 过长: {plen}")));
    }
    let start = 2 + hlen + 4;
    if buf.len() < start + plen {
        return Ok(None);
    }
    Ok(Some((
        header,
        buf[start..start + plen].to_vec(),
        start + plen,
    )))
}

/// 构造服务端 TLS 配置（**双向认证**）。
///
/// 服务端同样要求客户端出示证书，这样才能从证书 CN 直接得到对端设备 uuid，
/// 无需依赖首帧自报身份（自报值可伪造，且会把连接标识误导成设备）。
fn build_server_config(cert: &DerivedCert) -> Result<ServerConfig, QuicError> {
    let certs = vec![CertificateDer::from(cert.cert_der.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone()));

    let mut crypto = rustls::ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
        .with_single_cert(certs, key)
        .map_err(|e| QuicError::Connect(format!("服务端 TLS 配置失败: {e}")))?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];

    let mut cfg = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
            .map_err(|e| QuicError::Connect(format!("QUIC 服务端配置失败: {e}")))?,
    ));
    cfg.transport_config(transport_with_keepalive());
    Ok(cfg)
}

/// 空闲超时：对端进程消失（重启、被系统回收）时本机收不到任何 FIN，
/// 该值决定僵尸连接被判死的时限。必须落在平台在线判定窗口内，
/// 否则本机会一直往死连接发送，对端始终显示本机离线且不会重新拨号。
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);

/// 保活间隔：QUIC 自身在无应用数据时发送 PING。
///
/// quinn 默认 `keep_alive_interval` 为 None、`max_idle_timeout` 为 30s：
/// 心跳一旦超过 30s 未成功交付，连接就进入空闲并结束会话，
/// 表现为设备在运行中逐渐掉线且需要重新握手。
/// 这里显式开启保活，让长连接的维持不依赖应用层心跳是否恰好及时。
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(4);

/// 文件通道单条流的接收窗口。
///
/// 接收端最多同时持有一个窗口（8 个 1 MiB 分块）；quinn 默认 1.25 MB，
/// 与单包相当，多包在途时会因窗口等待 ACK 而空转。
const TRANSFER_STREAM_WINDOW: u64 = 16 * 1024 * 1024;

/// 连接级未确认数据上限；覆盖一条文件流与并行的控制帧。
const TRANSFER_SEND_WINDOW: u64 = 32 * 1024 * 1024;

/// 构造带保活与空闲超时的传输层配置（服务端与客户端共用同一套参数）。
fn transport_with_keepalive() -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    cfg.keep_alive_interval(Some(KEEPALIVE_INTERVAL));
    cfg.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("空闲超时恒定可表示")));
    cfg.stream_receive_window(
        quinn::VarInt::from_u64(TRANSFER_STREAM_WINDOW).expect("窗口大小恒定可表示"),
    );
    cfg.send_window(TRANSFER_SEND_WINDOW);
    Arc::new(cfg)
}

/// 构造客户端 TLS 配置。
///
/// 提供 `expected_fingerprint` 时启用「指纹固定」校验：只接受公钥哈希匹配的证书；
/// 未提供时接受任意自签证书（首次配对前的引导阶段，身份由 SPAKE2 配对码保证）。
fn build_client_config(
    expected_fingerprint: Option<&str>,
    local_cert: &DerivedCert,
) -> Result<ClientConfig, QuicError> {
    let expected = expected_fingerprint.map(|s| s.to_string());

    // 客户端同样出示本机证书（双向认证），让服务端能识别来源设备
    let mut crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(FingerprintVerifier { expected }))
        .with_client_auth_cert(
            vec![CertificateDer::from(local_cert.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(local_cert.key_der.clone())),
        )
        .map_err(|e| QuicError::Connect(format!("客户端证书配置失败: {e}")))?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];

    let mut cfg = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .map_err(|e| QuicError::Connect(format!("QUIC 客户端配置失败: {e}")))?,
    ));
    cfg.transport_config(transport_with_keepalive());
    Ok(cfg)
}

/// 服务端接受任意客户端证书。
///
/// 客户端身份的可信度由配对阶段（SPAKE2 配对码 + 长期公钥比对）建立；
/// TLS 层只负责「让对方出示承载 uuid 的证书」，不做 PKI 链校验。
#[derive(Debug)]
struct AcceptAnyClientCert;

impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// 基于证书公钥指纹的校验器。
#[derive(Debug)]
struct FingerprintVerifier {
    /// 期望的长期公钥 SHA-256（小写 hex）；None 表示接受任意自签证书
    expected: Option<String>,
}

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        match &self.expected {
            None => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Some(want) => {
                let got = public_key_fingerprint(end_entity.as_ref());
                if got == *want {
                    Ok(rustls::client::danger::ServerCertVerified::assertion())
                } else {
                    Err(rustls::Error::General(format!(
                        "对端身份指纹不匹配: 期望 {want}, 实际 {got}"
                    )))
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// 从证书 DER 中取出 **SubjectPublicKeyInfo 的 SHA-256 指纹**。
///
/// 必须与配对期交换的 `DerivedCert::fingerprint`（长期公钥哈希）同口径：
/// 证书内的公钥即长期公钥，故解析出 SPKI 后哈希即可与配对值直接比对。
fn public_key_fingerprint(cert_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    // 解析失败时退回证书整体哈希（至少保持「不同证书不同值」，不会误放行）
    match x509_parser::parse_x509_certificate(cert_der) {
        // 证书内 SPKI 的比特串即未压缩 EC 点（与 EncodedPoint 同字节），
        // 直接哈希才能与 DerivedCert::fingerprint 同口径
        Ok((_, cert)) => Sha256::digest(cert.public_key().subject_public_key.data.as_ref())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect(),
        Err(_) => Sha256::digest(cert_der)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let frame = encode_frame("DATA_NOTIFICATION", b"{\"a\":1}").expect("编码");
        let (header, payload, used) = decode_frame(&frame).expect("解码").expect("完整帧");
        assert_eq!(header, "DATA_NOTIFICATION");
        assert_eq!(payload, b"{\"a\":1}");
        assert_eq!(used, frame.len());
    }

    #[test]
    fn partial_frame_returns_none() {
        let frame = encode_frame("DATA_X", b"payload").expect("编码");
        // 截断到一半：应判定为「数据不足」而非错误
        assert!(decode_frame(&frame[..frame.len() / 2])
            .expect("解码")
            .is_none());
        assert!(decode_frame(&[]).expect("解码").is_none());
    }

    #[test]
    fn invalid_utf8_header_is_error() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&1u16.to_le_bytes());
        frame.push(0xFF);
        frame.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn oversized_payload_rejected() {
        let huge = vec![0u8; MAX_FRAME_LEN + 1];
        assert!(encode_frame("DATA_X", &huge).is_err());
    }

    /// 传输层可创建并正常关闭（不启动监听）。
    #[test]
    fn transport_lifecycle() {
        let t = QuicTransport::new().expect("创建传输层");
        assert!(!t.is_running());
        assert_eq!(t.connected_count(), 0);
        t.shutdown();
    }
}
