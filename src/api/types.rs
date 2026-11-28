//! 导出层的结构化数据类型。
//!
//! 返回给 Kotlin 的字段一律为本模块的 record / enum；对端线协议报文的序列化只在 Rust 进行，
//! 平台侧不再拼接或解析这些 JSON。

/// 设备列表条目。
#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceEntry {
    pub uuid: String,
    pub name: String,
    pub ip: String,
    pub port: i32,
    /// 带符号电量：正=充电，负=放电；绝对值大于 100 视为未知。
    pub battery: i32,
    pub device_type: String,
    pub last_seen: i64,
    pub connected: bool,
    pub paired: bool,
    pub online: bool,
    /// 电量百分比；未知时为 -1。
    pub battery_percent: i32,
    pub is_charging: bool,
    pub battery_unknown: bool,
    pub has_known_device_type: bool,
}

/// 超级岛入站报文。
#[derive(Debug, Clone, uniffi::Record)]
pub struct SuperIslandInbound {
    pub feature_id: String,
    pub package_name: String,
    pub app_name: String,
    pub title: Option<String>,
    pub text: Option<String>,
    pub param_v2_raw: Option<String>,
    /// 非空白图标键到 base64 图文的映射。
    pub pics: std::collections::HashMap<String, String>,
    pub is_end: bool,
    /// 由 uuid 与包名拼接，featureId 非空白时追加为第三段。
    pub source_key: String,
    /// 报文类型，如 `SUPERISLAND` / `SI_ACK`。
    pub message_type: String,
    /// 报文内容哈希，SI_ACK 与去重按此比对。
    pub hash: String,
    pub is_locked: bool,
}

/// 通知入站报文。
#[derive(Debug, Clone, uniffi::Record)]
pub struct NotificationInbound {
    pub package_name: Option<String>,
    pub app_name: Option<String>,
    pub title: Option<String>,
    pub text: Option<String>,
    /// 报文内时刻；缺省 0，由平台替换为当前时间。
    pub time: i64,
}

/// 媒体入站报文。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MediaInbound {
    pub media_type: Option<String>,
    pub package_name: Option<String>,
    pub app_name: Option<String>,
    pub title: Option<String>,
    pub text: Option<String>,
    pub cover_image: Option<String>,
    pub song_key: Option<String>,
    pub is_playing: bool,
    pub is_end: bool,
    pub time: i64,
    /// 1=正计时进行中，2=正计时暂停，0=不可推进。
    pub timer_type: i32,
    /// 位置归零时刻。
    pub timer_when: i64,
    /// 总时长。
    pub timer_total: i64,
    /// 采样时刻。
    pub timer_system_current: i64,
}

/// 被移除的锁屏占位。
#[derive(Debug, Clone, uniffi::Record)]
pub struct PlaceholderEntry {
    pub title: String,
    pub text: String,
}

/// 线协议报文：报文头与其序列化后的报文体。
#[derive(Debug, Clone, uniffi::Record)]
pub struct WireMessage {
    pub header: String,
    pub payload: String,
}

/// 本机通知新增报文的字段。
#[derive(Debug, Clone, uniffi::Record)]
pub struct LocalNotificationPayload {
    pub notification_key: String,
    pub time: i64,
    pub package_name: String,
    pub app_name: String,
    pub title: String,
    pub text: String,
    /// 为空时不写入报文。
    pub app_icon: String,
    pub is_locked: bool,
}

/// 聊天测试报文的字段。
#[derive(Debug, Clone, uniffi::Record)]
pub struct ChatPayload {
    pub package_name: String,
    pub app_name: String,
    pub title: String,
    pub text: String,
    pub time: i64,
}

/// 图标请求的入参。
#[derive(Debug, Clone, uniffi::Record)]
pub struct IconQuery {
    /// 待判定的包名。
    pub packages: Vec<String>,
    /// 本机已安装的包名。
    pub installed: Vec<String>,
    /// 本机已缓存图标的包名。
    pub cached: Vec<String>,
    /// 包名到来源设备 uuid 的关联。
    pub app_device: std::collections::HashMap<String, Vec<String>>,
    pub source_device_uuid: String,
    pub now_ms: i64,
}

/// 图标请求结果。
#[derive(Debug, Clone, uniffi::Record)]
pub struct IconRequest {
    /// 过滤后实际请求的包名；为空表示无需请求。
    pub package_names: Vec<String>,
    /// 已序列化的图标请求报文体。
    pub payload: String,
}

/// 图标响应中的单条图标。
#[derive(Debug, Clone, uniffi::Record)]
pub struct IconEntry {
    pub package_name: String,
    pub icon_data: String,
}

/// 图标响应。
#[derive(Debug, Clone, uniffi::Record)]
pub struct IconResponse {
    pub icons: Vec<IconEntry>,
    /// 对端无该图标的应用包名。
    pub missing: Vec<String>,
}

/// 应用列表条目。
#[derive(Debug, Clone, uniffi::Record)]
pub struct AppListEntry {
    pub package_name: String,
    pub app_name: String,
}

/// 应用列表响应。
#[derive(Debug, Clone, uniffi::Record)]
pub struct AppListResponse {
    pub apps: Vec<AppListEntry>,
    pub scope: String,
    pub total: i64,
}

/// 剪贴板发送结果。
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ClipboardSendOutcome {
    /// 已按目标设备入队。
    Sent,
    /// 未发送；reason 为判定原因。
    Skipped { reason: String },
    /// 内容超过阈值，转文件通道；kind 为 text 或 image。
    FileTransfer { kind: String },
}

/// 剪贴板接收结果。
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClipboardReceived {
    /// text 或 image。
    pub clipboard_type: String,
    pub content: String,
}

/// 待发送文件。
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileMeta {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub mime: String,
}

/// 文件发送结果。
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileOfferResult {
    pub ok: bool,
    pub xid: u32,
    pub transfer_id: String,
    pub error_code: Option<String>,
    pub message: Option<String>,
}

/// 进行中的文件传输。
#[derive(Debug, Clone, uniffi::Record)]
pub struct FileTransferEntry {
    pub xid: u32,
    /// out 或 in。
    pub direction: String,
    pub peer: String,
    pub kind: String,
    /// 出站传输为 0。
    pub done: u64,
    pub total: u64,
    pub archive: bool,
}

/// 设备密钥材料。
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceKey {
    pub remote_pub_key: String,
    pub aes_key_b64: String,
}

/// 单个设备的密钥档案条目。
#[derive(Debug, Clone, uniffi::Record)]
pub struct DeviceKeyArchive {
    pub uuid: String,
    pub key: DeviceKey,
}

/// 完整密钥档案。
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyArchive {
    pub local_private_key_pem: Option<String>,
    pub local_public_key_b64: Option<String>,
    pub devices: Vec<DeviceKeyArchive>,
}

/// 对端出示的长期公钥与已锁定公钥的关系。
#[derive(Debug, Clone, uniffi::Enum)]
pub enum PresentedKey {
    /// 该设备尚无锁定公钥。
    Unpaired,
    Matched,
    /// 已锁定公钥与出示值不同。
    Changed,
}
