//! MiPlay 音频的导出类型与进程内模型。

/// 当前 MiPlay 音频会话阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MiPlayPhase {
    Idle,
    Discovering,
    Connecting,
    Streaming,
    Receiving,
    Stopping,
    Error,
}

/// 发现到的音频设备类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Enum)]
pub enum MiPlayDeviceKind {
    Speaker,
    Television,
    DisplaySpeaker,
    Tablet,
    Vehicle,
    Renderer,
    #[default]
    Unknown,
}

/// 音频承载体协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Enum)]
pub enum MiPlayProtocol {
    #[default]
    Unknown,
    MiPlay,
    MiConnect,
    AirPlay,
    Dlna,
}

impl MiPlayProtocol {
    pub const fn as_wire(self) -> &'static str {
        match self {
            Self::MiPlay => "miplay",
            Self::MiConnect => "mi-connect",
            Self::AirPlay => "airplay",
            Self::Dlna => "dlna",
            Self::Unknown => "",
        }
    }

    pub fn from_source(value: &str) -> Self {
        match value {
            "miplay" => Self::MiPlay,
            "mi-connect" => Self::MiConnect,
            "airplay" => Self::AirPlay,
            "dlna" => Self::Dlna,
            _ => Self::Unknown,
        }
    }
}

/// 接收端当前阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Enum)]
pub enum MiPlayReceiverStage {
    #[default]
    Unknown,
    Starting,
    ReceiverReady,
    TransportConnected,
    SecureChannelEstablished,
    IdentityExchanged,
    CapabilitiesExchanged,
    MediaSessionEstablished,
    TransportDisconnected,
}

impl MiPlayReceiverStage {
    pub const fn is_starting(self) -> bool {
        matches!(self, Self::Starting | Self::Unknown)
    }

    pub fn from_event(value: &str) -> Self {
        match value {
            "starting" => Self::Starting,
            "receiver_ready" => Self::ReceiverReady,
            "transport_connected" => Self::TransportConnected,
            "secure_channel_established" => Self::SecureChannelEstablished,
            "identity_exchanged" => Self::IdentityExchanged,
            "capabilities_exchanged" => Self::CapabilitiesExchanged,
            "media_session_established" => Self::MediaSessionEstablished,
            "transport_disconnected" => Self::TransportDisconnected,
            _ => Self::Unknown,
        }
    }
}

/// 事件类别；事件记录按类别携带对应字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MiPlayEventKind {
    DevicesChanged,
    PhaseChanged,
    FormatNegotiated,
    ReceiverChanged,
    Error,
}

/// 接收端可执行的媒体控制动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MiPlayActionKind {
    Toggle,
    Pause,
    Resume,
    Previous,
    Next,
    Seek,
}

/// 命令失败的结构化描述。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlayFailure {
    pub code: String,
    pub message: String,
}

impl MiPlayFailure {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for MiPlayFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// 发现到的 MiPlay 目标。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlayDevice {
    pub id: String,
    pub name: String,
    pub kind: MiPlayDeviceKind,
    pub ip: String,
    pub control_port: u16,
    pub protocol: MiPlayProtocol,
}

/// 协商后由发送端生成的音频格式。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlayAudioFormat {
    pub codec: String,
    pub sample_rate: u32,
    pub channels: u32,
    pub bits_per_sample: u32,
}

/// 接收端启动参数。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlayReceiverConfig {
    pub name: String,
    pub local_ip: String,
    pub interface_name: String,
    pub output_device: Option<String>,
}

/// 接收端对外可观察状态。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlayReceiverState {
    pub stage: MiPlayReceiverStage,
    pub protocol: MiPlayProtocol,
    pub connected: bool,
    pub playable: bool,
    pub playing: bool,
    pub session_active: bool,
    pub output_suspended: bool,
    pub source_name: Option<String>,
    pub remote: Option<String>,
    pub track_id: Option<String>,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub artwork: Option<String>,
    pub duration_ms: i64,
    pub position_ms: i64,
    pub volume: u32,
}

impl Default for MiPlayReceiverState {
    fn default() -> Self {
        Self {
            stage: MiPlayReceiverStage::Unknown,
            protocol: MiPlayProtocol::Unknown,
            connected: false,
            playable: false,
            playing: false,
            session_active: false,
            output_suspended: false,
            source_name: None,
            remote: None,
            track_id: None,
            title: None,
            artist: None,
            album: None,
            artwork: None,
            duration_ms: 0,
            position_ms: 0,
            volume: 50,
        }
    }
}

/// 当前完整快照，供界面恢复状态。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlaySnapshot {
    pub phase: MiPlayPhase,
    pub devices: Vec<MiPlayDevice>,
    pub selected_device_id: Option<String>,
    pub format: Option<MiPlayAudioFormat>,
    pub receiver: Option<MiPlayReceiverState>,
    pub last_error: Option<MiPlayFailure>,
    pub dropped_audio_chunks: u64,
}

/// 类型化事件；字段按 `kind` 取值填充。
#[derive(Debug, Clone, uniffi::Record)]
pub struct MiPlayEvent {
    pub kind: MiPlayEventKind,
    pub phase: Option<MiPlayPhase>,
    pub devices: Vec<MiPlayDevice>,
    pub device: Option<MiPlayDevice>,
    pub format: Option<MiPlayAudioFormat>,
    pub receiver: Option<MiPlayReceiverState>,
    pub error: Option<MiPlayFailure>,
}

impl MiPlayEvent {
    pub fn phase(kind: MiPlayEventKind, phase: MiPlayPhase) -> Self {
        Self {
            kind,
            phase: Some(phase),
            devices: Vec::new(),
            device: None,
            format: None,
            receiver: None,
            error: None,
        }
    }
}
