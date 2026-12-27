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
    pub kind: String,
    pub ip: String,
    pub control_port: u16,
    pub protocol: String,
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
    pub stage: String,
    pub protocol: String,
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
            stage: String::new(),
            protocol: String::new(),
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
