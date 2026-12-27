//! MiPlay 音频子系统。

mod discovery;
mod dlna;
mod manager;
mod receiver;
mod types;

pub use manager::{ConfigSink, MiPlayManager};
pub use receiver::MiPlayIdentity;
pub use types::{
    MiPlayActionKind, MiPlayAudioFormat, MiPlayDevice, MiPlayDeviceKind, MiPlayEvent,
    MiPlayEventKind, MiPlayFailure, MiPlayPhase, MiPlayProtocol, MiPlayReceiverConfig,
    MiPlayReceiverStage, MiPlayReceiverState, MiPlaySnapshot,
};
