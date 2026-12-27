//! MiPlay 音频子系统。

mod dlna;
mod manager;
mod receiver;
mod types;

pub use manager::{ConfigSink, MiPlayManager};
pub use receiver::MiPlayIdentity;
pub use types::{
    MiPlayActionKind, MiPlayAudioFormat, MiPlayDevice, MiPlayEvent, MiPlayEventKind, MiPlayFailure,
    MiPlayPhase, MiPlayReceiverConfig, MiPlayReceiverState, MiPlaySnapshot,
};
