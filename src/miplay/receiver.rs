//! FusionPlay 接收端适配：MiPlay、AirPlay 与 DLNA 的生命周期、控制和事件出口。

use std::net::Ipv4Addr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::types::MiPlayActionKind;

/// 跨进程重启保持稳定的三个 MiPlay 身份。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MiPlayIdentity {
    pub idm_instance_id: String,
    pub lyra_instance_id: String,
    pub media_device_id: String,
}

impl MiPlayIdentity {
    pub fn generate() -> Self {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut lyra = [0u8; 4];
        let mut media = [0u8; 6];
        rng.fill(&mut lyra);
        rng.fill(&mut media);
        Self {
            idm_instance_id: uuid::Uuid::new_v4().to_string(),
            lyra_instance_id: hex_upper(&lyra),
            media_device_id: hex_upper(&media),
        }
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{:02X}", byte);
    }
    out
}

/// 接收端启动参数；身份由 core 生成，名称由平台现有设备名方案传入。
#[derive(Debug, Clone)]
pub struct RunnableReceiverConfig {
    pub name: String,
    pub local_ip: Ipv4Addr,
    pub interface_name: String,
    pub output_device: Option<String>,
    pub identity: MiPlayIdentity,
    pub initial_volume_percent: u32,
}

pub type ReceiverEventSink = Arc<dyn Fn(serde_json::Value) + Send + Sync>;

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "android"))]
mod platform {
    use super::*;
    use fusionplay_core::{run_receiver, EventSink, Settings};
    use fusionplay_miplay_sdk::{
        MediaAction, MiPlayReceiver, ReceiverConfig, ReceiverController, ReceiverIdentity,
    };
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::thread::JoinHandle;

    pub struct ReceiverRuntime {
        _receiver: MiPlayReceiver,
        controller: ReceiverController,
        airplay_commands: Mutex<Option<tokio::sync::mpsc::UnboundedSender<String>>>,
        airplay_thread: Mutex<Option<JoinHandle<()>>>,
    }

    pub fn supported() -> bool {
        true
    }

    fn airplay_state_path() -> PathBuf {
        let directory = crate::persistence::Persistence::resolve_db_path()
            .ok()
            .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            .unwrap_or_else(std::env::temp_dir);
        directory.join("airplay-receiver-state.json")
    }

    pub fn start(
        config: RunnableReceiverConfig,
        events: ReceiverEventSink,
    ) -> Result<ReceiverRuntime, String> {
        let airplay_settings = Settings {
            name: config.name.clone(),
            pin: None,
            state_path: airplay_state_path(),
            output_device: config.output_device.clone(),
            airplay_enabled: true,
            dlna_enabled: true,
        };
        let device_id = config.identity.media_device_id.clone();
        let identity = ReceiverIdentity::new(
            config.identity.idm_instance_id,
            config.identity.lyra_instance_id,
            device_id.clone(),
        );
        let mut receiver_config = ReceiverConfig::new(
            config.name,
            identity,
            config.local_ip,
            config.interface_name,
        );
        receiver_config.output_device = config
            .output_device
            .filter(|value| !value.trim().is_empty());
        receiver_config.initial_volume_percent = config.initial_volume_percent.min(100);
        receiver_config.hardware_address = Some(device_id);
        let miplay_events = Arc::clone(&events);
        let receiver =
            MiPlayReceiver::start(receiver_config, Arc::new(move |value| miplay_events(value)))
                .map_err(|error| format!("{error:#}"))?;
        let controller = receiver.controller();
        let airplay_events = Arc::clone(&events);
        let event_sink = Arc::new(EventSink::with_callback(Arc::new(move |line: String| {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
                airplay_events(value);
            }
        })));
        let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel();
        let error_events = Arc::clone(&events);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("fusionplay-receiver")
            .build()
            .map_err(|error| {
                controller.stop();
                format!("无法启动 AirPlay/DLNA 运行时: {error}")
            })?;
        let thread = std::thread::Builder::new()
            .name("airplay-dlna-receiver".to_string())
            .spawn(move || {
                if let Err(error) =
                    runtime.block_on(run_receiver(airplay_settings, event_sink, command_rx))
                {
                    error_events(serde_json::json!({
                        "type": "error",
                        "message": format!("{error:#}"),
                    }));
                }
            })
            .map_err(|error| {
                controller.stop();
                format!("无法启动 AirPlay/DLNA 接收线程: {error}")
            })?;
        Ok(ReceiverRuntime {
            _receiver: receiver,
            controller,
            airplay_commands: Mutex::new(Some(command_tx)),
            airplay_thread: Mutex::new(Some(thread)),
        })
    }

    impl ReceiverRuntime {
        pub fn stop(&self) {
            self.controller.stop();
            if let Ok(mut guard) = self.airplay_commands.lock() {
                if let Some(command) = guard.take() {
                    let _ = command.send(r#"{"command":"shutdown"}"#.to_string());
                }
            }
            if let Ok(mut guard) = self.airplay_thread.lock() {
                if let Some(thread) = guard.take() {
                    let _ = thread.join();
                }
            }
        }

        pub fn send_action(
            &self,
            action: MiPlayActionKind,
            position_ms: u64,
        ) -> Result<(), String> {
            let action = match action {
                MiPlayActionKind::Toggle => MediaAction::Toggle,
                MiPlayActionKind::Pause => MediaAction::Pause,
                MiPlayActionKind::Resume => MediaAction::Resume,
                MiPlayActionKind::Previous => MediaAction::Previous,
                MiPlayActionKind::Next => MediaAction::Next,
                MiPlayActionKind::Seek => MediaAction::Seek(position_ms),
            };
            self.controller
                .send(action)
                .map_err(|error| format!("{error:#}"))
        }

        pub fn send_network_action(
            &self,
            source: &str,
            action: MiPlayActionKind,
            position_ms: u64,
        ) -> Result<(), String> {
            let command = match action {
                MiPlayActionKind::Toggle => "play_pause",
                MiPlayActionKind::Pause => "pause",
                MiPlayActionKind::Resume => "play",
                MiPlayActionKind::Previous => "previous_track",
                MiPlayActionKind::Next => "next_track",
                MiPlayActionKind::Seek => "seek",
            };
            let mut value = serde_json::json!({
                "command": command,
                "source": source,
            });
            if action == MiPlayActionKind::Seek {
                value["position_ms"] = serde_json::json!(position_ms);
            }
            self.send_network_command(value.to_string())
        }

        pub fn set_network_volume(&self, source: &str, percent: u32) -> Result<(), String> {
            let value = serde_json::json!({
                "command": "set_volume",
                "source": source,
                "position_ms": percent.min(100),
            });
            self.send_network_command(value.to_string())
        }

        pub fn takeover_miplay(&self) -> Result<(), String> {
            self.send_network_command(
                r#"{"command":"takeover","source":"xiaomi_miplay","media_kind":"audio"}"#
                    .to_string(),
            )
        }

        fn send_network_command(&self, line: String) -> Result<(), String> {
            let guard = self
                .airplay_commands
                .lock()
                .map_err(|_| "AirPlay/DLNA 命令锁不可用".to_string())?;
            let Some(command) = guard.as_ref() else {
                return Err("AirPlay/DLNA 接收端未运行".to_string());
            };
            command
                .send(line)
                .map_err(|_| "AirPlay/DLNA 接收端已停止".to_string())
        }

        pub fn set_volume(&self, percent: u32) -> Result<(), String> {
            self.controller
                .set_volume(percent.min(100) as u8)
                .map_err(|error| format!("{error:#}"))
        }

        pub fn suspend_output(&self) {
            self.controller.suspend_output();
        }

        pub fn resume_output(&self) {
            self.controller.resume_output();
        }
    }

    impl Drop for ReceiverRuntime {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "android")))]
mod platform {
    use super::*;

    pub struct ReceiverRuntime;

    pub fn supported() -> bool {
        false
    }

    pub fn start(
        _config: RunnableReceiverConfig,
        _events: ReceiverEventSink,
    ) -> Result<ReceiverRuntime, String> {
        Err("当前平台不支持音视频接收端".to_string())
    }

    impl ReceiverRuntime {
        pub fn stop(&self) {}

        pub fn send_action(
            &self,
            _action: MiPlayActionKind,
            _position_ms: u64,
        ) -> Result<(), String> {
            Err("当前平台不支持接收端".to_string())
        }

        pub fn send_network_action(
            &self,
            _source: &str,
            _action: MiPlayActionKind,
            _position_ms: u64,
        ) -> Result<(), String> {
            Err("当前平台不支持接收端".to_string())
        }

        pub fn set_network_volume(&self, _source: &str, _percent: u32) -> Result<(), String> {
            Err("当前平台不支持接收端".to_string())
        }

        pub fn takeover_miplay(&self) -> Result<(), String> {
            Err("当前平台不支持接收端".to_string())
        }

        pub fn set_volume(&self, _percent: u32) -> Result<(), String> {
            Err("当前平台不支持接收端".to_string())
        }

        pub fn suspend_output(&self) {}

        pub fn resume_output(&self) {}
    }
}

pub use platform::{start as start_receiver, supported as receiver_supported, ReceiverRuntime};
