//! MiPlay 音频会话：发现、发送编排、接收生命周期与事件分发。

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::discovery::{discover_mdns_services, MdnsServiceRecord};
use miplay_core::audio_formats::AudioCodecPreference;
use miplay_core::session::{EngineState, MiPlayStreamEngine};
use miplay_core::DlnaHttpStreamServer;
use rusty_aac::{AacEncoder, AacEncoderConfig};

use super::dlna::{self, DlnaRenderer, DlnaTransportCommand};
use super::receiver::{
    receiver_supported, start_receiver, MiPlayIdentity, ReceiverEventSink, ReceiverRuntime,
    RunnableReceiverConfig,
};
use super::types::{
    MiPlayActionKind, MiPlayAudioFormat, MiPlayDevice, MiPlayDeviceKind, MiPlayEvent,
    MiPlayEventKind, MiPlayFailure, MiPlayPhase, MiPlayProtocol, MiPlayReceiverConfig,
    MiPlayReceiverStage, MiPlayReceiverState, MiPlaySnapshot,
};

const CONTROL_PORT: u16 = 8899;
const MAX_RECEIVER_VOLUME: u32 = 100;
const PCM_QUEUE_CAPACITY: usize = 64;

pub type ConfigSink = Arc<dyn Fn(&str, String) + Send + Sync>;

pub struct MiPlayManager {
    inner: Arc<Inner>,
}

struct Inner {
    data: Mutex<Data>,
    config_sink: Option<ConfigSink>,
}

struct Data {
    generation: u64,
    snapshot: MiPlaySnapshot,
    discovery_cancel: Option<Arc<AtomicBool>>,
    sender: Option<SenderHandle>,
    receiver: Option<Arc<ReceiverRuntime>>,
    receiver_cancel: Option<Arc<AtomicBool>>,
}

struct SenderHandle {
    generation: u64,
    tx: SyncSender<SenderCommand>,
    cancel: Arc<AtomicBool>,
}

enum SenderCommand {
    Pcm {
        sample_rate: u32,
        channels: u16,
        data: Vec<u8>,
    },
    Pause,
    Resume,
    Volume(u32),
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SenderCodec {
    Lpcm,
    Aac,
}

impl MiPlayManager {
    pub fn new(config_sink: Option<ConfigSink>) -> Self {
        Self {
            inner: Arc::new(Inner {
                data: Mutex::new(Data {
                    generation: 0,
                    snapshot: MiPlaySnapshot {
                        phase: MiPlayPhase::Idle,
                        devices: Vec::new(),
                        selected_device_id: None,
                        format: None,
                        receiver: None,
                        last_error: None,
                        dropped_audio_chunks: 0,
                    },
                    discovery_cancel: None,
                    sender: None,
                    receiver: None,
                    receiver_cancel: None,
                }),
                config_sink,
            }),
        }
    }

    pub fn snapshot(&self) -> MiPlaySnapshot {
        lock_data(&self.inner).snapshot.clone()
    }

    pub fn start_discovery(&self) -> Option<MiPlayFailure> {
        let event;
        {
            let mut data = lock_data(&self.inner);
            match data.snapshot.phase {
                MiPlayPhase::Idle | MiPlayPhase::Error => {}
                MiPlayPhase::Discovering => return None,
                _ => return Some(busy_failure()),
            }
            data.generation = data.generation.wrapping_add(1);
            let generation = data.generation;
            data.snapshot.phase = MiPlayPhase::Discovering;
            data.snapshot.devices.clear();
            data.snapshot.last_error = None;
            let cancel = Arc::new(AtomicBool::new(false));
            data.discovery_cancel = Some(Arc::clone(&cancel));
            let inner = Arc::clone(&self.inner);
            let spawn = thread::Builder::new()
                .name("miplay-discovery".to_string())
                .spawn(move || discovery_worker(inner, generation, cancel));
            if let Err(error) = spawn {
                data.snapshot.phase = MiPlayPhase::Error;
                data.snapshot.last_error =
                    Some(MiPlayFailure::new("discovery_failed", error.to_string()));
                data.generation = data.generation.wrapping_add(1);
                return Some(
                    data.snapshot
                        .last_error
                        .clone()
                        .unwrap_or_else(|| MiPlayFailure::new("discovery_failed", "启动发现失败")),
                );
            }
            event = MiPlayEvent::phase(MiPlayEventKind::PhaseChanged, MiPlayPhase::Discovering);
        }
        emit(event);
        None
    }

    pub fn stop_discovery(&self) {
        let event = {
            let mut data = lock_data(&self.inner);
            if data.snapshot.phase != MiPlayPhase::Discovering {
                return;
            }
            if let Some(cancel) = data.discovery_cancel.take() {
                cancel.store(true, Ordering::Release);
            }
            data.generation = data.generation.wrapping_add(1);
            data.snapshot.phase = MiPlayPhase::Idle;
            data.snapshot.devices.clear();
            Some(MiPlayEvent::phase(
                MiPlayEventKind::PhaseChanged,
                MiPlayPhase::Idle,
            ))
        };
        if let Some(event) = event {
            emit(event);
        }
    }

    pub fn start_send(&self, device_id: &str) -> Option<MiPlayFailure> {
        let target = {
            let data = lock_data(&self.inner);
            match data.snapshot.phase {
                MiPlayPhase::Idle | MiPlayPhase::Discovering | MiPlayPhase::Error => {}
                _ => return Some(busy_failure()),
            }
            data.snapshot
                .devices
                .iter()
                .find(|device| device.id == device_id)
                .cloned()
        };
        let Some(target) = target else {
            return Some(MiPlayFailure::new(
                "invalid_device",
                "未找到所选 MiPlay 设备",
            ));
        };
        self.start_send_target(target)
    }

    /// 使用调用方保存的设备快照开始发送，不依赖当前发现列表。
    pub fn start_send_target(&self, target: MiPlayDevice) -> Option<MiPlayFailure> {
        let event;
        {
            let mut data = lock_data(&self.inner);
            match data.snapshot.phase {
                MiPlayPhase::Idle | MiPlayPhase::Error => {}
                MiPlayPhase::Discovering => {
                    if let Some(cancel) = data.discovery_cancel.take() {
                        cancel.store(true, Ordering::Release);
                    }
                }
                _ => return Some(busy_failure()),
            }
            data.generation = data.generation.wrapping_add(1);
            let generation = data.generation;
            let cancel = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(PCM_QUEUE_CAPACITY);
            data.sender = Some(SenderHandle {
                generation,
                tx,
                cancel: Arc::clone(&cancel),
            });
            data.snapshot.phase = MiPlayPhase::Connecting;
            data.snapshot.selected_device_id = Some(target.id.clone());
            data.snapshot.format = None;
            data.snapshot.last_error = None;
            data.receiver = None;
            let inner = Arc::clone(&self.inner);
            let target_id = target.id.clone();
            let spawn = thread::Builder::new()
                .name("miplay-sender".to_string())
                .spawn(move || {
                    let result = sender_worker(inner, generation, target, rx, cancel);
                    if let Err(error) = result {
                        log::debug!("MiPlay 发送 {} 结束: {}", target_id, error);
                    }
                });
            if let Err(error) = spawn {
                data.sender = None;
                data.generation = data.generation.wrapping_add(1);
                data.snapshot.phase = MiPlayPhase::Error;
                data.snapshot.last_error = Some(MiPlayFailure::new("internal", error.to_string()));
                return data.snapshot.last_error.clone();
            }
            event = MiPlayEvent::phase(MiPlayEventKind::PhaseChanged, MiPlayPhase::Connecting);
        }
        emit(event);
        None
    }

    pub fn push_pcm(
        &self,
        sample_rate: u32,
        channels: u16,
        pcm16_le: Vec<u8>,
    ) -> Option<MiPlayFailure> {
        if !(8000..=192000).contains(&sample_rate) {
            return Some(MiPlayFailure::new("invalid_audio", "不支持的采集采样率"));
        }
        if channels != 1 && channels != 2 {
            return Some(MiPlayFailure::new(
                "invalid_audio",
                "只支持单声道或双声道 PCM",
            ));
        }
        if pcm16_le.is_empty() || pcm16_le.len() % 2 != 0 {
            return Some(MiPlayFailure::new(
                "invalid_audio",
                "PCM 数据为空或长度不是 16 位对齐",
            ));
        }
        let tx = {
            let data = lock_data(&self.inner);
            if data.snapshot.phase != MiPlayPhase::Streaming {
                return Some(MiPlayFailure::new(
                    "invalid_state",
                    "MiPlay 发送会话尚未进入传输阶段",
                ));
            }
            match data.sender.as_ref() {
                Some(sender) => sender.tx.clone(),
                None => return Some(MiPlayFailure::new("invalid_state", "MiPlay 发送会话不可用")),
            }
        };
        match tx.try_send(SenderCommand::Pcm {
            sample_rate,
            channels,
            data: pcm16_le,
        }) {
            Ok(()) => None,
            Err(mpsc::TrySendError::Full(_)) => {
                let mut data = lock_data(&self.inner);
                data.snapshot.dropped_audio_chunks =
                    data.snapshot.dropped_audio_chunks.saturating_add(1);
                None
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                Some(MiPlayFailure::new("invalid_state", "MiPlay 发送会话已结束"))
            }
        }
    }

    pub fn sender_pause(&self) -> Option<MiPlayFailure> {
        self.send_sender_command(SenderCommand::Pause, "暂停")
    }

    pub fn sender_resume(&self) -> Option<MiPlayFailure> {
        self.send_sender_command(SenderCommand::Resume, "恢复")
    }

    pub fn sender_set_volume(&self, volume: u32) -> Option<MiPlayFailure> {
        if volume > MAX_RECEIVER_VOLUME {
            return Some(MiPlayFailure::new("invalid_argument", "音量超出范围"));
        }
        self.send_sender_command(SenderCommand::Volume(volume), "设置音量")
    }

    fn send_sender_command(&self, command: SenderCommand, label: &str) -> Option<MiPlayFailure> {
        let tx = {
            let data = lock_data(&self.inner);
            if data.snapshot.phase != MiPlayPhase::Streaming {
                return Some(MiPlayFailure::new(
                    "invalid_state",
                    format!("MiPlay 发送会话尚未进入传输阶段，无法{}", label),
                ));
            }
            match data.sender.as_ref() {
                Some(sender) => sender.tx.clone(),
                None => return Some(busy_failure()),
            }
        };
        match tx.try_send(command) {
            Ok(()) => None,
            Err(mpsc::TrySendError::Full(_)) => {
                Some(MiPlayFailure::new("queue_busy", "MiPlay 发送队列已满"))
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                Some(MiPlayFailure::new("invalid_state", "MiPlay 发送会话已结束"))
            }
        }
    }

    pub fn stop_send(&self) {
        let event = {
            let mut data = lock_data(&self.inner);
            let active = data.sender.as_ref().is_some_and(|sender| {
                matches!(
                    data.snapshot.phase,
                    MiPlayPhase::Connecting | MiPlayPhase::Streaming
                ) && sender.generation == data.generation
            });
            if !active {
                return;
            }
            if let Some(sender) = data.sender.as_ref() {
                sender.cancel.store(true, Ordering::Release);
                let _ = sender.tx.try_send(SenderCommand::Stop);
            }
            data.snapshot.phase = MiPlayPhase::Stopping;
            Some(MiPlayEvent::phase(
                MiPlayEventKind::PhaseChanged,
                MiPlayPhase::Stopping,
            ))
        };
        if let Some(event) = event {
            emit(event);
        }
    }

    pub fn start_receive(
        &self,
        config: MiPlayReceiverConfig,
        identity: MiPlayIdentity,
        initial_volume_percent: u32,
    ) -> Option<MiPlayFailure> {
        if !receiver_supported() {
            return Some(MiPlayFailure::new(
                "platform_unsupported",
                "当前平台不支持 MiPlay 接收端",
            ));
        }
        let name = config.name.trim().to_string();
        if name.is_empty() {
            return Some(MiPlayFailure::new("invalid_config", "接收端名称不能为空"));
        }
        let Ok(local_ip) = config.local_ip.parse::<Ipv4Addr>() else {
            return Some(MiPlayFailure::new(
                "invalid_config",
                "本机局域网 IPv4 地址无效",
            ));
        };
        if local_ip.is_unspecified() {
            return Some(MiPlayFailure::new(
                "invalid_config",
                "必须选择具体的局域网 IPv4 地址",
            ));
        }
        if config.interface_name.trim().is_empty() {
            return Some(MiPlayFailure::new("invalid_config", "网络接口名称不能为空"));
        }
        let volume = initial_volume_percent.min(MAX_RECEIVER_VOLUME);
        let event;
        {
            let mut data = lock_data(&self.inner);
            match data.snapshot.phase {
                MiPlayPhase::Idle => {}
                _ => return Some(busy_failure()),
            }
            data.generation = data.generation.wrapping_add(1);
            let generation = data.generation;
            let cancel = Arc::new(AtomicBool::new(false));
            data.receiver_cancel = Some(Arc::clone(&cancel));
            data.snapshot.phase = MiPlayPhase::Connecting;
            data.snapshot.last_error = None;
            data.snapshot.selected_device_id = None;
            data.snapshot.format = None;
            let mut receiver = MiPlayReceiverState::default();
            receiver.volume = volume;
            receiver.stage = MiPlayReceiverStage::Starting;
            data.snapshot.receiver = Some(receiver);
            let inner = Arc::clone(&self.inner);
            let runnable = RunnableReceiverConfig {
                name,
                local_ip,
                interface_name: config.interface_name.clone(),
                output_device: config.output_device.clone(),
                identity,
                initial_volume_percent: volume,
            };
            let spawn = thread::Builder::new()
                .name("miplay-receiver-start".to_string())
                .spawn(move || {
                    receiver_worker(inner, generation, runnable, cancel);
                });
            if let Err(error) = spawn {
                data.receiver = None;
                data.receiver_cancel = None;
                data.generation = data.generation.wrapping_add(1);
                data.snapshot.phase = MiPlayPhase::Error;
                data.snapshot.last_error = Some(MiPlayFailure::new("internal", error.to_string()));
                return data.snapshot.last_error.clone();
            }
            event = MiPlayEvent::phase(MiPlayEventKind::PhaseChanged, MiPlayPhase::Connecting);
        }
        emit(event);
        None
    }

    pub fn stop_receive(&self) {
        let mut runtime = None;
        let mut phase_event = None;
        let completing_stop = {
            let mut data = lock_data(&self.inner);
            let starting = data.receiver_cancel.is_some();
            if starting {
                if let Some(cancel) = data.receiver_cancel.as_ref() {
                    cancel.store(true, Ordering::Release);
                }
                if matches!(
                    data.snapshot.phase,
                    MiPlayPhase::Connecting | MiPlayPhase::Receiving
                ) {
                    data.snapshot.phase = MiPlayPhase::Stopping;
                    phase_event = Some(MiPlayEvent::phase(
                        MiPlayEventKind::PhaseChanged,
                        MiPlayPhase::Stopping,
                    ));
                }
                false
            } else if data.receiver.is_some() {
                runtime = data.receiver.take();
                data.generation = data.generation.wrapping_add(1);
                data.snapshot.phase = MiPlayPhase::Stopping;
                phase_event = Some(MiPlayEvent::phase(
                    MiPlayEventKind::PhaseChanged,
                    MiPlayPhase::Stopping,
                ));
                true
            } else {
                false
            }
        };
        if let Some(event) = phase_event {
            emit(event);
        }
        if let Some(runtime) = runtime {
            runtime.stop();
            drop(runtime);
        }
        if completing_stop {
            let event = {
                let mut data = lock_data(&self.inner);
                if data.snapshot.phase != MiPlayPhase::Stopping {
                    return;
                }
                data.generation = data.generation.wrapping_add(1);
                data.snapshot.phase = MiPlayPhase::Idle;
                data.snapshot.receiver = None;
                data.snapshot.last_error = None;
                MiPlayEvent::phase(MiPlayEventKind::PhaseChanged, MiPlayPhase::Idle)
            };
            emit(event);
        }
    }

    pub fn receiver_action(
        &self,
        action: MiPlayActionKind,
        position_ms: u64,
    ) -> Option<MiPlayFailure> {
        let (runtime, protocol) = {
            let data = lock_data(&self.inner);
            if data.snapshot.phase != MiPlayPhase::Receiving {
                return Some(MiPlayFailure::new("invalid_state", "MiPlay 接收端尚未就绪"));
            }
            let protocol = data
                .snapshot
                .receiver
                .as_ref()
                .map(|receiver| receiver.protocol)
                .unwrap_or(MiPlayProtocol::Unknown);
            match data.receiver.as_ref() {
                Some(runtime) => (Arc::clone(runtime), protocol),
                None => return Some(busy_failure()),
            }
        };
        let result = if matches!(protocol, MiPlayProtocol::AirPlay | MiPlayProtocol::Dlna) {
            runtime.send_network_action(protocol.as_wire(), action, position_ms)
        } else {
            runtime.send_action(action, position_ms)
        };
        result
            .map_err(|message| MiPlayFailure::new("receiver_control_failed", message))
            .err()
    }

    pub fn receiver_set_volume(&self, percent: u32) -> Option<MiPlayFailure> {
        if percent > MAX_RECEIVER_VOLUME {
            return Some(MiPlayFailure::new("invalid_argument", "音量超出范围"));
        }
        let (runtime, protocol) = {
            let data = lock_data(&self.inner);
            match data.receiver.as_ref() {
                Some(runtime) if data.snapshot.phase == MiPlayPhase::Receiving => {
                    let protocol = data
                        .snapshot
                        .receiver
                        .as_ref()
                        .map(|receiver| receiver.protocol)
                        .unwrap_or(MiPlayProtocol::Unknown);
                    (Arc::clone(runtime), protocol)
                }
                _ => return Some(busy_failure()),
            }
        };
        let result = if matches!(protocol, MiPlayProtocol::AirPlay | MiPlayProtocol::Dlna) {
            runtime.set_network_volume(protocol.as_wire(), percent)
        } else {
            runtime.set_volume(percent)
        };
        if let Err(message) = result {
            return Some(MiPlayFailure::new("receiver_control_failed", message));
        }
        let event = {
            let mut data = lock_data(&self.inner);
            if let Some(receiver) = data.snapshot.receiver.as_mut() {
                receiver.volume = percent;
            }
            receiver_changed_event(&data)
        };
        persist_value(&self.inner, "miplay_receiver_volume", percent.to_string());
        if let Some(event) = event {
            emit(event);
        }
        None
    }

    pub fn receiver_suspend_output(&self) {
        self.set_output_suspended(true);
    }

    pub fn receiver_resume_output(&self) {
        self.set_output_suspended(false);
    }

    fn set_output_suspended(&self, suspended: bool) {
        let (runtime, protocol) = {
            let mut data = lock_data(&self.inner);
            let runtime = match data.receiver.as_ref() {
                Some(runtime) => Arc::clone(runtime),
                None => return,
            };
            let protocol = data
                .snapshot
                .receiver
                .as_ref()
                .map(|receiver| receiver.protocol)
                .unwrap_or(MiPlayProtocol::Unknown);
            if let Some(receiver) = data.snapshot.receiver.as_mut() {
                receiver.output_suspended = suspended;
            }
            (runtime, protocol)
        };
        if matches!(protocol, MiPlayProtocol::AirPlay | MiPlayProtocol::Dlna) {
            let action = if suspended {
                MiPlayActionKind::Pause
            } else {
                MiPlayActionKind::Resume
            };
            let _ = runtime.send_network_action(protocol.as_wire(), action, 0);
        } else if suspended {
            runtime.suspend_output();
        } else {
            runtime.resume_output();
        }
        let event = {
            let data = lock_data(&self.inner);
            receiver_changed_event(&data)
        };
        if let Some(event) = event {
            emit(event);
        }
    }

    pub fn shutdown(&self) {
        let runtime;
        {
            let mut data = lock_data(&self.inner);
            if let Some(cancel) = data.discovery_cancel.take() {
                cancel.store(true, Ordering::Release);
            }
            if let Some(cancel) = data.receiver_cancel.take() {
                cancel.store(true, Ordering::Release);
            }
            if let Some(sender) = data.sender.take() {
                sender.cancel.store(true, Ordering::Release);
                let _ = sender.tx.try_send(SenderCommand::Stop);
            }
            runtime = data.receiver.take();
            data.generation = data.generation.wrapping_add(1);
            data.snapshot.phase = MiPlayPhase::Idle;
            data.snapshot.format = None;
            data.snapshot.receiver = None;
        }
        if let Some(runtime) = runtime {
            runtime.stop();
        }
    }
}

impl Drop for MiPlayManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock_data(inner: &Arc<Inner>) -> std::sync::MutexGuard<'_, Data> {
    inner
        .data
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn busy_failure() -> MiPlayFailure {
    MiPlayFailure::new("busy", "已有 MiPlay 音频会话或当前阶段不允许该操作")
}

fn emit(event: MiPlayEvent) {
    crate::api::callbacks::emit_miplay_event(event);
}

fn persist_value(inner: &Arc<Inner>, key: &str, value: String) {
    if let Some(sink) = inner.config_sink.as_ref() {
        sink(key, value);
    }
}

fn phase_event(kind: MiPlayEventKind, phase: MiPlayPhase) -> MiPlayEvent {
    MiPlayEvent::phase(kind, phase)
}

fn receiver_changed_event(data: &Data) -> Option<MiPlayEvent> {
    data.snapshot.receiver.as_ref().map(|receiver| MiPlayEvent {
        kind: MiPlayEventKind::ReceiverChanged,
        phase: Some(data.snapshot.phase),
        devices: Vec::new(),
        device: None,
        format: None,
        receiver: Some(receiver.clone()),
        error: None,
    })
}

fn error_event(phase: MiPlayPhase, failure: MiPlayFailure) -> MiPlayEvent {
    MiPlayEvent {
        kind: MiPlayEventKind::Error,
        phase: Some(phase),
        devices: Vec::new(),
        device: None,
        format: None,
        receiver: None,
        error: Some(failure),
    }
}

fn same_devices(left: &[MiPlayDevice], right: &[MiPlayDevice]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right.iter()).all(|(a, b)| {
            a.id == b.id
                && a.name == b.name
                && a.kind == b.kind
                && a.ip == b.ip
                && a.control_port == b.control_port
                && a.protocol == b.protocol
        })
}

fn discovery_worker(inner: Arc<Inner>, generation: u64, cancel: Arc<AtomicBool>) {
    while !cancel.load(Ordering::Acquire) {
        let mut found: BTreeMap<String, MiPlayDevice> = BTreeMap::new();
        for (service, timeout) in [
            ("_miplay._tcp.local.", 600u64),
            ("_mi-connect._udp.local.", 350u64),
        ] {
            if cancel.load(Ordering::Acquire) {
                return;
            }
            let records = discover_mdns_services(service, timeout);
            merge_records(&mut found, service, &records);
        }
        if cancel.load(Ordering::Acquire) {
            return;
        }
        let renderers = dlna::discover_renderers(700);
        for renderer in renderers {
            merge_dlna_device(&mut found, renderer);
        }
        let devices: Vec<MiPlayDevice> = found.into_values().collect();
        let event = {
            let mut data = lock_data(&inner);
            if data.generation != generation || data.snapshot.phase != MiPlayPhase::Discovering {
                return;
            }
            if !same_devices(&data.snapshot.devices, &devices) {
                data.snapshot.devices = devices.clone();
                Some(MiPlayEvent {
                    kind: MiPlayEventKind::DevicesChanged,
                    phase: Some(MiPlayPhase::Discovering),
                    devices,
                    device: None,
                    format: None,
                    receiver: None,
                    error: None,
                })
            } else {
                None
            }
        };
        if let Some(event) = event {
            emit(event);
        }
        for _ in 0..10 {
            if cancel.load(Ordering::Acquire) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

fn merge_records(
    found: &mut BTreeMap<String, MiPlayDevice>,
    service: &str,
    records: &[MdnsServiceRecord],
) {
    let hint = if service.contains("_mi-connect") {
        "mi-connect"
    } else {
        "miplay"
    };
    for record in records {
        let Some(ip) = record.ipv4 else {
            continue;
        };
        let ip_key = ip.to_string();
        if found.contains_key(&ip_key) {
            continue;
        }
        let txt = |key: &str| {
            record
                .txt
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, value)| value.trim())
                .filter(|value| !value.is_empty())
        };
        let name = txt("name").map(str::to_string).unwrap_or_else(|| {
            record
                .instance_name
                .split('.')
                .next()
                .unwrap_or("MiPlay 设备")
                .to_string()
        });
        let kind = txt("dev")
            .map(device_kind_name)
            .unwrap_or(MiPlayDeviceKind::Unknown);
        let control_port = if hint == "miplay" && record.port != 0 {
            record.port
        } else {
            CONTROL_PORT
        };
        let id = format!("{}|{}", hint, record.instance_name);
        let protocol = if hint == "mi-connect" {
            MiPlayProtocol::MiConnect
        } else {
            MiPlayProtocol::MiPlay
        };
        found.insert(
            ip_key,
            MiPlayDevice {
                id,
                name,
                kind,
                ip: ip.to_string(),
                control_port,
                protocol,
            },
        );
    }
}

fn device_kind_name(value: &str) -> MiPlayDeviceKind {
    match value.trim() {
        "2" => MiPlayDeviceKind::Television,
        "4" => MiPlayDeviceKind::Speaker,
        "5" => MiPlayDeviceKind::Vehicle,
        "16" => MiPlayDeviceKind::DisplaySpeaker,
        "18" => MiPlayDeviceKind::Tablet,
        _ => MiPlayDeviceKind::Unknown,
    }
}

fn merge_dlna_device(found: &mut BTreeMap<String, MiPlayDevice>, renderer: DlnaRenderer) {
    let key = renderer.ip.to_string();
    if found.contains_key(&key) {
        return;
    }
    found.insert(
        key.clone(),
        MiPlayDevice {
            id: format!("dlna|{}", key),
            name: renderer.name,
            kind: MiPlayDeviceKind::Renderer,
            ip: key,
            control_port: 0,
            protocol: MiPlayProtocol::Dlna,
        },
    );
}

fn local_ip_for(target: Ipv4Addr) -> Result<Ipv4Addr, MiPlayFailure> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .map_err(|error| MiPlayFailure::new("network_failed", error.to_string()))?;
    socket
        .connect((target, 9))
        .map_err(|error| MiPlayFailure::new("network_failed", error.to_string()))?;
    let address = socket
        .local_addr()
        .map_err(|error| MiPlayFailure::new("network_failed", error.to_string()))?;
    match address {
        std::net::SocketAddr::V4(value) if !value.ip().is_unspecified() => Ok(*value.ip()),
        _ => Err(MiPlayFailure::new(
            "no_lan_interface",
            "无法确定本机局域网 IPv4 地址",
        )),
    }
}

fn sender_worker(
    inner: Arc<Inner>,
    generation: u64,
    target: MiPlayDevice,
    rx: Receiver<SenderCommand>,
    cancel: Arc<AtomicBool>,
) -> Result<(), MiPlayFailure> {
    if target.protocol == MiPlayProtocol::Dlna {
        let result = run_dlna_sender(&inner, generation, target, rx, cancel);
        finish_sender(&inner, generation, result);
        return Ok(());
    }
    let target_ip = target
        .ip
        .parse::<Ipv4Addr>()
        .map_err(|_| MiPlayFailure::new("invalid_device", "MiPlay 目标 IPv4 地址无效"))?;
    let local_ip = local_ip_for(target_ip)?;
    let mut engine = MiPlayStreamEngine::new(
        local_ip,
        true,
        AudioCodecPreference::AutoPreferLowLatency,
        0,
    );
    let result = (|| -> Result<(), MiPlayFailure> {
        engine
            .start(0)
            .map_err(|error| MiPlayFailure::new("sender_failed", error))?;
        engine
            .connect_control(target_ip, target.control_port)
            .map_err(|error| MiPlayFailure::new("sender_connect_failed", error))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut sent_first_pcm = false;
        let stats = loop {
            if cancel.load(Ordering::Acquire) {
                return Ok(());
            }
            let stats = engine.stats();
            if stats.state == EngineState::Streaming as u32 {
                break stats;
            }
            if stats.state == EngineState::Error as u32
                || stats.state == EngineState::Stopped as u32
            {
                return Err(MiPlayFailure::new("sender_failed", engine.last_error()));
            }
            if Instant::now() >= deadline {
                return Err(MiPlayFailure::new(
                    "sender_timeout",
                    "等待 MiPlay 接收端建立媒体会话超时",
                ));
            }
            thread::sleep(Duration::from_millis(20));
        };
        let codec = match stats.negotiated_encode_type {
            0 => SenderCodec::Lpcm,
            1 => SenderCodec::Aac,
            _ => {
                return Err(MiPlayFailure::new(
                    "unsupported_format",
                    "接收端协商到当前不支持的音频编码",
                ))
            }
        };
        let sample_rate = stats.negotiated_sample_rate;
        if sample_rate != 44_100 && sample_rate != 48_000 {
            return Err(MiPlayFailure::new(
                "unsupported_format",
                format!("不支持的 MiPlay 采样率 {}", sample_rate),
            ));
        }
        let format = MiPlayAudioFormat {
            codec: if codec == SenderCodec::Lpcm {
                "lpcm".to_string()
            } else {
                "aac-lc".to_string()
            },
            sample_rate,
            channels: 2,
            bits_per_sample: 16,
        };
        let event = {
            let mut data = lock_data(&inner);
            if data.generation != generation
                || data.snapshot.phase != MiPlayPhase::Connecting
                || cancel.load(Ordering::Acquire)
            {
                return Ok(());
            }
            data.snapshot.phase = MiPlayPhase::Streaming;
            data.snapshot.format = Some(format.clone());
            phase_event(MiPlayEventKind::PhaseChanged, MiPlayPhase::Streaming)
        };
        emit(event);
        emit(MiPlayEvent {
            kind: MiPlayEventKind::FormatNegotiated,
            phase: Some(MiPlayPhase::Streaming),
            devices: Vec::new(),
            device: Some(target.clone()),
            format: Some(format.clone()),
            receiver: None,
            error: None,
        });
        let mut encoder = if codec == SenderCodec::Aac {
            let mut encoder = AacEncoder::new(AacEncoderConfig {
                bitrate_bps: 128_000,
                ..Default::default()
            });
            encoder.set_streaming(true);
            Some(encoder)
        } else {
            None
        };
        let frame_samples = if codec == SenderCodec::Aac {
            1024usize
        } else {
            (sample_rate as usize) / 50
        };
        let frame_duration =
            Duration::from_micros((frame_samples as u64 * 1_000_000) / u64::from(sample_rate));
        let max_samples = sample_rate as usize * 2 * 2;
        let mut queue: VecDeque<i16> = VecDeque::new();
        let mut paused = false;
        let mut pts_us = 0u64;
        let mut next_tick = Instant::now() + frame_duration;
        log::warn!(
            "MiPlayOut NEGOTIATED codec={:?} sample_rate={} frame_samples={} frame_duration_us={} max_samples={} encrypted={} last_negotiation={}",
            codec,
            sample_rate,
            frame_samples,
            frame_duration.as_micros(),
            max_samples,
            stats.media_encrypted,
            engine.last_negotiation()
        );
        let mut pushed_at = 0usize;
        let mut out_chunks = 0usize;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Ok(());
            }
            let now = Instant::now();
            if now >= next_tick {
                if !paused {
                    let state = engine.stats().state;
                    if state != EngineState::Streaming as u32 {
                        let stats = engine.stats();
                        let detail = engine.last_error();
                        let dropped = lock_data(&inner).snapshot.dropped_audio_chunks;
                        log::warn!(
                            "MiPlay 媒体流中断: detail={detail} frames={} bytes={} dropped={} queue={}",
                            stats.rtp_frames,
                            stats.wire_bytes,
                            dropped,
                            queue.len()
                        );
                        let message = if detail.is_empty() {
                            "MiPlay 媒体会话已中断".to_string()
                        } else {
                            format!("MiPlay 媒体会话已中断: {detail}")
                        };
                        return Err(MiPlayFailure::new("sender_interrupted", message));
                    }
                    push_frame(
                        &engine,
                        encoder.as_mut(),
                        &mut queue,
                        frame_samples,
                        sample_rate,
                        codec,
                        pts_us,
                    )?;
                    out_chunks += 1;
                    if out_chunks <= 3 || out_chunks % 32 == 0 {
                        let st = engine.stats();
                        log::warn!(
                            "MiPlayOut PUSH_FRAME idx={} pts_us={} queue={} pushed_pcm={} access_units={} rtp_frames={} wire_bytes={} encrypted={} bytes_per_frame={}",
                            out_chunks,
                            pts_us,
                            queue.len(),
                            pushed_at,
                            st.access_units,
                            st.rtp_frames,
                            st.wire_bytes,
                            st.media_encrypted,
                            frame_samples * 4
                        );
                    }
                }
                pts_us = pts_us
                    .saturating_add((frame_samples as u64 * 1_000_000) / u64::from(sample_rate));
                next_tick += frame_duration;
                let now = Instant::now();
                if next_tick < now {
                    next_tick = now + frame_duration;
                }
                continue;
            }
            let wait = next_tick.saturating_duration_since(now);
            match rx.recv_timeout(wait) {
                Ok(SenderCommand::Pcm {
                    sample_rate: input_rate,
                    channels,
                    data: pcm,
                }) => {
                    if paused {
                        continue;
                    }
                    if !sent_first_pcm {
                        sent_first_pcm = true;
                        let st = engine.stats();
                        log::warn!(
                            "MiPlayOut FIRST_PCM input_rate={} channels={} bytes={} queue_before={} target_rate={} codec={:?} state={} access_units={} rtp_frames={} wire_bytes={}",
                            input_rate,
                            channels,
                            pcm.len(),
                            queue.len(),
                            sample_rate,
                            codec,
                            st.state,
                            st.access_units,
                            st.rtp_frames,
                            st.wire_bytes
                        );
                    }
                    match append_pcm(
                        &mut queue,
                        &pcm,
                        input_rate,
                        channels,
                        sample_rate,
                        max_samples,
                    ) {
                        Ok(dropped) => {
                            pushed_at += pcm.len() / 2;
                            if dropped {
                                note_dropped(&inner, generation, 1);
                            }
                        }
                        Err(message) => {
                            return Err(MiPlayFailure::new("encode_failed", message));
                        }
                    }
                }
                Ok(SenderCommand::Pause) => {
                    paused = true;
                    queue.clear();
                    let _ = engine.pause();
                }
                Ok(SenderCommand::Resume) => {
                    paused = false;
                    queue.clear();
                    let _ = engine.resume();
                }
                Ok(SenderCommand::Volume(volume)) => {
                    let _ = engine.set_volume(volume);
                }
                Ok(SenderCommand::Stop) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }
    })();
    engine.stop();
    finish_sender(&inner, generation, result);
    Ok(())
}

fn run_dlna_sender(
    inner: &Arc<Inner>,
    generation: u64,
    target: MiPlayDevice,
    rx: Receiver<SenderCommand>,
    cancel: Arc<AtomicBool>,
) -> Result<(), MiPlayFailure> {
    let target_ip = target
        .ip
        .parse::<Ipv4Addr>()
        .map_err(|_| MiPlayFailure::new("invalid_device", "DLNA 目标 IPv4 地址无效"))?;
    let local_ip = local_ip_for(target_ip)?;
    let renderer = dlna::resolve_renderer(target_ip)
        .map_err(|message| MiPlayFailure::new("dlna_discover_failed", message))?;
    let mut server = DlnaHttpStreamServer::new(local_ip, 48_000, 2, 16);
    let port = server
        .start(0)
        .map_err(|message| MiPlayFailure::new("dlna_server_failed", message))?;
    let stream_url = format!("http://{local_ip}:{port}/stream.wav");
    if let Err(message) = dlna::start_stream(&renderer.control_url, &stream_url) {
        server.stop();
        return Err(MiPlayFailure::new("dlna_control_failed", message));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if cancel.load(Ordering::Acquire) {
            let _ = dlna::send_transport(&renderer.control_url, DlnaTransportCommand::Stop);
            server.stop();
            return Ok(());
        }
        if server.stats().connected > 0 {
            break;
        }
        if Instant::now() >= deadline {
            let _ = dlna::send_transport(&renderer.control_url, DlnaTransportCommand::Stop);
            server.stop();
            return Err(MiPlayFailure::new(
                "dlna_timeout",
                "等待 DLNA 渲染器连接音频流超时",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
    let format = MiPlayAudioFormat {
        codec: "lpcm".to_string(),
        sample_rate: 48_000,
        channels: 2,
        bits_per_sample: 16,
    };
    let event = {
        let mut data = lock_data(inner);
        if data.generation != generation
            || data.snapshot.phase != MiPlayPhase::Connecting
            || cancel.load(Ordering::Acquire)
        {
            let _ = dlna::send_transport(&renderer.control_url, DlnaTransportCommand::Stop);
            server.stop();
            return Ok(());
        }
        data.snapshot.phase = MiPlayPhase::Streaming;
        data.snapshot.format = Some(format.clone());
        phase_event(MiPlayEventKind::PhaseChanged, MiPlayPhase::Streaming)
    };
    emit(event);
    emit(MiPlayEvent {
        kind: MiPlayEventKind::FormatNegotiated,
        phase: Some(MiPlayPhase::Streaming),
        devices: Vec::new(),
        device: Some(target),
        format: Some(format),
        receiver: None,
        error: None,
    });
    let sample_rate = 48_000u32;
    let frame_samples = 960usize;
    let frame_duration = Duration::from_millis(20);
    let max_samples = sample_rate as usize * 4;
    let mut queue: VecDeque<i16> = VecDeque::new();
    let mut paused = false;
    let mut next_tick = Instant::now() + frame_duration;
    let mut result = Ok(());
    loop {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        if now >= next_tick {
            if !paused {
                let mut samples = Vec::with_capacity(frame_samples * 2);
                for _ in 0..frame_samples * 2 {
                    samples.push(queue.pop_front().unwrap_or(0));
                }
                let mut bytes = Vec::with_capacity(samples.len() * 2);
                for sample in samples {
                    bytes.extend_from_slice(&sample.to_le_bytes());
                }
                if let Err(error) = server.push_pcm(&bytes) {
                    result = Err(MiPlayFailure::new("dlna_stream_failed", error));
                    break;
                }
            }
            next_tick += frame_duration;
            let now = Instant::now();
            if next_tick < now {
                next_tick = now + frame_duration;
            }
            continue;
        }
        let wait = next_tick.saturating_duration_since(now);
        match rx.recv_timeout(wait) {
            Ok(SenderCommand::Pcm {
                sample_rate: input_rate,
                channels,
                data: pcm,
            }) => {
                if paused {
                    continue;
                }
                match append_pcm(
                    &mut queue,
                    &pcm,
                    input_rate,
                    channels,
                    sample_rate,
                    max_samples,
                ) {
                    Ok(dropped) => {
                        if dropped {
                            note_dropped(inner, generation, 1);
                        }
                    }
                    Err(message) => {
                        result = Err(MiPlayFailure::new("encode_failed", message));
                        break;
                    }
                }
            }
            Ok(SenderCommand::Pause) => {
                paused = true;
                queue.clear();
                let _ = dlna::send_transport(&renderer.control_url, DlnaTransportCommand::Pause);
            }
            Ok(SenderCommand::Resume) => {
                paused = false;
                queue.clear();
                let _ = dlna::send_transport(&renderer.control_url, DlnaTransportCommand::Play);
            }
            Ok(SenderCommand::Volume(_)) => {}
            Ok(SenderCommand::Stop) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = dlna::send_transport(&renderer.control_url, DlnaTransportCommand::Stop);
    server.stop();
    result
}

fn push_frame(
    engine: &MiPlayStreamEngine,
    mut encoder: Option<&mut AacEncoder>,
    queue: &mut VecDeque<i16>,
    frame_samples: usize,
    sample_rate: u32,
    codec: SenderCodec,
    pts_us: u64,
) -> Result<(), MiPlayFailure> {
    let mut samples = Vec::with_capacity(frame_samples * 2);
    for _ in 0..frame_samples * 2 {
        samples.push(queue.pop_front().unwrap_or(0));
    }
    match codec {
        SenderCodec::Lpcm => {
            let mut bytes = Vec::with_capacity(samples.len() * 2);
            for sample in &samples {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
            engine
                .push_pcm16(&bytes, sample_rate, pts_us)
                .map_err(|error| MiPlayFailure::new("protocol_failed", error))?;
        }
        SenderCodec::Aac => {
            let encoder = encoder
                .as_mut()
                .ok_or_else(|| MiPlayFailure::new("encode_failed", "AAC 编码器未初始化"))?;
            let pcm: Vec<f32> = samples
                .iter()
                .map(|sample| *sample as f32 / 32768.0)
                .collect();
            encoder
                .push_pcm(&pcm, 2, sample_rate)
                .map_err(|error| MiPlayFailure::new("encode_failed", error.to_string()))?;
            loop {
                match encoder.next_packet() {
                    Ok(packet) => {
                        let adts = build_adts(&packet.data, sample_rate, 2)?;
                        let packet_pts = packet.pts.max(0) as u64;
                        let packet_pts_us =
                            packet_pts.saturating_mul(1_000_000) / u64::from(sample_rate);
                        engine
                            .push_adts(&adts, packet_pts_us)
                            .map_err(|error| MiPlayFailure::new("protocol_failed", error))?;
                    }
                    Err(rusty_aac::Error::Again) | Err(rusty_aac::Error::Eof) => break,
                    Err(error) => {
                        return Err(MiPlayFailure::new("encode_failed", error.to_string()));
                    }
                }
            }
        }
    }
    Ok(())
}

fn build_adts(frame: &[u8], sample_rate: u32, channels: u16) -> Result<Vec<u8>, MiPlayFailure> {
    let sample_index = rusty_aac::sf_index_for_rate(sample_rate)
        .ok_or_else(|| MiPlayFailure::new("unsupported_format", "AAC 不支持当前采样率"))?;
    let frame_length = frame.len() + 7;
    if frame_length > 0x1FFF {
        return Err(MiPlayFailure::new(
            "encode_failed",
            "AAC 帧超出 ADTS 长度上限",
        ));
    }
    let channel_config = channels & 0x07;
    let mut header = Vec::with_capacity(frame_length);
    header.push(0xFF);
    header.push(0xF1);
    header.push(0x40 | ((sample_index as u8 & 0x0F) << 2) | ((channel_config >> 2) as u8 & 0x01));
    header.push(((channel_config & 0x03) << 6) as u8 | ((frame_length >> 11) as u8 & 0x03));
    header.push((frame_length >> 3) as u8);
    header.push((((frame_length & 0x07) as u8) << 5) | 0x1F);
    header.push(0xFC);
    header.extend_from_slice(frame);
    Ok(header)
}

fn append_pcm(
    queue: &mut VecDeque<i16>,
    data: &[u8],
    sample_rate: u32,
    channels: u16,
    target_rate: u32,
    max_samples: usize,
) -> Result<bool, String> {
    if sample_rate == 0 || data.len() % 2 != 0 || channels == 0 || channels > 2 {
        return Err("输入 PCM 格式无效".to_string());
    }
    let mut stereo = Vec::with_capacity(if channels == 1 {
        data.len() * 2
    } else {
        data.len()
    });
    for chunk in data.chunks_exact(2) {
        stereo.extend_from_slice(chunk);
        if channels == 1 {
            stereo.extend_from_slice(chunk);
        }
    }
    let converted = if sample_rate != target_rate {
        miplay_core::resample_pcm16_stereo(&stereo, sample_rate, target_rate)
    } else {
        stereo
    };
    for chunk in converted.chunks_exact(2) {
        queue.push_back(i16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let mut dropped = false;
    if queue.len() > max_samples {
        let excess = queue.len() - max_samples;
        queue.drain(..excess);
        dropped = true;
    }
    Ok(dropped)
}

fn note_dropped(inner: &Arc<Inner>, generation: u64, chunks: u64) {
    let mut data = lock_data(inner);
    if data.generation == generation {
        data.snapshot.dropped_audio_chunks =
            data.snapshot.dropped_audio_chunks.saturating_add(chunks);
    }
}

fn finish_sender(inner: &Arc<Inner>, generation: u64, result: Result<(), MiPlayFailure>) {
    let mut events = Vec::new();
    {
        let mut data = lock_data(inner);
        if data.generation != generation {
            return;
        }
        let stopping = data.snapshot.phase == MiPlayPhase::Stopping;
        if data
            .sender
            .as_ref()
            .is_some_and(|sender| sender.generation == generation)
        {
            data.sender = None;
        }
        data.generation = data.generation.wrapping_add(1);
        data.snapshot.format = None;
        match result {
            Ok(()) => {
                data.snapshot.phase = MiPlayPhase::Idle;
                if stopping {
                    data.snapshot.last_error = None;
                }
                events.push(phase_event(
                    MiPlayEventKind::PhaseChanged,
                    MiPlayPhase::Idle,
                ));
            }
            Err(_failure) if stopping => {
                data.snapshot.phase = MiPlayPhase::Idle;
                data.snapshot.last_error = None;
                events.push(phase_event(
                    MiPlayEventKind::PhaseChanged,
                    MiPlayPhase::Idle,
                ));
            }
            Err(failure) => {
                log::warn!(
                    "MiPlay 发送失败: code={} message={}",
                    failure.code,
                    failure.message
                );
                data.snapshot.phase = MiPlayPhase::Error;
                data.snapshot.last_error = Some(failure.clone());
                events.push(phase_event(
                    MiPlayEventKind::PhaseChanged,
                    MiPlayPhase::Error,
                ));
                events.push(error_event(MiPlayPhase::Error, failure));
            }
        }
    }
    for event in events {
        emit(event);
    }
}

fn receiver_worker(
    inner: Arc<Inner>,
    generation: u64,
    config: RunnableReceiverConfig,
    cancel: Arc<AtomicBool>,
) {
    let sink_inner = Arc::clone(&inner);
    let sink: ReceiverEventSink = Arc::new(move |value| {
        handle_receiver_event(&sink_inner, generation, value);
    });
    let result = start_receiver(config, sink);
    match result {
        Ok(runtime) => {
            let runtime = Arc::new(runtime);
            let stored = {
                let mut data = lock_data(&inner);
                let canceled = cancel.load(Ordering::Acquire);
                let same_start = data.generation == generation
                    && data
                        .receiver_cancel
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &cancel));
                if same_start && !canceled {
                    data.receiver = Some(Arc::clone(&runtime));
                    data.receiver_cancel = None;
                    data.snapshot.phase = MiPlayPhase::Receiving;
                    data.snapshot.last_error = None;
                    if let Some(receiver) = data.snapshot.receiver.as_mut() {
                        if receiver.stage.is_starting() {
                            receiver.stage = MiPlayReceiverStage::ReceiverReady;
                        }
                    }
                    true
                } else {
                    false
                }
            };
            if stored {
                emit(phase_event(
                    MiPlayEventKind::PhaseChanged,
                    MiPlayPhase::Receiving,
                ));
                let event = {
                    let data = lock_data(&inner);
                    receiver_changed_event(&data)
                };
                if let Some(event) = event {
                    emit(event);
                }
            } else {
                runtime.stop();
                drop(runtime);
                let event = {
                    let mut data = lock_data(&inner);
                    if data.generation != generation {
                        return;
                    }
                    data.receiver_cancel = None;
                    data.generation = data.generation.wrapping_add(1);
                    data.snapshot.phase = MiPlayPhase::Idle;
                    data.snapshot.receiver = None;
                    Some(phase_event(
                        MiPlayEventKind::PhaseChanged,
                        MiPlayPhase::Idle,
                    ))
                };
                if let Some(event) = event {
                    emit(event);
                }
            }
        }
        Err(message) => {
            let mut events = Vec::new();
            {
                let mut data = lock_data(&inner);
                if data.generation != generation {
                    return;
                }
                let canceled = cancel.load(Ordering::Acquire);
                data.receiver_cancel = None;
                data.generation = data.generation.wrapping_add(1);
                if canceled {
                    data.snapshot.phase = MiPlayPhase::Idle;
                    data.snapshot.receiver = None;
                    events.push(phase_event(
                        MiPlayEventKind::PhaseChanged,
                        MiPlayPhase::Idle,
                    ));
                } else {
                    let failure = MiPlayFailure::new("receiver_failed", message);
                    data.snapshot.phase = MiPlayPhase::Error;
                    data.snapshot.last_error = Some(failure.clone());
                    events.push(phase_event(
                        MiPlayEventKind::PhaseChanged,
                        MiPlayPhase::Error,
                    ));
                    events.push(error_event(MiPlayPhase::Error, failure));
                }
            }
            for event in events {
                emit(event);
            }
        }
    }
}

fn handle_receiver_event(inner: &Arc<Inner>, generation: u64, value: serde_json::Value) {
    if value.get("event").is_none() {
        if let Some(event_type) = value.get("type").and_then(serde_json::Value::as_str) {
            handle_airplay_event(inner, generation, event_type, &value);
        }
        return;
    }
    let Some(event_name) = value.get("event").and_then(serde_json::Value::as_str) else {
        return;
    };
    let mut events = Vec::new();
    let mut persist_volume = None;
    let mut takeover = false;
    let mut clear_error = false;
    {
        let mut data = lock_data(inner);
        if data.generation != generation {
            return;
        }
        let Some(receiver) = data.snapshot.receiver.as_mut() else {
            return;
        };
        let mut changed = false;
        match event_name {
            "receiver_ready" => {
                receiver.stage = MiPlayReceiverStage::ReceiverReady;
                receiver.connected = false;
                receiver.playable = false;
                changed = true;
            }
            "interconnect_stage" => {
                if let Some(stage_value) = value.get("stage").and_then(serde_json::Value::as_str) {
                    let stage = MiPlayReceiverStage::from_event(stage_value);
                    receiver.stage = stage;
                    receiver.connected = stage != MiPlayReceiverStage::TransportDisconnected
                        && stage != MiPlayReceiverStage::Unknown;
                    receiver.playable = value
                        .get("playable")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                        || stage == MiPlayReceiverStage::MediaSessionEstablished;
                    if stage == MiPlayReceiverStage::TransportDisconnected {
                        receiver.playing = false;
                        receiver.session_active = false;
                        receiver.playable = false;
                        if receiver.protocol == MiPlayProtocol::MiPlay {
                            receiver.protocol = MiPlayProtocol::Unknown;
                        }
                        receiver.remote = None;
                        receiver.source_name = None;
                        receiver.track_id = None;
                        receiver.title = None;
                        receiver.artist = None;
                        receiver.album = None;
                        receiver.artwork = None;
                        receiver.duration_ms = 0;
                        receiver.position_ms = 0;
                    }
                    if let Some(remote) = value.get("remote").and_then(serde_json::Value::as_str) {
                        receiver.remote = Some(remote.to_string());
                    }
                    if stage == MiPlayReceiverStage::MediaSessionEstablished {
                        clear_error = true;
                        receiver.protocol = MiPlayProtocol::MiPlay;
                        takeover = true;
                    }
                    changed = true;
                }
            }
            "source_info" => {
                if let Some(name) = value.get("source_name").and_then(serde_json::Value::as_str) {
                    receiver.source_name = Some(name.to_string());
                    changed = true;
                }
            }
            "media_info" => {
                if let Some(track_id) = value.get("track_id").and_then(serde_json::Value::as_str) {
                    receiver.track_id = (!track_id.is_empty()).then(|| track_id.to_string());
                }
                if let Some(title) = value.get("title").and_then(serde_json::Value::as_str) {
                    receiver.title = (!title.is_empty()).then(|| title.to_string());
                }
                if let Some(artist) = value.get("artist").and_then(serde_json::Value::as_str) {
                    receiver.artist = (!artist.is_empty()).then(|| artist.to_string());
                }
                if let Some(album) = value.get("album").and_then(serde_json::Value::as_str) {
                    receiver.album = (!album.is_empty()).then(|| album.to_string());
                }
                if let Some(artwork) = value.get("artwork").and_then(serde_json::Value::as_str) {
                    receiver.artwork = (!artwork.is_empty()).then(|| artwork.to_string());
                }
                if let Some(duration) = value.get("duration_ms").and_then(serde_json::Value::as_i64)
                {
                    receiver.duration_ms = duration;
                }
                if let Some(position) = value.get("position_ms").and_then(serde_json::Value::as_i64)
                {
                    receiver.position_ms = position;
                }
                changed = true;
            }
            "playback_state" => {
                receiver.playing = value
                    .get("playing")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                receiver.session_active = value
                    .get("session_active")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                receiver.playable = receiver.playing || receiver.session_active;
                if !receiver.session_active {
                    receiver.playing = false;
                }
                if receiver.playing || receiver.session_active {
                    receiver.protocol = MiPlayProtocol::MiPlay;
                    takeover = true;
                } else if receiver.protocol == MiPlayProtocol::MiPlay {
                    receiver.protocol = MiPlayProtocol::Unknown;
                }
                changed = true;
            }
            "volume" => {
                if let Some(percent) = value.get("percent").and_then(serde_json::Value::as_u64) {
                    let percent = percent.min(u64::from(MAX_RECEIVER_VOLUME)) as u32;
                    if receiver.volume != percent {
                        receiver.volume = percent;
                        persist_volume = Some(percent);
                        changed = true;
                    }
                }
            }
            "stream_started" => {
                receiver.session_active = true;
                receiver.playable = true;
                receiver.protocol = MiPlayProtocol::MiPlay;
                takeover = true;
                clear_error = true;
                changed = true;
            }
            "stream_stopped" | "media_channel_closed" => {
                receiver.playing = false;
                receiver.session_active = false;
                receiver.playable = false;
                if receiver.protocol == MiPlayProtocol::MiPlay {
                    receiver.protocol = MiPlayProtocol::Unknown;
                }
                changed = true;
            }
            "error" => {
                let code = value
                    .get("code")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("receiver_runtime");
                let message = value
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("接收端运行错误");
                let failure = MiPlayFailure::new(code, message);
                log::warn!("MiPlay 接收端错误: code={} message={}", code, message);
                data.snapshot.last_error = Some(failure.clone());
                events.push(error_event(data.snapshot.phase, failure));
            }
            _ => {}
        }
        if changed {
            if let Some(event) = receiver_changed_event(&data) {
                events.push(event);
            }
        }
    }
    if let Some(percent) = persist_volume {
        persist_value(inner, "miplay_receiver_volume", percent.to_string());
    }
    if clear_error {
        lock_data(inner).snapshot.last_error = None;
    }
    if takeover {
        let runtime = lock_data(inner).receiver.clone();
        if let Some(runtime) = runtime {
            let _ = runtime.takeover_miplay();
        }
    }
    for event in events {
        emit(event);
    }
}

fn handle_airplay_event(
    inner: &Arc<Inner>,
    generation: u64,
    event_type: &str,
    value: &serde_json::Value,
) {
    let mut events = Vec::new();
    let mut persist_volume = None;
    let mut clear_error = false;
    {
        let mut data = lock_data(inner);
        if data.generation != generation {
            return;
        }
        let Some(receiver) = data.snapshot.receiver.as_mut() else {
            return;
        };
        let miplay_active = receiver.protocol == MiPlayProtocol::MiPlay
            && (receiver.playable || receiver.playing || receiver.session_active);
        if miplay_active && !matches!(event_type, "error" | "command_result") {
            return;
        }
        let source = value
            .get("source")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let protocol = match source {
            "airplay" => MiPlayProtocol::AirPlay,
            "dlna" => MiPlayProtocol::Dlna,
            _ => MiPlayProtocol::Unknown,
        };
        let mut changed = false;
        match event_type {
            "receiver_ready" => {
                if receiver.stage.is_starting() {
                    receiver.stage = MiPlayReceiverStage::ReceiverReady;
                    changed = true;
                }
            }
            "status" => {
                if let Some(state) = value.get("state").and_then(serde_json::Value::as_str) {
                    match state {
                        "started" | "ready" => {
                            if receiver.stage.is_starting() {
                                receiver.stage = MiPlayReceiverStage::ReceiverReady;
                                changed = true;
                            }
                        }
                        "stopped" => {
                            if receiver.protocol != MiPlayProtocol::MiPlay
                                && (receiver.playing
                                    || receiver.session_active
                                    || receiver.connected)
                            {
                                receiver.playing = false;
                                receiver.session_active = false;
                                receiver.playable = false;
                                receiver.connected = false;
                                receiver.protocol = MiPlayProtocol::Unknown;
                                receiver.stage = MiPlayReceiverStage::ReceiverReady;
                                changed = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
            "client_connected" => {
                receiver.protocol = MiPlayProtocol::AirPlay;
                receiver.stage = MiPlayReceiverStage::TransportConnected;
                receiver.connected = true;
                receiver.session_active = false;
                receiver.playable = false;
                if let Some(address) = value.get("address").and_then(serde_json::Value::as_str) {
                    receiver.remote = Some(address.to_string());
                }
                changed = true;
            }
            "client_disconnected" => {
                if receiver.protocol == MiPlayProtocol::AirPlay
                    || receiver.protocol == MiPlayProtocol::Unknown
                {
                    receiver.playing = false;
                    receiver.session_active = false;
                    receiver.playable = false;
                    receiver.connected = false;
                    receiver.protocol = MiPlayProtocol::Unknown;
                    receiver.remote = None;
                    receiver.stage = MiPlayReceiverStage::TransportDisconnected;
                    changed = true;
                }
            }
            "stream_started" if protocol != MiPlayProtocol::Unknown => {
                receiver.protocol = protocol;
                receiver.stage = MiPlayReceiverStage::MediaSessionEstablished;
                receiver.connected = true;
                receiver.session_active = true;
                receiver.playable = true;
                clear_error = true;
                changed = true;
            }
            "stream_stopped" if protocol != MiPlayProtocol::Unknown => {
                if receiver.protocol == MiPlayProtocol::Unknown || receiver.protocol == protocol {
                    receiver.playing = false;
                    receiver.session_active = false;
                    receiver.playable = false;
                    receiver.protocol = MiPlayProtocol::Unknown;
                    changed = true;
                }
            }
            "dlna_media" if protocol == MiPlayProtocol::Dlna => {
                receiver.protocol = MiPlayProtocol::Dlna;
                receiver.stage = MiPlayReceiverStage::MediaSessionEstablished;
                receiver.connected = true;
                receiver.session_active = true;
                receiver.playable = true;
                receiver.playing = true;
                clear_error = true;
                if let Some(title) = value.get("title").and_then(serde_json::Value::as_str) {
                    receiver.title = (!title.is_empty()).then(|| title.to_string());
                }
                if let Some(artist) = value.get("artist").and_then(serde_json::Value::as_str) {
                    receiver.artist = (!artist.is_empty()).then(|| artist.to_string());
                }
                if let Some(album) = value.get("album").and_then(serde_json::Value::as_str) {
                    receiver.album = (!album.is_empty()).then(|| album.to_string());
                }
                if let Some(artwork) = value.get("artwork_url").and_then(serde_json::Value::as_str)
                {
                    receiver.artwork = (!artwork.is_empty()).then(|| artwork.to_string());
                }
                if let Some(duration) = value.get("duration_ms").and_then(serde_json::Value::as_u64)
                {
                    receiver.duration_ms = duration as i64;
                }
                if let Some(position) = value
                    .get("start_position_ms")
                    .and_then(serde_json::Value::as_u64)
                {
                    receiver.position_ms = position as i64;
                }
                changed = true;
            }
            "now_playing" if protocol != MiPlayProtocol::Unknown => {
                receiver.protocol = protocol;
                if let Some(title) = value.get("title").and_then(serde_json::Value::as_str) {
                    receiver.title = (!title.is_empty()).then(|| title.to_string());
                }
                if let Some(artist) = value.get("artist").and_then(serde_json::Value::as_str) {
                    receiver.artist = (!artist.is_empty()).then(|| artist.to_string());
                }
                if let Some(album) = value.get("album").and_then(serde_json::Value::as_str) {
                    receiver.album = (!album.is_empty()).then(|| album.to_string());
                }
                if let Some(duration) = value.get("duration_ms").and_then(serde_json::Value::as_u64)
                {
                    receiver.duration_ms = duration as i64;
                }
                changed = true;
            }
            "cover_art" if protocol != MiPlayProtocol::Unknown => {
                if let Some(path) = value.get("path").and_then(serde_json::Value::as_str) {
                    receiver.artwork = (!path.is_empty()).then(|| path.to_string());
                    changed = true;
                }
            }
            "volume" | "dlna_volume" => {
                if let Some(percent) = value.get("percent").and_then(serde_json::Value::as_u64) {
                    let percent = percent.min(u64::from(MAX_RECEIVER_VOLUME)) as u32;
                    if receiver.volume != percent {
                        receiver.volume = percent;
                        persist_volume = Some(percent);
                        changed = true;
                    }
                }
            }
            "progress" => {
                if protocol != MiPlayProtocol::Unknown
                    && (receiver.protocol == MiPlayProtocol::Unknown
                        || receiver.protocol == protocol)
                {
                    if let Some(position) =
                        value.get("position_ms").and_then(serde_json::Value::as_u64)
                    {
                        receiver.position_ms = position as i64;
                    }
                    if let Some(duration) =
                        value.get("duration_ms").and_then(serde_json::Value::as_u64)
                    {
                        receiver.duration_ms = duration as i64;
                    }
                    changed = true;
                }
            }
            "playback_state" if protocol != MiPlayProtocol::Unknown => {
                receiver.protocol = protocol;
                receiver.playing = value
                    .get("playing")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                receiver.session_active = true;
                receiver.playable = true;
                changed = true;
            }
            "dlna_rate" => {
                let rate = value
                    .get("rate")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                receiver.protocol = MiPlayProtocol::Dlna;
                receiver.playing = rate > 0.0;
                receiver.session_active = true;
                receiver.playable = true;
                changed = true;
            }
            "dlna_stop" => {
                if receiver.protocol == MiPlayProtocol::Unknown
                    || receiver.protocol == MiPlayProtocol::Dlna
                {
                    receiver.playing = false;
                    receiver.session_active = false;
                    receiver.playable = false;
                    receiver.protocol = MiPlayProtocol::Unknown;
                    changed = true;
                }
            }
            "dlna_seek" => {
                if let Some(position) = value.get("position_ms").and_then(serde_json::Value::as_u64)
                {
                    receiver.position_ms = position as i64;
                    changed = true;
                }
            }
            "source_takeover" => {
                if let Some(next_source) = value.get("source").and_then(serde_json::Value::as_str) {
                    let next = MiPlayProtocol::from_source(next_source);
                    if matches!(next, MiPlayProtocol::AirPlay | MiPlayProtocol::Dlna) {
                        receiver.protocol = next;
                        changed = true;
                    }
                }
            }
            "remote_control_available" if protocol != MiPlayProtocol::Unknown => {
                receiver.protocol = protocol;
                receiver.playable = true;
                changed = true;
            }
            "remote_control_unavailable" if protocol != MiPlayProtocol::Unknown => {
                if receiver.protocol == MiPlayProtocol::Unknown || receiver.protocol == protocol {
                    receiver.playable = false;
                    changed = true;
                }
            }
            "dlna_ready" => {
                if receiver.stage.is_starting() {
                    receiver.stage = MiPlayReceiverStage::ReceiverReady;
                    changed = true;
                }
            }
            "error" => {
                let message = value
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("接收端运行错误");
                let failure = MiPlayFailure::new("receiver_runtime", message);
                data.snapshot.last_error = Some(failure.clone());
                events.push(error_event(data.snapshot.phase, failure));
            }
            "command_result" => {
                if value.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                    let message = value
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("接收端控制失败");
                    let failure = MiPlayFailure::new("receiver_control_failed", message);
                    data.snapshot.last_error = Some(failure.clone());
                    events.push(error_event(data.snapshot.phase, failure));
                }
            }
            _ => {}
        }
        if changed {
            if let Some(event) = receiver_changed_event(&data) {
                events.push(event);
            }
        }
    }
    if let Some(percent) = persist_volume {
        persist_value(inner, "miplay_receiver_volume", percent.to_string());
    }
    if clear_error {
        lock_data(inner).snapshot.last_error = None;
    }
    for event in events {
        emit(event);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::miplay::types::MiPlayReceiverConfig;
    use crate::miplay::MiPlayIdentity;

    fn record(service: &str, instance: &str, ip: Ipv4Addr, port: u16) -> MdnsServiceRecord {
        MdnsServiceRecord {
            instance_name: instance.to_string(),
            service_type: service.to_string(),
            host_name: "test.local".to_string(),
            ipv4: Some(ip),
            port,
            txt: vec![
                ("name".to_string(), "客厅音箱".to_string()),
                ("dev".to_string(), "4".to_string()),
            ],
        }
    }

    #[test]
    fn adts_header_matches_aac_lc_48k_stereo() {
        let frame = vec![0u8; 100];
        let adts = build_adts(&frame, 48_000, 2).expect("ADTS 构造失败");
        assert_eq!(adts.len(), 107);
        assert_eq!(&adts[..7], &[0xFF, 0xF1, 0x4C, 0x80, 0x0D, 0x7F, 0xFC]);
        assert_eq!(&adts[7..], frame.as_slice());
    }

    #[test]
    fn pcm_mono_is_duplicated_to_stereo() {
        let mut queue = VecDeque::new();
        let samples: Vec<i16> = (0..100).map(|index| index as i16).collect();
        let mut bytes = Vec::new();
        for sample in &samples {
            bytes.extend_from_slice(&sample.to_le_bytes());
        }
        assert!(!append_pcm(&mut queue, &bytes, 48_000, 1, 48_000, 10_000).unwrap());
        assert_eq!(queue.len(), 200);
        let collected: Vec<i16> = queue.into_iter().collect();
        assert_eq!(&collected[..4], &[0, 0, 1, 1]);
    }

    #[test]
    fn pcm_queue_keeps_bound_and_drops_oldest() {
        let mut queue = VecDeque::new();
        let bytes = vec![1u8; 400];
        assert!(append_pcm(&mut queue, &bytes, 48_000, 2, 48_000, 100).unwrap());
        assert_eq!(queue.len(), 100);
    }

    #[test]
    fn discovery_prefers_first_service_for_same_ip() {
        let mut found = BTreeMap::new();
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        let miplay = record(
            "_miplay._tcp.local.",
            "LivingRoom._miplay._tcp.local",
            ip,
            8899,
        );
        merge_records(&mut found, "_miplay._tcp.local.", &[miplay]);
        let mi_connect = record(
            "_mi-connect._udp.local.",
            "LivingRoom._mi-connect._udp.local",
            ip,
            56666,
        );
        merge_records(&mut found, "_mi-connect._udp.local.", &[mi_connect]);
        let device = found.values().next().expect("应有设备");
        assert_eq!(device.protocol, MiPlayProtocol::MiPlay);
        assert_eq!(device.control_port, 8899);
        assert_eq!(device.name, "客厅音箱");
        assert_eq!(device.kind, MiPlayDeviceKind::Speaker);
    }

    #[test]
    fn manager_rejects_unknown_send_target() {
        let manager = MiPlayManager::new(None);
        let failure = manager.start_send("missing").expect("应拒绝未知目标");
        assert_eq!(failure.code, "invalid_device");
        assert_eq!(manager.snapshot().phase, MiPlayPhase::Idle);
    }

    #[test]
    fn manager_accepts_saved_send_target() {
        let manager = MiPlayManager::new(None);
        let target = MiPlayDevice {
            id: "miplay|saved".to_string(),
            name: "保存的音箱".to_string(),
            kind: MiPlayDeviceKind::Speaker,
            ip: "127.0.0.1".to_string(),
            control_port: 1,
            protocol: MiPlayProtocol::MiPlay,
        };
        let failure = manager.start_send_target(target);
        assert!(failure.is_none(), "已保存目标应可开始发送");
        assert_eq!(manager.snapshot().phase, MiPlayPhase::Connecting);
        manager.stop_send();
    }

    #[test]
    fn manager_recovers_from_error_phase() {
        let manager = MiPlayManager::new(None);
        {
            let mut data = lock_data(&manager.inner);
            data.snapshot.phase = MiPlayPhase::Error;
            data.snapshot.last_error = Some(MiPlayFailure::new("sender_timeout", "超时"));
        }
        assert!(manager.start_discovery().is_none());
        assert_eq!(manager.snapshot().phase, MiPlayPhase::Discovering);
        assert!(manager.snapshot().last_error.is_none());
        manager.stop_discovery();
        {
            let mut data = lock_data(&manager.inner);
            data.snapshot.phase = MiPlayPhase::Error;
        }
        let target = MiPlayDevice {
            id: "miplay|retry".to_string(),
            name: "重试设备".to_string(),
            kind: MiPlayDeviceKind::Unknown,
            ip: "127.0.0.1".to_string(),
            control_port: 1,
            protocol: MiPlayProtocol::MiPlay,
        };
        assert!(manager.start_send_target(target).is_none());
        assert_eq!(manager.snapshot().phase, MiPlayPhase::Connecting);
        manager.stop_send();
    }

    #[test]
    fn manager_rejects_empty_receiver_name() {
        let manager = MiPlayManager::new(None);
        let failure = manager
            .start_receive(
                MiPlayReceiverConfig {
                    name: " ".to_string(),
                    local_ip: "127.0.0.1".to_string(),
                    interface_name: "lo".to_string(),
                    output_device: None,
                },
                MiPlayIdentity::generate(),
                50,
            )
            .expect("应拒绝空名称");
        assert!(
            failure.code == "invalid_config" || failure.code == "platform_unsupported",
            "unexpected code: {}",
            failure.code
        );
    }

    #[test]
    fn identity_ids_have_distinct_formats() {
        let identity = MiPlayIdentity::generate();
        assert_eq!(identity.lyra_instance_id.len(), 8);
        assert_eq!(identity.media_device_id.len(), 12);
        assert!(identity
            .lyra_instance_id
            .chars()
            .all(|value| value.is_ascii_hexdigit()));
        assert!(identity
            .media_device_id
            .chars()
            .all(|value| value.is_ascii_hexdigit()));
        assert_ne!(identity.lyra_instance_id, identity.media_device_id);
    }

    #[test]
    fn discovery_skips_dlna_for_ip_with_miplay() {
        let mut found = BTreeMap::new();
        let ip = Ipv4Addr::new(192, 168, 1, 30);
        let miplay = record(
            "_miplay._tcp.local.",
            "Speaker._miplay._tcp.local",
            ip,
            8899,
        );
        merge_records(&mut found, "_miplay._tcp.local.", &[miplay]);
        merge_dlna_device(
            &mut found,
            DlnaRenderer {
                ip,
                name: "同址 DLNA".to_string(),
                control_url: "http://192.168.1.30/avt".to_string(),
            },
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[&ip.to_string()].protocol, MiPlayProtocol::MiPlay);
        let other = Ipv4Addr::new(192, 168, 1, 31);
        merge_dlna_device(
            &mut found,
            DlnaRenderer {
                ip: other,
                name: "DLNA 音响".to_string(),
                control_url: "http://192.168.1.31/avt".to_string(),
            },
        );
        assert_eq!(found[&other.to_string()].protocol, MiPlayProtocol::Dlna);
        assert_eq!(found[&other.to_string()].name, "DLNA 音响");
    }

    #[test]
    fn miplay_playback_blocks_airplay_until_miplay_stops() {
        let manager = MiPlayManager::new(None);
        {
            let mut data = lock_data(&manager.inner);
            data.generation = 1;
            data.snapshot.phase = MiPlayPhase::Receiving;
            data.snapshot.receiver = Some(MiPlayReceiverState::default());
        }
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"type":"playback_state","source":"airplay","playing":true}),
        );
        assert_eq!(
            manager.snapshot().receiver.unwrap().protocol,
            MiPlayProtocol::AirPlay
        );
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"event":"media_info","title":"MiPlay Track"}),
        );
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"event":"playback_state","playing":true,"session_active":true}),
        );
        let state = manager.snapshot().receiver.unwrap();
        assert_eq!(state.protocol, MiPlayProtocol::MiPlay);
        assert!(state.playing);
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"type":"now_playing","source":"airplay","title":"AirPlay Track"}),
        );
        assert_eq!(
            manager.snapshot().receiver.unwrap().title.as_deref(),
            Some("MiPlay Track")
        );
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"event":"stream_stopped"}),
        );
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"type":"stream_started","source":"airplay"}),
        );
        handle_receiver_event(
            &manager.inner,
            1,
            serde_json::json!({"type":"now_playing","source":"airplay","title":"AirPlay Track"}),
        );
        let state = manager.snapshot().receiver.unwrap();
        assert_eq!(state.protocol, MiPlayProtocol::AirPlay);
        assert_eq!(state.title.as_deref(), Some("AirPlay Track"));
    }
}
