//! 音频通道回环与重连测试。
//!
//! 音频 PCM 回调以 Rust 闭包形式挂在接收端上下文上，测试经进程级容器收集帧。

use std::io::Read;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use notify_relay_core::audio_stream::AudioDataCb;
use notify_relay_core::{BroadcastInfo, SafeContext};

mod common;

fn init_logger() {
    let _ = env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .try_init();
}

static PORT_COUNTER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(23336);

fn get_test_port() -> u16 {
    PORT_COUNTER.fetch_add(10, std::sync::atomic::Ordering::SeqCst)
}

/// 收到的音频帧容器（进程级）：测试经此静态容器收集帧。
static RECEIVED_FRAMES: Mutex<Vec<Vec<i16>>> = Mutex::new(Vec::new());

/// 每个上下文使用独立临时库，避免写入平台默认路径。
fn create_context(uuid: &str) -> SafeContext {
    common::create_ctx_configured("nrctx_audio", |ctx| {
        ctx.broadcast_info = Some(BroadcastInfo {
            uuid: uuid.to_string(),
            name_b64: notify_relay_core::utils::encode_name_b64("test-device"),
            battery: 100,
            device_type: "test".to_string(),
        })
    })
}

fn reset_frames() {
    RECEIVED_FRAMES.lock().unwrap().clear();
}

fn set_temp_key(ctx: &SafeContext, remote_uuid: &str) {
    let core = common::core_of(ctx);
    assert!(core
        .migrate_shared_secret(remote_uuid.to_string(), vec![0u8; 32])
        .unwrap());
}

fn set_device_ip(ctx: &SafeContext, uuid: &str, ip: &str) {
    let guard = ctx.lock().unwrap();
    guard
        .device_ips
        .lock()
        .unwrap()
        .insert(uuid.to_string(), ip.to_string());
}

/// 接收端安装 PCM 回调：字节按小端还原为 16 位样本后入容器。
fn install_receiver(ctx: &SafeContext) {
    let cb: AudioDataCb = Arc::new(|_uuid: &str, pcm: &[u8], _rate: i32, _channels: i32| {
        let samples: Vec<i16> = pcm
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(mut guard) = RECEIVED_FRAMES.lock() {
            guard.push(samples);
        }
    });
    let guard = ctx.lock().unwrap();
    let mut audio = guard.audio.lock().unwrap();
    audio.on_data = Some(cb);
}

fn ensure_tcp_listener() {
    static LISTENER: OnceLock<std::thread::JoinHandle<()>> = OnceLock::new();
    LISTENER.get_or_init(|| {
        let listener = std::net::TcpListener::bind("127.0.0.1:23333")
            .expect("无法绑定哑TCP监听器到127.0.0.1:23333");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else {
                    continue;
                };
                let mut buf = [0u8; 4096];
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = s.read(&mut buf);
            }
        })
    });
}

fn sine_frame() -> Vec<u8> {
    let sample_rate = 48000;
    let frame_samples = (sample_rate * 20) / 1000;
    let mut pcm = Vec::with_capacity(frame_samples * 2 * 2);
    for i in 0..frame_samples {
        let t = i as f64 / sample_rate as f64;
        let val = ((std::f64::consts::PI * 2.0 * 440.0 * t).sin() * 8000.0) as i16;
        pcm.extend_from_slice(&val.to_le_bytes());
        pcm.extend_from_slice(&val.to_le_bytes());
    }
    pcm
}

fn rms(data: &[i16]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = data.iter().map(|&x| (x as f64).powi(2)).sum();
    (sum_sq / data.len() as f64).sqrt()
}

fn wait_for_frames(min_count: usize, timeout: Duration) -> bool {
    let start = Instant::now();
    loop {
        if start.elapsed() >= timeout {
            return false;
        }
        if let Ok(guard) = RECEIVED_FRAMES.lock() {
            if guard.len() >= min_count {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// 测试串行锁：帧容器为进程级静态，并行执行会互相串扰。
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// 测试用的一对上下文：发送端已登记对端密钥与地址，接收端已装好 PCM 回调。
///
/// 上下文必须随实例一起存活：导出层实例只保存上下文地址，不持有所有权。
struct AudioPair {
    sender: SafeContext,
    receiver: SafeContext,
}

impl AudioPair {
    fn new() -> Self {
        let sender = create_context("sender-uuid");
        let receiver = create_context("receiver-uuid");
        set_temp_key(&sender, "remote-uuid");
        set_temp_key(&receiver, "remote-uuid");
        set_device_ip(&sender, "remote-uuid", "127.0.0.1");
        install_receiver(&receiver);
        Self { sender, receiver }
    }

    fn sender_core(&self) -> std::sync::Arc<notify_relay_core::api::Core> {
        common::core_of(&self.sender)
    }

    fn receiver_core(&self) -> std::sync::Arc<notify_relay_core::api::Core> {
        common::core_of(&self.receiver)
    }
}

/// 起一轮收发：接收端先监听，随后发送端推送若干帧。
fn push_frames(
    core_a: &notify_relay_core::api::Core,
    core_b: &notify_relay_core::api::Core,
    port: u16,
    frames: usize,
) {
    core_b.audio_start("recv".into(), port as i32, 48000, 2, "remote-uuid".into());
    core_a.audio_start("send".into(), port as i32, 48000, 2, "remote-uuid".into());
    let frame = sine_frame();
    for _ in 0..frames {
        core_a.audio_write_frame(frame.clone());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// 停止两端音频流。
fn stop_pair(core_a: &notify_relay_core::api::Core, core_b: &notify_relay_core::api::Core) {
    core_a.audio_stop();
    core_b.audio_stop();
}

/// 三个用例共用的前置：监听器、端口与一对上下文。
fn enter_serial_case() -> (AudioPair, u16) {
    ensure_tcp_listener();
    (AudioPair::new(), get_test_port())
}

#[test]
fn test_audio_basic_loopback() {
    let _serial = serial();
    init_logger();
    let (pair, port) = enter_serial_case();
    let core_a = pair.sender_core();
    let core_b = pair.receiver_core();
    reset_frames();

    push_frames(&core_a, &core_b, port, 20);
    assert!(wait_for_frames(1, Duration::from_secs(5)), "未收到音频帧");
    stop_pair(&core_a, &core_b);

    let captured = RECEIVED_FRAMES.lock().unwrap();
    assert!(!captured.is_empty(), "未捕获到音频帧");
    let energy = rms(&captured[0]);
    assert!(energy > 4000.0, "RMS 过低: {energy:.1}");
}

#[test]
fn test_audio_stop_start_idempotent() {
    let _serial = serial();
    init_logger();
    let (pair, port) = enter_serial_case();
    let core_a = pair.sender_core();
    let core_b = pair.receiver_core();

    for round in 0..2 {
        reset_frames();
        push_frames(&core_a, &core_b, port, 10);
        assert!(
            wait_for_frames(1, Duration::from_secs(5)),
            "第 {round} 轮: 未收到音频帧"
        );
        stop_pair(&core_a, &core_b);
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn test_audio_reconnect_multiple() {
    let _serial = serial();
    init_logger();
    let (pair, port) = enter_serial_case();
    let core_a = pair.sender_core();
    let core_b = pair.receiver_core();

    for round in 0..3 {
        reset_frames();
        push_frames(&core_a, &core_b, port, 10);
        assert!(
            wait_for_frames(5, Duration::from_secs(5)),
            "第 {round} 轮: 帧数不足"
        );

        let captured = RECEIVED_FRAMES.lock().unwrap().clone();
        let avg_rms: f64 = captured.iter().map(|x| rms(x)).sum::<f64>() / captured.len() as f64;
        assert!(
            avg_rms > 4000.0,
            "第 {round} 轮: 平均 RMS 过低: {avg_rms:.1}"
        );

        stop_pair(&core_a, &core_b);
        std::thread::sleep(Duration::from_millis(200));
    }
}
