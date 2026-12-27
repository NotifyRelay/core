//! MiPlay 音频导出实现。

use super::Core;
use crate::miplay::{
    MiPlayActionKind, MiPlayDevice, MiPlayFailure, MiPlayIdentity, MiPlayReceiverConfig,
    MiPlaySnapshot,
};

const IDENTITY_KEY: &str = "miplay_receiver_identity";
const VOLUME_KEY: &str = "miplay_receiver_volume";

#[uniffi::export]
impl Core {
    /// 读取当前 MiPlay 音频状态与发现结果。
    pub fn miplay_snapshot(&self) -> MiPlaySnapshot {
        self.miplay.snapshot()
    }

    /// 开始局域网 MiPlay 目标发现。
    pub fn miplay_start_discovery(&self) -> Option<MiPlayFailure> {
        self.miplay.start_discovery()
    }

    /// 停止目标发现。
    pub fn miplay_stop_discovery(&self) {
        self.miplay.stop_discovery();
    }

    /// 开始向选定 MiPlay 设备发送音频。
    pub fn miplay_send_start(&self, device_id: String) -> Option<MiPlayFailure> {
        self.miplay.start_send(&device_id)
    }

    /// 使用保存的设备快照开始发送音频。
    pub fn miplay_send_start_target(&self, device: MiPlayDevice) -> Option<MiPlayFailure> {
        self.miplay.start_send_target(device)
    }

    /// 写入采集到的 PCM16 小端数据。
    pub fn miplay_send_push_pcm(
        &self,
        sample_rate: u32,
        channels: u16,
        pcm16_le: Vec<u8>,
    ) -> Option<MiPlayFailure> {
        self.miplay.push_pcm(sample_rate, channels, pcm16_le)
    }

    /// 暂停发送端媒体输出。
    pub fn miplay_send_pause(&self) -> Option<MiPlayFailure> {
        self.miplay.sender_pause()
    }

    /// 恢复发送端媒体输出。
    pub fn miplay_send_resume(&self) -> Option<MiPlayFailure> {
        self.miplay.sender_resume()
    }

    /// 设置 MiPlay 发送端音量。
    pub fn miplay_send_set_volume(&self, volume: u32) -> Option<MiPlayFailure> {
        self.miplay.sender_set_volume(volume)
    }

    /// 停止发送并释放会话资源。
    pub fn miplay_send_stop(&self) {
        self.miplay.stop_send();
    }

    /// 启动 MiPlay 接收端；身份与初始音量由 core 持久化。
    pub fn miplay_receive_start(&self, config: MiPlayReceiverConfig) -> Option<MiPlayFailure> {
        let (identity, volume) = match self.miplay_identity_and_volume() {
            Ok(value) => value,
            Err(message) => {
                return Some(MiPlayFailure::new("identity_store_failed", message));
            }
        };
        self.miplay.start_receive(config, identity, volume)
    }

    /// 停止接收端并撤销局域网通告。
    pub fn miplay_receive_stop(&self) {
        self.miplay.stop_receive();
    }

    /// 向媒体来源转发播放控制。
    pub fn miplay_receive_action(
        &self,
        action: MiPlayActionKind,
        position_ms: u64,
    ) -> Option<MiPlayFailure> {
        self.miplay.receiver_action(action, position_ms)
    }

    /// 设置接收端音量并持久化为下次启动音量。
    pub fn miplay_receive_set_volume(&self, percent: u32) -> Option<MiPlayFailure> {
        self.miplay.receiver_set_volume(percent)
    }

    /// 挂起接收端音频输出，保持媒体会话。
    pub fn miplay_receive_suspend_output(&self) {
        self.miplay.receiver_suspend_output();
    }

    /// 恢复接收端音频输出。
    pub fn miplay_receive_resume_output(&self) {
        self.miplay.receiver_resume_output();
    }
}

impl Core {
    fn miplay_identity_and_volume(&self) -> Result<(MiPlayIdentity, u32), String> {
        let mut ctx = self.lock().map_err(|_| "核心上下文不可用".to_string())?;
        let identity = {
            let store = ctx.ensure_persistence_for_write()?;
            let existing = store
                .get_config_value(IDENTITY_KEY)
                .and_then(|raw| serde_json::from_str::<MiPlayIdentity>(&raw).ok());
            match existing {
                Some(identity) => identity,
                None => {
                    let identity = MiPlayIdentity::generate();
                    let raw = serde_json::to_string(&identity)
                        .map_err(|error| format!("序列化 MiPlay 身份失败: {error}"))?;
                    store.save_config_value(IDENTITY_KEY, &raw)?;
                    identity
                }
            }
        };
        let volume = {
            let store = ctx.ensure_persistence_for_write()?;
            store
                .get_config_value(VOLUME_KEY)
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(50)
                .min(100)
        };
        Ok((identity, volume))
    }
}
