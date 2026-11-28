//! 音频、剪贴板、状态合并与应用同步的导出实现。

use super::json::{str_or_empty, str_or_null};
use super::types::*;
use super::Core;

#[uniffi::export]
impl Core {
    // ===== 音频 =====

    /// 启动音频流。`direction` 为 `send` 或 `recv`。
    pub fn audio_start(
        &self,
        direction: String,
        port: i32,
        sample_rate: i32,
        channels: i32,
        remote_uuid: String,
    ) -> i32 {
        crate::audio_stream::start(
            self.ctx(),
            &direction,
            port,
            sample_rate,
            channels,
            &remote_uuid,
        )
    }

    /// 写入一帧 PCM 数据。
    pub fn audio_write_frame(&self, pcm_data: Vec<u8>) -> i32 {
        crate::audio_stream::write_pcm_frame(self.ctx(), &pcm_data)
    }

    /// 停止音频流。
    pub fn audio_stop(&self) -> i32 {
        crate::audio_stream::stop_stream(self.ctx())
    }

    /// 音频流是否活跃。
    pub fn audio_is_active(&self) -> bool {
        crate::audio_stream::is_active(self.ctx())
    }

    // ===== 剪贴板 =====

    /// 剪贴板内容变更：构造并发送到指定目标设备集合。
    pub fn clipboard_on_changed(
        &self,
        targets: Vec<String>,
        mime: String,
        content: String,
        now_ms: i64,
        force: bool,
    ) -> Result<ClipboardSendOutcome, super::CoreError> {
        let queue = self.queue_handle();
        if queue == 0 {
            return Err(super::CoreError::Unavailable);
        }
        let raw = crate::clipboard::on_changed_for(
            self.ctx_ptr() as usize,
            queue,
            &targets,
            &mime,
            &content,
            now_ms,
            force,
        );
        Ok(clipboard_send_outcome(&raw))
    }

    /// 剪贴板内容接收。
    pub fn clipboard_on_received(
        &self,
        payload_json: String,
        now_ms: i64,
    ) -> Result<ClipboardReceived, super::CoreError> {
        let raw = crate::clipboard::on_received_for(self.ctx_ptr() as usize, &payload_json, now_ms);
        Ok(clipboard_received(&raw))
    }

    // ===== 状态合并推送 =====

    /// 推送超级岛全量状态；`is_query` 为真表示响应状态查询。
    pub fn push_superisland_state(
        &self,
        device_uuid: String,
        full_json: String,
        is_end: bool,
        is_query: bool,
    ) -> Result<bool, super::CoreError> {
        Ok(self.push_state(device_uuid, full_json, is_end, is_query, false))
    }

    /// 推送媒体全量状态；`is_query` 为真表示响应状态查询。
    pub fn push_media_state(
        &self,
        device_uuid: String,
        full_json: String,
        is_end: bool,
        is_query: bool,
    ) -> Result<bool, super::CoreError> {
        Ok(self.push_state(device_uuid, full_json, is_end, is_query, true))
    }

    // ===== 应用同步 =====

    /// 图标请求。
    ///
    /// `release_pending` 为真时先解除同批包名的旧登记（聚合入口），
    /// 为假时保留进行中的登记（原语入口）。
    pub fn app_sync_request_icons(
        &self,
        query: IconQuery,
        release_pending: bool,
    ) -> Result<IconRequest, super::CoreError> {
        Ok(self.icon_request(query, release_pending))
    }

    /// 清除已完成的图标请求登记。
    pub fn app_sync_clear_icon_pending(
        &self,
        packages: Vec<String>,
    ) -> Result<(), super::CoreError> {
        let mut guard = self.lock()?;
        crate::app_sync::clear_icon_pending(&mut guard.app_sync, &packages);
        Ok(())
    }
}

impl Core {
    /// 图标请求的共同实现。
    fn push_state(
        &self,
        device_uuid: String,
        full_json: String,
        is_end: bool,
        is_query: bool,
        is_media: bool,
    ) -> bool {
        crate::state_merge::push_state(
            self.ctx_ptr() as usize,
            self.queue_handle(),
            &device_uuid,
            &full_json,
            is_end,
            is_query,
            is_media,
        ) == 0
    }

    /// 图标请求的共同实现；`release_pending` 为真时先解除同批包名的旧登记。
    fn icon_request(&self, query: IconQuery, release_pending: bool) -> IconRequest {
        let Ok(mut guard) = self.lock() else {
            return IconRequest {
                package_names: Vec::new(),
                payload: String::new(),
            };
        };
        if release_pending {
            crate::app_sync::clear_icon_pending(&mut guard.app_sync, &query.packages);
        }
        let (package_names, payload) = crate::app_sync::prepare_icon_request(
            &mut guard.app_sync,
            &query.packages,
            &query.installed,
            &query.cached,
            &query.app_device,
            &query.source_device_uuid,
            query.now_ms,
        );
        IconRequest {
            package_names,
            payload,
        }
    }
}

/// 剪贴板发送结果：领域层以 JSON 表达，本层转为 enum。
fn clipboard_send_outcome(raw: &str) -> ClipboardSendOutcome {
    let Some(value) = parse_json(raw) else {
        return ClipboardSendOutcome::Skipped {
            reason: raw.to_string(),
        };
    };
    match str_or_null(&value, "action").as_deref() {
        Some("sent") => ClipboardSendOutcome::Sent,
        Some("file_transfer") => ClipboardSendOutcome::FileTransfer {
            kind: str_or_empty(&value, "kind"),
        },
        _ => ClipboardSendOutcome::Skipped {
            reason: str_or_empty(&value, "reason"),
        },
    }
}

/// 剪贴板接收结果；领域层的失败分支返回空内容文本，与本映射一致。
fn clipboard_received(raw: &str) -> ClipboardReceived {
    let Some(value) = parse_json(raw) else {
        return ClipboardReceived {
            clipboard_type: TEXT.to_string(),
            content: String::new(),
        };
    };
    ClipboardReceived {
        clipboard_type: str_or_null(&value, "type").unwrap_or_else(|| TEXT.to_string()),
        content: str_or_empty(&value, "content"),
    }
}

/// 解析 JSON；非法输入时为 `None`。
fn parse_json(raw: &str) -> Option<serde_json::Value> {
    serde_json::from_str(raw).ok()
}

/// 剪贴板类型的默认取值。
const TEXT: &str = "text";
