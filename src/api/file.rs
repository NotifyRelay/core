//! 文件通道导出。

use super::types::{FileOfferResult, FileTransferEntry};
use super::Core;

#[uniffi::export]
impl Core {
    /// 发送一批文件给指定设备。
    ///
    /// `kind` 为 `clipboard` 或 `file`；`files` 为待发送文件的名称、路径、大小与 MIME。
    pub fn file_send_offer(
        &self,
        target_uuid: String,
        kind: String,
        files: Vec<super::types::FileMeta>,
    ) -> Result<FileOfferResult, super::CoreError> {
        let files_json = files_json(&files);
        let raw = crate::file_transfer::send_offer(self.ctx(), &target_uuid, &kind, &files_json);
        Ok(file_offer_result(&raw))
    }

    /// 取消一笔传输。
    pub fn file_cancel(&self, xid: u32) -> bool {
        crate::file_transfer::cancel(self.ctx(), xid)
    }

    /// 进行中传输快照。
    pub fn file_snapshot(&self) -> Result<Vec<FileTransferEntry>, super::CoreError> {
        let raw = crate::file_transfer::snapshot(self.ctx());
        Ok(transfer_entries(&raw))
    }
}

/// 文件清单序列化为领域层入参。
fn files_json(files: &[super::types::FileMeta]) -> String {
    let items: Vec<serde_json::Value> = files
        .iter()
        .map(|f| {
            serde_json::json!({
                "name": f.name,
                "path": f.path,
                "size": f.size,
                "mime": f.mime,
            })
        })
        .collect();
    serde_json::Value::Array(items).to_string()
}

/// 发送结果 JSON 转为 record。
fn file_offer_result(raw: &str) -> FileOfferResult {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return FileOfferResult {
            ok: false,
            xid: 0,
            transfer_id: String::new(),
            error_code: None,
            message: Some(raw.to_string()),
        };
    };
    let opt = |key: &str| {
        value
            .get(key)
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };
    FileOfferResult {
        ok: value.get("ok").and_then(|x| x.as_bool()).unwrap_or(false),
        xid: value.get("xid").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
        transfer_id: opt("transferId").unwrap_or_default(),
        error_code: opt("errorCode"),
        message: opt("message"),
    }
}

/// 传输快照 JSON 转为 record 列表。
fn transfer_entries(raw: &str) -> Vec<FileTransferEntry> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|v| FileTransferEntry {
            xid: v.get("xid").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            direction: v
                .get("direction")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string(),
            peer: v
                .get("peer")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string(),
            kind: v
                .get("kind")
                .and_then(|x| x.as_str())
                .unwrap_or_default()
                .to_string(),
            done: v.get("done").and_then(|x| x.as_u64()).unwrap_or(0),
            total: v.get("total").and_then(|x| x.as_u64()).unwrap_or(0),
            archive: v.get("archive").and_then(|x| x.as_bool()).unwrap_or(false),
        })
        .collect()
}
