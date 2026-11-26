//! 文件通道导出。

use super::Core;

#[uniffi::export]
impl Core {
    /// 发送一批文件给指定设备。
    ///
    /// `kind` 为 "clipboard" 或 "file"；`files_json` 为 `[{name,path,size,mime}]`。
    /// 返回 `{ok,xid,transferId,errorCode?,message?}`。
    pub fn file_send_offer(&self, target_uuid: String, kind: String, files_json: String) -> String {
        crate::file_transfer::send_offer(self.ctx(), &target_uuid, &kind, &files_json)
    }

    /// 取消一笔传输。
    pub fn file_cancel(&self, xid: u32) -> bool {
        crate::file_transfer::cancel(self.ctx(), xid)
    }

    /// 进行中传输快照。
    pub fn file_snapshot(&self) -> String {
        crate::file_transfer::snapshot(self.ctx())
    }
}
