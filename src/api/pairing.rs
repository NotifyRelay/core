//! 配对认证与锁屏延迟复刻占位的上下文级导出。
//!
//! 认证状态的事实源在 core（[`crate::pairing_auth`]）；占位队列挂在
//! [`crate::CoreContext`] 上，由平台按语义调用，不自持时间窗与匹配口径。

use super::Core;

#[uniffi::export]
impl Core {
    // ===== 配对认证状态 =====

    /// 判定对端出示的长期公钥与已锁定公钥的关系。
    ///
    /// 返回 `"unpaired"` / `"matched"` / `"changed"`；上下文不可用时按 `"unpaired"`，
    /// 调用方据此走「需要配对」分支而不是沿用未知状态。
    pub fn evaluate_presented_key(&self, device_uuid: String, presented_key: String) -> String {
        let Ok(mut guard) = self.ctx().lock() else {
            return "unpaired".to_string();
        };
        match crate::pairing_auth::evaluate_presented_key(&mut guard, &device_uuid, &presented_key)
        {
            crate::pairing_auth::PresentedKey::Unpaired => "unpaired".to_string(),
            crate::pairing_auth::PresentedKey::Matched => "matched".to_string(),
            crate::pairing_auth::PresentedKey::Changed => "changed".to_string(),
        }
    }

    /// 用长期密钥完成配对：派生共享密钥、写入认证状态并立即落库。
    pub fn complete_pairing_with_long_term_keys(
        &self,
        device_uuid: String,
        remote_lt_pub_key: String,
        display_name: String,
        last_ip: String,
    ) -> bool {
        let Ok(mut guard) = self.ctx().lock() else {
            return false;
        };
        crate::pairing_auth::complete_pairing(
            &mut guard,
            &device_uuid,
            &remote_lt_pub_key,
            &display_name,
            &last_ip,
        )
    }

    // ===== 锁屏延迟复刻占位 =====

    /// 登记占位；`ttl_ms` 非正时按默认存活时长。
    pub fn placeholder_add(&self, title: String, text: String, package_name: String, ttl_ms: i64) {
        let Ok(mut guard) = self.ctx().lock() else {
            return;
        };
        guard.placeholders.add(&title, &text, &package_name, ttl_ms);
    }

    /// 移除全部匹配占位，返回被移除条目的扁平序列 `[标题, 正文, 标题, 正文, ...]`。
    ///
    /// 调用方据此写去重标记：标记必须用占位自身的标题，否则与延迟复刻实际使用的键不一致。
    pub fn placeholder_remove_matching(
        &self,
        title: String,
        text: String,
        package_name: String,
    ) -> Vec<String> {
        let Ok(mut guard) = self.ctx().lock() else {
            return Vec::new();
        };
        let removed = guard
            .placeholders
            .remove_matching(&title, &text, &package_name);
        let mut flat = Vec::with_capacity(removed.len() * 2);
        for ph in removed {
            flat.push(ph.title);
            flat.push(ph.text);
        }
        flat
    }

    /// 是否存在匹配占位；顺带清理过期项。
    pub fn placeholder_is_present(
        &self,
        title: String,
        text: String,
        package_name: String,
    ) -> bool {
        let Ok(mut guard) = self.ctx().lock() else {
            return false;
        };
        guard.placeholders.is_present(&title, &text, &package_name)
    }

    /// 清理过期占位。
    pub fn placeholder_clear_expired(&self) {
        let Ok(mut guard) = self.ctx().lock() else {
            return;
        };
        guard.placeholders.clear_expired();
    }

    /// 清空全部占位。
    pub fn placeholder_clear(&self) {
        let Ok(mut guard) = self.ctx().lock() else {
            return;
        };
        guard.placeholders.clear();
    }
}
