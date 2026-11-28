//! 配对认证与锁屏延迟复刻占位的导出实现。
//!
//! 认证状态的事实源在 core（[`crate::pairing_auth`]）；占位队列挂在
//! [`crate::CoreContext`] 上，由平台按语义调用，不自持时间窗与匹配口径。

use super::types::PresentedKey;
use super::Core;

#[uniffi::export]
impl Core {
    // ===== 配对认证状态 =====

    /// 判定对端出示的长期公钥与已锁定公钥的关系。
    pub fn evaluate_presented_key(
        &self,
        device_uuid: String,
        presented_key: String,
    ) -> Result<PresentedKey, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(
            match crate::pairing_auth::evaluate_presented_key(
                &mut guard,
                &device_uuid,
                &presented_key,
            ) {
                crate::pairing_auth::PresentedKey::Unpaired => PresentedKey::Unpaired,
                crate::pairing_auth::PresentedKey::Matched => PresentedKey::Matched,
                crate::pairing_auth::PresentedKey::Changed => PresentedKey::Changed,
            },
        )
    }

    /// 用长期密钥完成配对：派生共享密钥、写入认证状态并立即落库。
    pub fn complete_pairing_with_long_term_keys(
        &self,
        device_uuid: String,
        remote_lt_pub_key: String,
        display_name: String,
        last_ip: String,
    ) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::pairing_auth::complete_pairing(
            &mut guard,
            &device_uuid,
            &remote_lt_pub_key,
            &display_name,
            &last_ip,
        ))
    }

    // ===== 锁屏延迟复刻占位 =====

    /// 登记占位；`ttl_ms` 非正时按默认存活时长。
    pub fn placeholder_add(
        &self,
        title: String,
        text: String,
        package_name: String,
        ttl_ms: i64,
    ) -> Result<(), super::CoreError> {
        let mut guard = self.lock()?;
        guard.placeholders.add(&title, &text, &package_name, ttl_ms);
        Ok(())
    }

    /// 移除全部匹配占位，返回被移除的标题与正文。
    ///
    /// 调用方据此写去重标记：标记必须用占位自身的标题，否则与延迟复刻实际使用的键不一致。
    pub fn placeholder_remove_matching(
        &self,
        title: String,
        text: String,
        package_name: String,
    ) -> Result<Vec<super::types::PlaceholderEntry>, super::CoreError> {
        let mut guard = self.lock()?;
        let removed = guard
            .placeholders
            .remove_matching(&title, &text, &package_name);
        Ok(removed
            .into_iter()
            .map(|ph| super::types::PlaceholderEntry {
                title: ph.title,
                text: ph.text,
            })
            .collect())
    }

    /// 是否存在匹配占位；顺带清理过期项。
    pub fn placeholder_is_present(
        &self,
        title: String,
        text: String,
        package_name: String,
    ) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(guard.placeholders.is_present(&title, &text, &package_name))
    }

    /// 清理过期占位。
    pub fn placeholder_clear_expired(&self) -> Result<(), super::CoreError> {
        let mut guard = self.lock()?;
        guard.placeholders.clear_expired();
        Ok(())
    }

    /// 清空全部占位。
    pub fn placeholder_clear(&self) -> Result<(), super::CoreError> {
        let mut guard = self.lock()?;
        guard.placeholders.clear();
        Ok(())
    }
}
