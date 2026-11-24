//! 锁屏延迟复刻的占位队列。
//!
//! 占位由远端入站通知登记（默认存活 [`DEFAULT_TTL_MS`]），本机在该窗口内入队到同一条
//! 通知时被取消：取消即表示本机已有同一内容，延迟复刻不再需要执行。
//!
//! 匹配口径：标题按 [`crate::notify_forward::normalize_title`] 归一后比较，正文与包名逐字比较。
//! 过期按条目的登记时刻与自身存活时长判定，不共享单一窗口。

use std::time::{SystemTime, UNIX_EPOCH};

/// 占位未指定存活时长时采用的默认值（毫秒）。
pub const DEFAULT_TTL_MS: i64 = 15_000;

/// 一条占位。
#[derive(Clone, Debug)]
pub struct Placeholder {
    pub title: String,
    pub text: String,
    pub package_name: String,
    pub create_time: i64,
    pub ttl: i64,
}

/// 占位队列状态。
#[derive(Default)]
pub struct PlaceholderQueue {
    pending: Vec<Placeholder>,
}

impl PlaceholderQueue {
    pub fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    /// 登记一条占位；存活时长非正时按 [`DEFAULT_TTL_MS`]。
    pub fn add(&mut self, title: &str, text: &str, package_name: &str, ttl_ms: i64) {
        let ttl = if ttl_ms > 0 { ttl_ms } else { DEFAULT_TTL_MS };
        self.pending.push(Placeholder {
            title: title.to_string(),
            text: text.to_string(),
            package_name: package_name.to_string(),
            create_time: now_ms(),
            ttl,
        });
    }

    /// 移除全部匹配项并返回它们；无匹配时返回空。
    pub fn remove_matching(
        &mut self,
        title: &str,
        text: &str,
        package_name: &str,
    ) -> Vec<Placeholder> {
        let normalized = crate::notify_forward::normalize_title(title);
        let mut removed = Vec::new();
        self.pending.retain(|ph| {
            let hit = crate::notify_forward::normalize_title(&ph.title) == normalized
                && ph.text == text
                && ph.package_name == package_name;
            if hit {
                removed.push(ph.clone());
            }
            !hit
        });
        removed
    }

    /// 是否存在匹配项；顺带清理过期项。
    pub fn is_present(&mut self, title: &str, text: &str, package_name: &str) -> bool {
        self.clear_expired();
        let normalized = crate::notify_forward::normalize_title(title);
        self.pending.iter().any(|ph| {
            crate::notify_forward::normalize_title(&ph.title) == normalized
                && ph.text == text
                && ph.package_name == package_name
        })
    }

    /// 清理全部过期项。
    pub fn clear_expired(&mut self) {
        let now = now_ms();
        self.pending.retain(|ph| now - ph.create_time <= ph.ttl);
    }

    /// 清空全部占位。
    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// 当前占位条数（含过期未清理项）。
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_then_remove_matches_on_normalized_title() {
        let mut q = PlaceholderQueue::new();
        q.add("(微博) 新消息", "正文", "com.sina.weibo", DEFAULT_TTL_MS);
        let removed = q.remove_matching("新消息", "正文", "com.sina.weibo");
        assert_eq!(removed.len(), 1);
        assert!(q.is_empty());
    }

    #[test]
    fn remove_requires_exact_text_and_package() {
        let mut q = PlaceholderQueue::new();
        q.add("标题", "正文", "pkg.a", DEFAULT_TTL_MS);
        assert!(q.remove_matching("标题", "正文 ", "pkg.a").is_empty());
        assert!(q.remove_matching("标题", "正文", "pkg.b").is_empty());
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn remove_returns_all_matching_entries() {
        let mut q = PlaceholderQueue::new();
        q.add("标题", "正文", "pkg", DEFAULT_TTL_MS);
        q.add("标题", "正文", "pkg", DEFAULT_TTL_MS);
        let removed = q.remove_matching("标题", "正文", "pkg");
        assert_eq!(removed.len(), 2);
        assert!(q.is_empty());
    }

    #[test]
    fn expired_entry_is_not_present_and_is_dropped() {
        let mut q = PlaceholderQueue::new();
        q.add("标题", "正文", "pkg", DEFAULT_TTL_MS);
        q.pending[0].create_time = now_ms() - DEFAULT_TTL_MS - 1;
        assert!(!q.is_present("标题", "正文", "pkg"));
        assert!(q.is_empty());
    }

    #[test]
    fn non_positive_ttl_falls_back_to_default() {
        let mut q = PlaceholderQueue::new();
        q.add("标题", "正文", "pkg", 0);
        assert_eq!(q.pending[0].ttl, DEFAULT_TTL_MS);
    }

    #[test]
    fn clear_expired_keeps_live_entries() {
        let mut q = PlaceholderQueue::new();
        q.add("旧", "旧", "pkg", DEFAULT_TTL_MS);
        q.add("新", "新", "pkg", DEFAULT_TTL_MS);
        q.pending[0].create_time = now_ms() - DEFAULT_TTL_MS - 1;
        q.clear_expired();
        assert_eq!(q.len(), 1);
        assert_eq!(q.pending[0].title, "新");
    }
}
