//! 本机通知与聊天报文的无状态导出（顶层函数，无上下文）。
//!
//! 判定与构造的唯一实现在 [`crate::notify_forward`]；本层只做类型映射。

use super::types::*;

/// 本机通知是否应转发给对端。
///
/// 判定顺序：自身通知 → 启用条目命中 → 标题或正文为空。
/// `entries` 为扁平序列 `[关键词, 包名, 关键词, 包名, ...]`，两者均可为空串。
#[uniffi::export]
pub fn should_forward_local_notification(
    filter_self: bool,
    filter_no_title_or_text: bool,
    package_name: String,
    app_name: String,
    title: String,
    text: String,
    entries: Vec<String>,
) -> bool {
    crate::notify_forward::should_forward(
        filter_self,
        filter_no_title_or_text,
        &package_name,
        &app_name,
        &title,
        &text,
        &pairs(entries),
    )
}

/// 包名或应用名含自身标识即为自身通知。
///
/// 平台侧需要以同一口径做捷径判定（例如包名已命中时跳过应用名查询）时调用本入口，
/// 不另存一份自身标识常量。
#[uniffi::export]
pub fn is_self_notification(package_name: String, app_name: String) -> bool {
    crate::notify_forward::is_self_notification(&package_name, &app_name)
}

/// 通知历史记录键：时间 + 包名 + 来源设备。同键在历史表中原位替换。
#[uniffi::export]
pub fn notification_record_key(time: i64, package_name: String, device_uuid: String) -> String {
    crate::notify_forward::notification_record_key(time, &package_name, &device_uuid)
}

/// 构造 `DATA_NOTIFICATION` 新增报文；字段与顺序为对端解析契约。
#[uniffi::export]
pub fn build_local_notification_payload(fields: LocalNotificationPayload) -> WireMessage {
    WireMessage {
        header: "DATA_NOTIFICATION".to_string(),
        payload: crate::notify_forward::build_local_notification_payload(
            &fields.notification_key,
            fields.time,
            &fields.package_name,
            &fields.app_name,
            &fields.title,
            &fields.text,
            &fields.app_icon,
            fields.is_locked,
        ),
    }
}

/// 构造聊天测试报文；五字段与顺序为对端解析契约。
#[uniffi::export]
pub fn build_chat_payload(fields: ChatPayload) -> String {
    crate::notify_forward::build_chat_payload(
        &fields.package_name,
        &fields.app_name,
        &fields.title,
        &fields.text,
        fields.time,
    )
}

/// 去掉形如 `(xxx)` 的首个串首括注前缀并 trim。
#[uniffi::export]
pub fn normalize_notification_title(title: String) -> String {
    crate::notify_forward::normalize_title(&title)
}

/// 把扁平序列切成 `(关键词, 包名)` 对；奇数结尾的孤立项按空包名处理。
fn pairs(flat: Vec<String>) -> Vec<(String, String)> {
    flat.chunks(2)
        .map(|chunk| {
            let keyword = chunk[0].clone();
            let package = chunk.get(1).cloned().unwrap_or_default();
            (keyword, package)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_entries_are_paired() {
        assert_eq!(
            pairs(vec!["kw".into(), "pkg".into(), "only".into()]),
            vec![
                ("kw".to_string(), "pkg".to_string()),
                ("only".to_string(), String::new()),
            ]
        );
    }

    #[test]
    fn empty_entries_pass_filter() {
        assert!(should_forward_local_notification(
            true,
            true,
            "com.example.app".into(),
            "应用".into(),
            "标题".into(),
            "内容".into(),
            vec![],
        ));
    }

    #[test]
    fn self_notification_matches_package_or_app_name() {
        assert!(is_self_notification(
            "com.xzyht.notifyrelay".into(),
            "示例".into()
        ));
        assert!(is_self_notification(
            "com.example.app".into(),
            "NotifyRelay".into()
        ));
        assert!(!is_self_notification(
            "com.example.app".into(),
            "示例应用".into()
        ));
    }

    #[test]
    fn record_key_matches_platform_concat() {
        assert_eq!(
            notification_record_key(1_700_000_000_000, "notifyrelay.data".into(), "本机".into()),
            "1700000000000notifyrelay.data本机"
        );
    }
}
