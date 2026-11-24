//! 本机通知与聊天测试报文的公共判定与构造。
//!
//! 平台侧只提供采集结果与设备端口：过滤判定、记录键口径与报文字段顺序在此唯一。
//! 报文经 [`encode_ordered`] 输出：`serde_json::Value` 的对象按键排序，
//! 直接构造会打乱对端解析契约里的字段顺序。

use serde_json::Value;

/// 自身应用标识：包名或应用名含该串即视为自身通知。
const SELF_INDICATOR: &str = "notifyrelay";

/// 通知类型：新增。本应用只发送新增通知，不承担撤回语义。
const TYPE_NEW: &str = "New";

/// 条目是否命中通知。
///
/// 两者均为空时该条目无效；仅关键词时只看标题/内容；仅包名时只看包名；
/// 二者兼有时需同时命中。关键词按原文子串比较（忽略大小写），包名逐字相等；
/// 「非空白」只用于判断字段是否启用。
/// 关键词以空白分隔为多个词时，每个词各自命中标题或正文之一即算命中。
pub fn entry_matches(
    keyword: &str,
    entry_package: &str,
    package_name: &str,
    title: &str,
    text: &str,
) -> bool {
    let has_keyword = !keyword.trim().is_empty();
    let has_package = !entry_package.trim().is_empty();
    if !has_keyword && !has_package {
        return false;
    }

    let keyword_match = !has_keyword || keyword_matches(keyword, title, text);
    let package_match = !has_package || package_name == entry_package.trim();

    match (has_keyword, has_package) {
        (true, true) => keyword_match && package_match,
        (true, false) => keyword_match,
        (false, true) => package_match,
        (false, false) => false,
    }
}

/// 关键词是否命中标题或正文。
///
/// 单个词按子串命中标题或正文；以空白分隔的多个词要求每个词各自命中标题或正文之一，
/// 允许不同词分别落在标题与正文（形如「米家 手表」的条目在通知里常被拆到两栏）。
fn keyword_matches(keyword: &str, title: &str, text: &str) -> bool {
    let trimmed = keyword.trim();
    if trimmed.is_empty() {
        return false;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() <= 1 {
        return contains_ignore_case(title, trimmed) || contains_ignore_case(text, trimmed);
    }
    tokens
        .iter()
        .all(|token| contains_ignore_case(title, token) || contains_ignore_case(text, token))
}

/// 包名或应用名含自身标识即视为自身通知。
pub fn is_self_notification(package_name: &str, app_name: &str) -> bool {
    contains_ignore_case(package_name, SELF_INDICATOR)
        || contains_ignore_case(app_name, SELF_INDICATOR)
}

/// 本机通知是否应转发给对端。
///
/// 判定顺序即短路顺序：自身通知 → 启用条目命中 → 标题或正文为空。
/// 「过滤无标题或无内容」取「任一为空」，与平台侧开关的表述一致。
pub fn should_forward(
    filter_self: bool,
    filter_no_title_or_text: bool,
    package_name: &str,
    app_name: &str,
    title: &str,
    text: &str,
    entries: &[(String, String)],
) -> bool {
    if filter_self && is_self_notification(package_name, app_name) {
        return false;
    }
    if entries.iter().any(|(keyword, entry_package)| {
        entry_matches(keyword, entry_package, package_name, title, text)
    }) {
        return false;
    }
    if filter_no_title_or_text && (title.trim().is_empty() || text.trim().is_empty()) {
        return false;
    }
    true
}

/// 记录键：时间 + 包名 + 来源设备。同键在历史表中原位替换。
pub fn notification_record_key(time: i64, package_name: &str, device_uuid: &str) -> String {
    format!("{}{}{}", time, package_name, device_uuid)
}

/// 构造 `DATA_NOTIFICATION` 新增报文。
///
/// 字段与顺序为对端解析契约：`type` / `notificationKey` / `time` / `timeStamp` /
/// `notificationType` / `packageName` / `appName` / `title` / `text` /
/// 可选 `appIcon` / `isLocked`。`timeStamp` 是字符串形态的同一时刻。
#[allow(clippy::too_many_arguments)]
pub fn build_local_notification_payload(
    notification_key: &str,
    time: i64,
    package_name: &str,
    app_name: &str,
    title: &str,
    text: &str,
    app_icon: &str,
    is_locked: bool,
) -> String {
    let mut fields: Vec<(&str, Value)> = vec![
        ("type", Value::from("DATA_NOTIFICATION")),
        ("notificationKey", Value::from(notification_key)),
        ("time", Value::from(time)),
        ("timeStamp", Value::from(time.to_string())),
        ("notificationType", Value::from(TYPE_NEW)),
        ("packageName", Value::from(package_name)),
        ("appName", Value::from(app_name)),
        ("title", Value::from(title)),
        ("text", Value::from(text)),
    ];
    if !app_icon.is_empty() {
        fields.push(("appIcon", Value::from(app_icon)));
    }
    fields.push(("isLocked", Value::from(is_locked)));
    encode_ordered(&fields)
}

/// 构造聊天测试报文。
///
/// 五字段与顺序为对端解析契约：`packageName` / `appName` / `title` / `text` / `time`。
pub fn build_chat_payload(
    package_name: &str,
    app_name: &str,
    title: &str,
    text: &str,
    time: i64,
) -> String {
    encode_ordered(&[
        ("packageName", Value::from(package_name)),
        ("appName", Value::from(app_name)),
        ("title", Value::from(title)),
        ("text", Value::from(text)),
        ("time", Value::from(time)),
    ])
}

/// 去掉形如 `(xxx)` 的首个括注前缀并 trim。
///
/// 只在串首匹配，括注内至少一个字符，仅去掉第一段，末态 trim。
/// 占位匹配与被动去重都以本口径比较标题，平台侧不再持有第二份实现。
pub fn normalize_title(title: &str) -> String {
    strip_leading_parenthesized(title).trim().to_string()
}

/// 去掉串首第一段 `(...)`；不匹配时原样返回。
fn strip_leading_parenthesized(input: &str) -> &str {
    let mut chars = input.char_indices();
    match chars.next() {
        Some((_, '(')) => {}
        _ => return input,
    }
    for (idx, ch) in chars {
        if ch == ')' {
            // idx 为 ')' 在串内的字节位置；括注内至少一个字符要求 idx > 1
            return if idx > 1 { &input[idx + 1..] } else { input };
        }
    }
    input
}

/// 忽略大小写的包含判定。
fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// 按给定顺序拼接 JSON 对象。
///
/// 键经 [`json_string`] 转义、值走 [`Value`] 的 `Display`，两侧都不返回 `Result`，
/// 因此没有失败分支，也不在 cdylib 边界产生 panic。
fn encode_ordered(fields: &[(&str, Value)]) -> String {
    let mut out = String::with_capacity(64 + fields.len() * 24);
    out.push('{');
    for (index, (key, value)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&json_string(key));
        out.push(':');
        out.push_str(&value.to_string());
    }
    out.push('}');
    out
}

/// 把字符串编码为带引号的 JSON 字符串字面量。
///
/// `Value::String` 的 `Display` 与其余分支共用同一套转义规则。
fn json_string(raw: &str) -> String {
    Value::String(raw.to_string()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, p)| (k.to_string(), p.to_string()))
            .collect()
    }

    fn should_forward_default(package_name: &str, app_name: &str, title: &str, text: &str) -> bool {
        should_forward(true, true, package_name, app_name, title, text, &[])
    }

    #[test]
    fn ordinary_notification_is_forwarded() {
        assert!(should_forward_default(
            "com.example.app",
            "示例应用",
            "标题",
            "内容"
        ));
    }

    #[test]
    fn self_notification_is_filtered_by_package_or_app_name() {
        assert!(!should_forward_default(
            "com.xzyht.notifyrelay",
            "示例",
            "标题",
            "内容"
        ));
        assert!(!should_forward_default(
            "com.example.app",
            "NotifyRelay",
            "标题",
            "内容"
        ));
        assert!(should_forward(
            false,
            true,
            "com.example.app",
            "NotifyRelay",
            "标题",
            "内容",
            &[]
        ));
    }

    #[test]
    fn either_blank_field_is_filtered() {
        assert!(!should_forward_default(
            "com.example.app",
            "示例应用",
            "",
            ""
        ));
        assert!(!should_forward_default(
            "com.example.app",
            "示例应用",
            "   ",
            ""
        ));
        // 仅其一为空同样命中；关闭开关后放行
        assert!(!should_forward_default(
            "com.example.app",
            "示例应用",
            "",
            "内容"
        ));
        assert!(!should_forward_default(
            "com.example.app",
            "示例应用",
            "标题",
            ""
        ));
        assert!(should_forward(
            false,
            false,
            "com.example.app",
            "示例应用",
            "标题",
            "",
            &[]
        ));
    }

    #[test]
    fn keyword_entry_matches_title_or_text_ignoring_case() {
        let e = entries(&[("标题", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        let e = entries(&[("内容", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        let e = entries(&[("无关", "")]);
        assert!(should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        // 大小写不敏感：条目存小写、标题存大写同样命中
        let e = entries(&[("ticket", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "TICKET 到期",
            "内容",
            &e
        ));
        let e = entries(&[("TICKET", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "ticket 到期",
            &e
        ));
    }

    #[test]
    fn multi_word_keyword_matches_across_title_and_text() {
        // 内置条目形如「米家 手表」：两个词分居标题与正文时仍命中
        let e = entries(&[("米家 手表", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.xiaomi.smarthome",
            "米家",
            "米家",
            "手表电量不足",
            &e
        ));
        // 任一词未命中即整条不命中
        let e = entries(&[("米家 手表", "")]);
        assert!(should_forward(
            true,
            true,
            "com.xiaomi.smarthome",
            "米家",
            "米家",
            "台灯已开启",
            &e
        ));
        // 全部词落在同一字段同样命中
        let e = entries(&[("应用商店 正在安装", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.xiaomi.market",
            "应用商店",
            "应用商店",
            "正在安装 微信",
            &e
        ));
        // 关键词首尾空白不参与分词
        let e = entries(&[("  录音机   正在录音  ", "")]);
        assert!(!should_forward(
            true,
            true,
            "com.android.soundrecorder",
            "录音机",
            "录音机",
            "正在录音",
            &e
        ));
    }

    #[test]
    fn package_entry_requires_exact_package_name() {
        let e = entries(&[("", "com.example.app")]);
        assert!(!should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        // 前缀不同包不算命中：条目包名整体相等才过滤
        let e = entries(&[("", "com.example")]);
        assert!(should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        // 大小写差异不算命中
        let e = entries(&[("", "com.example.APP")]);
        assert!(should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        let e = entries(&[("", "com.other")]);
        assert!(should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
    }

    #[test]
    fn entry_with_both_fields_requires_both_to_match() {
        let e = entries(&[("标题", "com.other")]);
        assert!(should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
        let e = entries(&[("标题", "com.example.app")]);
        assert!(!should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
    }

    #[test]
    fn empty_entry_never_matches() {
        let e = entries(&[("", ""), (" ", "  ")]);
        assert!(should_forward(
            true,
            true,
            "com.example.app",
            "应用",
            "标题",
            "内容",
            &e
        ));
    }

    #[test]
    fn record_key_is_time_package_device() {
        assert_eq!(
            notification_record_key(1_700_000_000_000, "notifyrelay.data", "本机"),
            "1700000000000notifyrelay.data本机"
        );
    }

    #[test]
    fn local_notification_payload_keeps_field_order() {
        let raw = build_local_notification_payload(
            "local_1",
            1_700_000_000_000,
            "notifyrelay.data",
            "示例应用",
            "标题",
            "内容",
            "",
            true,
        );
        assert_eq!(
            raw,
            "{\"type\":\"DATA_NOTIFICATION\",\"notificationKey\":\"local_1\",\
\"time\":1700000000000,\"timeStamp\":\"1700000000000\",\
\"notificationType\":\"New\",\"packageName\":\"notifyrelay.data\",\
\"appName\":\"示例应用\",\"title\":\"标题\",\"text\":\"内容\",\"isLocked\":true}"
        );
        // appIcon 为空时不写入报文；非空时位于 text 与 isLocked 之间
        let with_icon = build_local_notification_payload(
            "local_1", 1, "pkg", "应用", "标题", "内容", "AAAA", false,
        );
        let icon_at = with_icon.find("\"appIcon\"").expect("应写入 appIcon");
        let text_at = with_icon.find("\"text\"").expect("应写入 text");
        let locked_at = with_icon.find("\"isLocked\"").expect("应写入 isLocked");
        assert!(text_at < icon_at && icon_at < locked_at);
    }

    #[test]
    fn chat_payload_keeps_field_order() {
        assert_eq!(
            build_chat_payload("com.xzyht.notifyrelay", "NotifyRelay", "聊天测试", "hi", 42),
            "{\"packageName\":\"com.xzyht.notifyrelay\",\"appName\":\"NotifyRelay\",\
\"title\":\"聊天测试\",\"text\":\"hi\",\"time\":42}"
        );
    }

    #[test]
    fn payload_escapes_special_characters() {
        let raw = build_chat_payload("pkg", "应用", "标题", "行1\n\"引号\"\\", 1);
        let parsed: Value = serde_json::from_str(&raw).expect("应为合法 JSON");
        assert_eq!(parsed["text"], Value::from("行1\n\"引号\"\\"));
    }

    #[test]
    fn normalize_title_strips_single_leading_parenthesized_prefix() {
        assert_eq!(normalize_title("(微博) 新消息"), "新消息");
        assert_eq!(normalize_title("  (微博)新消息  "), "(微博)新消息");
        assert_eq!(normalize_title("()空括注"), "()空括注");
        assert_eq!(normalize_title("(a)(b)文本"), "(b)文本");
        assert_eq!(normalize_title("无括注"), "无括注");
        assert_eq!(normalize_title(""), "");
    }
}
