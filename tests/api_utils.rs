//! 工具接口语义测试（feature_id / 去重判定 / 内容去重 / 密码 / 统一去重）。

use notify_relay_core::api;

mod common;
use common::*;

// ==================== feature_id ====================

#[test]
fn test_compute_feature_id_returns_40_hex() {
    let s = api::compute_feature_id(
        "com.test.app".into(),
        String::new(),
        "Hello".into(),
        "World".into(),
        "inst-123".into(),
    );
    assert_eq!(s.len(), 40);
    assert!(s.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn test_compute_feature_id_deterministic() {
    let param = r#"{"chatInfo":{"title":"MyChat"}}"#;
    let r1 = api::compute_feature_id(
        "com.test.app".into(),
        param.into(),
        String::new(),
        String::new(),
        "inst-123".into(),
    );
    let r2 = api::compute_feature_id(
        "com.test.app".into(),
        param.into(),
        String::new(),
        String::new(),
        "inst-123".into(),
    );
    assert_eq!(r1, r2);
}

#[test]
fn test_compute_feature_id_distinguishes_inputs() {
    let chat_a = api::compute_feature_id(
        "com.test.app".into(),
        r#"{"chatInfo":{"title":"ChatA"}}"#.into(),
        String::new(),
        String::new(),
        String::new(),
    );
    let chat_b = api::compute_feature_id(
        "com.test.app".into(),
        r#"{"chatInfo":{"title":"ChatB"}}"#.into(),
        String::new(),
        String::new(),
        String::new(),
    );
    assert_ne!(chat_a, chat_b);

    let base = api::compute_feature_id(
        "com.test.app".into(),
        r#"{"baseInfo":{"title":"BaseT","content":"BaseC"}}"#.into(),
        String::new(),
        String::new(),
        String::new(),
    );
    assert_eq!(base.len(), 40);

    let highlight = api::compute_feature_id(
        "com.test.app".into(),
        r#"{"highlightInfo":{"title":"Highlight"}}"#.into(),
        String::new(),
        String::new(),
        String::new(),
    );
    assert_eq!(highlight.len(), 40);
}

// ==================== 内容去重（入站 10s 窗口）====================

#[test]
fn test_content_dedup_action_semantics() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let app = "App".to_string();
    let title = "Title".to_string();
    let text = "Body".to_string();

    // 未标记 → 0（未见）
    assert_eq!(
        core.content_dedup(0, app.clone(), title.clone(), text.clone()),
        0
    );
    // 标记已见 → 0
    assert_eq!(
        core.content_dedup(1, app.clone(), title.clone(), text.clone()),
        0
    );
    // 窗口内已见 → 1（纯查询不改变状态，重复查询结果一致）
    assert_eq!(
        core.content_dedup(0, app.clone(), title.clone(), text.clone()),
        1
    );
    assert_eq!(
        core.content_dedup(0, app.clone(), title.clone(), text.clone()),
        1
    );
    // 清除内容键 → 0，之后未见
    assert_eq!(
        core.content_dedup(2, app.clone(), title.clone(), text.clone()),
        0
    );
    assert_eq!(core.content_dedup(0, app, title, text), 0);
}

#[test]
fn test_content_dedup_edge_cases() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let empty = String::new();

    // 非法 action → -1
    assert_eq!(
        core.content_dedup(99, empty.clone(), empty.clone(), empty.clone()),
        -1
    );
    // 空 title/text 仍可用
    assert_eq!(
        core.content_dedup(0, empty.clone(), empty.clone(), empty.clone()),
        0
    );
    assert_eq!(
        core.content_dedup(1, empty.clone(), empty.clone(), empty.clone()),
        0
    );
    assert_eq!(
        core.content_dedup(0, empty.clone(), empty.clone(), empty.clone()),
        1
    );
}

#[test]
fn test_content_dedup_key_isolation() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let app = "App".to_string();

    assert_eq!(
        core.content_dedup(1, app.clone(), "A".into(), "1".into()),
        0
    );
    // 键不同的 (title,text) 互不影响
    assert_eq!(
        core.content_dedup(0, app.clone(), "A".into(), "2".into()),
        0
    );
    assert_eq!(core.content_dedup(0, app, "A".into(), "1".into()), 1);
}

// ==================== 统一去重 ====================

#[test]
fn test_dedup_action_semantics() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let key = "dedup-key-1".to_string();

    // action=0 首次检查 → 1（应发送）
    assert_eq!(core.dedup(0, key.clone(), 60000), 1);
    // 重复（pending 中）→ 0
    assert_eq!(core.dedup(0, key.clone(), 60000), 0);
    // action=2 清除 pending → 0，之后可再次发送
    assert_eq!(core.dedup(2, key.clone(), 0), 0);
    assert_eq!(core.dedup(0, key.clone(), 60000), 1);
    // action=1 标记已发送（同窗口长度）→ 0，TTL 内重复 → 0
    assert_eq!(core.dedup(1, key.clone(), 60000), 0);
    assert_eq!(core.dedup(0, key.clone(), 60000), 0);
    // action=3 按各条目自身过期时刻清理 → 0；60s 窗口内条目仍在，重复查询仍为 0
    assert_eq!(core.dedup(3, key.clone(), 0), 0);
    assert_eq!(core.dedup(0, key, 60000), 0);
}

#[test]
fn test_dedup_edge_cases() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 无效 action → -1
    assert_eq!(core.dedup(99, "k".into(), 0), -1);
    // 空 key 且 action=0 → 0（不允许发送）
    assert_eq!(core.dedup(0, String::new(), 0), 0);
}

#[test]
fn test_dedup_keys_independent() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert_eq!(core.dedup(0, "k1".into(), 60000), 1);
    assert_eq!(core.dedup(0, "k2".into(), 60000), 1);
    assert_eq!(core.dedup(0, "k1".into(), 60000), 0);
}

// ==================== 通知去重判定 ====================

#[test]
fn test_should_deduplicate_identical_returns_true() {
    assert!(api::should_deduplicate(
        "App".into(),
        "Hello".into(),
        "World".into(),
        "App".into(),
        "Hello".into(),
        "World".into(),
    ));
}

#[test]
fn test_should_deduplicate_different_app_returns_false() {
    assert!(!api::should_deduplicate(
        "QQ".into(),
        "Hello".into(),
        "World".into(),
        "WeChat".into(),
        "Hello".into(),
        "World".into(),
    ));
}

#[test]
fn test_should_deduplicate_completely_different_returns_false() {
    assert!(!api::should_deduplicate(
        "App".into(),
        "Completely different title".into(),
        "Completely different text body that is very long".into(),
        "App".into(),
        "Something else entirely".into(),
        "Another message that shares no words with the other".into(),
    ));
}

#[test]
fn test_should_deduplicate_empty_both_returns_true() {
    assert!(api::should_deduplicate(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
    ));
}

// ==================== 密码 ====================

#[test]
fn test_derive_password_hash_deterministic() {
    let s1 = api::derive_password_hash("mypassword".into());
    let s2 = api::derive_password_hash("mypassword".into());
    assert_eq!(s1, s2);
    assert!(!s1.is_empty());
}

#[test]
fn test_generate_random_password_format() {
    let s1 = api::generate_random_password();
    let s2 = api::generate_random_password();
    assert_eq!(s1.len(), 12);
    assert_eq!(s2.len(), 12);
    assert_ne!(s1, s2);
}
