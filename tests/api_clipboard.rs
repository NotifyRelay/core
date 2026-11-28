//! 剪贴板接口语义测试（内容变更发送 / 内容接收）。

use notify_relay_core::api::types::ClipboardSendOutcome;

mod common;
use common::*;

fn targets(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn test_on_changed_no_targets_skipped() {
    let (ctx, _queue) = create_ctx_with_queue();
    let core = core_of(&ctx);
    let result = core
        .clipboard_on_changed(
            targets(&[]),
            "text/plain".into(),
            "hello".into(),
            1000,
            false,
        )
        .unwrap();
    match result {
        ClipboardSendOutcome::Skipped { reason } => assert!(reason.contains("no targets")),
        other => panic!("应为 skipped: {other:?}"),
    }
}

#[test]
fn test_on_changed_sends_and_skips_unchanged() {
    let (ctx, _queue) = create_ctx_with_queue();
    let core = core_of(&ctx);
    // 首次发送
    let r1 = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "hello".into(),
            1000,
            false,
        )
        .unwrap();
    assert!(matches!(r1, ClipboardSendOutcome::Sent));
    // 内容未变且非 force → skipped
    let r2 = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "hello".into(),
            3000,
            false,
        )
        .unwrap();
    match r2 {
        ClipboardSendOutcome::Skipped { reason } => assert!(reason.contains("未改")),
        other => panic!("应为 skipped: {other:?}"),
    }
    // force 允许重发（now 已越过频率窗口）
    let r3 = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "hello".into(),
            5000,
            true,
        )
        .unwrap();
    assert!(matches!(r3, ClipboardSendOutcome::Sent));
    // 新内容 → sent
    let r4 = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "hello-2".into(),
            7000,
            false,
        )
        .unwrap();
    assert!(matches!(r4, ClipboardSendOutcome::Sent));
}

#[test]
fn test_on_changed_frequency_limit() {
    let (ctx, _queue) = create_ctx_with_queue();
    let core = core_of(&ctx);
    let r1 = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "c1".into(),
            1000,
            false,
        )
        .unwrap();
    assert!(matches!(r1, ClipboardSendOutcome::Sent));
    // 200ms 内再次发送（内容不同）→ 频率限制 skipped
    let r2 = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "c2".into(),
            1200,
            false,
        )
        .unwrap();
    match r2 {
        ClipboardSendOutcome::Skipped { reason } => assert!(reason.contains("频繁")),
        other => panic!("应为 skipped: {other:?}"),
    }
}

#[test]
fn test_on_changed_anti_loop() {
    let (ctx, _queue) = create_ctx_with_queue();
    let core = core_of(&ctx);
    // 收到远程内容（登记防循环窗）
    let recv = core
        .clipboard_on_received(
            r#"{"clipboardType":"text/plain","content":"loop-content"}"#.into(),
            1000,
        )
        .unwrap();
    assert_eq!(recv.clipboard_type, "text");
    // 窗口内同内容本地上报 → 防循环跳过
    let r = core
        .clipboard_on_changed(
            targets(&["dev-1"]),
            "text/plain".into(),
            "loop-content".into(),
            1500,
            false,
        )
        .unwrap();
    match r {
        ClipboardSendOutcome::Skipped { reason } => assert!(reason.contains("远程")),
        other => panic!("应为 skipped: {other:?}"),
    }
}

#[test]
fn test_on_changed_large_image_returns_file_transfer() {
    let (ctx, _queue) = create_ctx_with_queue();
    let core = core_of(&ctx);
    // 超过 2MB 阈值的 base64 图片（3MB 的 A）
    let big = "A".repeat(3 * 1024 * 1024);
    let r = core
        .clipboard_on_changed(targets(&["dev-1"]), "image/png".into(), big, 1000, false)
        .unwrap();
    match r {
        ClipboardSendOutcome::FileTransfer { kind } => assert_eq!(kind, "image"),
        other => panic!("应为 file_transfer: {other:?}"),
    }
}

#[test]
fn test_on_changed_large_text_returns_file_transfer() {
    let (ctx, _queue) = create_ctx_with_queue();
    let core = core_of(&ctx);
    let big = "A".repeat(2 * 1024 * 1024 + 1);
    let r = core
        .clipboard_on_changed(targets(&["dev-1"]), "text/plain".into(), big, 1000, false)
        .unwrap();
    match r {
        ClipboardSendOutcome::FileTransfer { kind } => assert_eq!(kind, "text"),
        other => panic!("应为 file_transfer: {other:?}"),
    }
}

#[test]
fn test_on_received_normalizes_type() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let r = core
        .clipboard_on_received(
            r#"{"clipboardType":"image/png","content":"AAA="}"#.into(),
            1000,
        )
        .unwrap();
    assert_eq!(r.clipboard_type, "image");
    assert_eq!(r.content, "AAA=");
}

#[test]
fn test_on_received_invalid_payload_returns_empty() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let r = core.clipboard_on_received("not-json".into(), 1000).unwrap();
    assert_eq!(r.clipboard_type, "text");
    assert_eq!(r.content, "");
}
