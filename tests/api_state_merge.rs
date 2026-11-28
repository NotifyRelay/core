//! 状态合并引擎接口语义测试（状态推送 / 入站报文解析）。

use notify_relay_core::api;

mod common;
use common::*;

const FULL_STATE: &str = r#"{"featureId":"f1","title":"t","text":"c"}"#;

#[test]
fn test_push_invalid_queue_fails() {
    let ctx = create_ctx();
    assert!(!push_superisland(
        &ctx, 0, "dev-1", FULL_STATE, false, false
    ));
    assert!(!push_media(&ctx, 0, "dev-1", FULL_STATE, false, false));
}

#[test]
fn test_push_superisland_state_success() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();
    assert!(push_superisland(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));
}

#[test]
fn test_push_media_state_success() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));
}

#[test]
fn test_push_multiple_updates_success() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();
    assert!(push_superisland(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));
    // 同设备连续推送（差量合并路径）不失败
    assert!(push_superisland(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));
    // 多设备并行会话
    assert!(push_superisland(
        &ctx,
        queue_handle,
        "dev-2",
        FULL_STATE,
        false,
        false
    ));
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));
}

#[test]
fn test_push_with_end_flag() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();
    // 结束标记（会话收尾）仍返回成功
    assert!(push_superisland(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        true,
        false
    ));
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        true,
        false
    ));
}

#[test]
fn test_push_query_flag() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();
    // 平台查询推送路径
    assert!(push_superisland(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        true
    ));
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        true
    ));
}

/// 媒体状态推送回归测试：FULL → 差量 → FULL 发送链路正常。
///
/// 将 DELTA 注入接收路径并断言「远端下一帧为 FULL」的完整重同步验证由 crate 内单元测试覆盖，
/// 集成测试无法访问私有 `handle_state_message`，也无法检查发送队列内部内容。
#[test]
fn test_media_resync_sender_path() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();

    // 首次推送媒体状态（FULL，建立发送端基线）
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));

    // 推送变更（按差量发送）
    let changed = r#"{"featureIdOverride":"f1","title":"updated","text":"c"}"#;
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        changed,
        false,
        false
    ));

    // 再次推送全量（接收端重同步请求后，发送端应经 force_full_next 重发 FULL 而非 delta）
    assert!(push_media(
        &ctx,
        queue_handle,
        "dev-1",
        FULL_STATE,
        false,
        false
    ));
}

// ===== 超级岛入站解析 =====

fn parse_superisland(
    uuid: &str,
    pkg: &str,
    wire: &str,
) -> notify_relay_core::api::types::SuperIslandInbound {
    api::parse_superisland_inbound(uuid.into(), pkg.into(), wire.into())
        .unwrap_or_else(|| panic!("应解析为结构: {wire}"))
}

#[test]
fn test_parse_si_basic() {
    let wire = r#"{"packageName":"com.test","appName":"Test","title":"t1","text":"c1","param_v2_raw":"{\"k\":1}","featureKeyValue":"fid-abc","pics":{"icon":"base64data","empty":"","num":123},"type":"SUPERISLAND","hash":"x"}"#;
    let v = parse_superisland("uuid-1", "com.test", wire);
    assert_eq!(v.feature_id, "fid-abc");
    assert_eq!(v.package_name, "com.test");
    assert_eq!(v.app_name, "Test");
    assert_eq!(v.title.as_deref(), Some("t1"));
    assert_eq!(v.text.as_deref(), Some("c1"));
    assert_eq!(v.param_v2_raw.as_deref(), Some(r#"{"k":1}"#));
    assert!(!v.is_end);
    assert_eq!(v.source_key, "uuid-1|com.test|fid-abc");
    // pics：仅保留非空 string 值（空串与非字符串被过滤）
    assert_eq!(v.pics.get("icon").map(|s| s.as_str()), Some("base64data"));
    assert!(!v.pics.contains_key("empty"));
    assert!(!v.pics.contains_key("num"));
}

#[test]
fn test_parse_si_is_end() {
    let v = parse_superisland(
        "uuid-1",
        "com.test",
        r#"{"featureKeyValue":"fid","terminateValue":"__END__"}"#,
    );
    assert!(v.is_end);
    assert_eq!(v.feature_id, "fid");
}

#[test]
fn test_parse_si_not_end() {
    let v = parse_superisland(
        "uuid-1",
        "com.test",
        r#"{"featureKeyValue":"fid","terminateValue":"other"}"#,
    );
    assert!(!v.is_end);
}

#[test]
fn test_parse_si_feature_id_fallback() {
    // 无 featureKeyValue → 回退 compute_feature_id（sha1 hex，40 字符）
    let v = parse_superisland(
        "uuid-1",
        "com.test",
        r#"{"packageName":"com.test","title":"t1","text":"c1"}"#,
    );
    assert_eq!(v.feature_id.len(), 40, "sha1 hex 应为 40 字符");
    assert!(
        v.feature_id.chars().all(|c| c.is_ascii_hexdigit()),
        "应为 hex"
    );
    // sourceKey 仍含三段
    assert_eq!(v.source_key, format!("uuid-1|com.test|{}", v.feature_id));
}

#[test]
fn test_parse_si_feature_id_whitespace_falls_back() {
    // featureKeyValue 为纯空白 → 视为缺失，走回退
    let v = parse_superisland(
        "uuid-1",
        "com.test",
        r#"{"packageName":"com.test","featureKeyValue":"   "}"#,
    );
    assert_eq!(v.feature_id.len(), 40, "空白 featureKeyValue 应走回退");
}

#[test]
fn test_parse_si_source_key_format() {
    let v = parse_superisland("uuid-1", "com.mapped", r#"{"featureKeyValue":"fid"}"#);
    assert_eq!(v.source_key, "uuid-1|com.mapped|fid");
}

#[test]
fn test_parse_si_null_fields_when_missing() {
    let v = parse_superisland("uuid-1", "com.test", r#"{"packageName":"com.test"}"#);
    assert!(v.title.is_none(), "缺失 title 应为 none");
    assert!(v.text.is_none(), "缺失 text 应为 none");
    assert!(v.param_v2_raw.is_none(), "缺失 paramV2Raw 应为 none");
    assert_eq!(v.app_name, "", "缺失 appName 应为空串");
}

#[test]
fn test_parse_si_param_v2_raw_blank_is_none() {
    let v = parse_superisland(
        "uuid-1",
        "com.test",
        r#"{"packageName":"com.test","param_v2_raw":"   "}"#,
    );
    assert!(v.param_v2_raw.is_none(), "纯空白 paramV2Raw 应为 none");
}

#[test]
fn test_parse_si_pics_empty_string_filtered() {
    let v = parse_superisland(
        "uuid-1",
        "com.test",
        r#"{"featureKeyValue":"fid","pics":{"keep":"val","drop":""}}"#,
    );
    assert_eq!(v.pics.get("keep").map(|s| s.as_str()), Some("val"));
    assert!(!v.pics.contains_key("drop"));
}

#[test]
fn test_parse_si_invalid_json_returns_none() {
    assert!(
        api::parse_superisland_inbound("uuid-1".into(), "com.test".into(), "not json".into())
            .is_none()
    );
}

// ===== 通知入站解析 =====

#[test]
fn test_parse_notif_basic() {
    let v = api::parse_notification_inbound(
        r#"{"packageName":"com.test","appName":"Test","title":"t1","text":"c1","time":1234567890}"#
            .into(),
    )
    .unwrap();
    assert_eq!(v.package_name.as_deref(), Some("com.test"));
    assert_eq!(v.app_name.as_deref(), Some("Test"));
    assert_eq!(v.title.as_deref(), Some("t1"));
    assert_eq!(v.text.as_deref(), Some("c1"));
    assert_eq!(v.time, 1234567890);
}

#[test]
fn test_parse_notif_missing_fields_default() {
    let v = api::parse_notification_inbound(r#"{}"#.into()).unwrap();
    assert!(v.package_name.is_none(), "缺失 packageName 应为 none");
    assert!(v.app_name.is_none(), "缺失 appName 应为 none");
    assert!(v.title.is_none(), "缺失 title 应为 none");
    assert!(v.text.is_none(), "缺失 text 应为 none");
    assert_eq!(v.time, 0);
}

#[test]
fn test_parse_notif_missing_time_defaults_zero() {
    let v = api::parse_notification_inbound(r#"{"packageName":"com.test","title":"t1"}"#.into())
        .unwrap();
    assert_eq!(v.time, 0, "缺失 time 应为 0（平台自行替换为当前时间）");
}

#[test]
fn test_parse_notif_invalid_json_returns_none() {
    assert!(api::parse_notification_inbound("not json".into()).is_none());
}

#[test]
fn test_parse_notif_non_object_returns_none() {
    assert!(api::parse_notification_inbound(r#"[1,2,3]"#.into()).is_none());
}

// ===== 媒体入站解析 =====

#[test]
fn test_parse_media_basic() {
    let v = api::parse_media_inbound(
        r#"{"mediaType":"MUSIC","packageName":"com.music","appName":"Music","title":"t1","text":"c1","coverUrl":"data:image/jpeg;base64,abc","isPlaying":true,"time":1234567890}"#.into(),
    )
    .unwrap();
    assert_eq!(v.media_type.as_deref(), Some("MUSIC"));
    assert_eq!(v.package_name.as_deref(), Some("com.music"));
    assert_eq!(v.app_name.as_deref(), Some("Music"));
    assert_eq!(v.title.as_deref(), Some("t1"));
    assert_eq!(v.text.as_deref(), Some("c1"));
    assert_eq!(v.cover_image.as_deref(), Some("data:image/jpeg;base64,abc"));
    assert!(v.is_playing);
    assert!(!v.is_end);
    assert_eq!(v.time, 1234567890);
}

#[test]
fn test_parse_media_song_key_passthrough() {
    // 歌曲身份原样透传：歌词滚动期间对端据此判定是否换曲
    let v = api::parse_media_inbound(r#"{"title":"某句歌词","songKey":"171234"}"#.into()).unwrap();
    assert_eq!(v.song_key.as_deref(), Some("171234"));
}

#[test]
fn test_parse_media_song_key_absent_is_none() {
    let v = api::parse_media_inbound(r#"{"title":"t"}"#.into()).unwrap();
    assert!(v.song_key.is_none(), "缺失 songKey 应为 none");
}

#[test]
fn test_parse_media_is_end_by_media_type() {
    assert!(
        api::parse_media_inbound(r#"{"mediaType":"END"}"#.into())
            .unwrap()
            .is_end
    );
}

#[test]
fn test_parse_media_is_end_by_terminate_value() {
    assert!(
        api::parse_media_inbound(r#"{"terminateValue":"__END__"}"#.into())
            .unwrap()
            .is_end
    );
}

#[test]
fn test_parse_media_is_end_case_insensitive() {
    assert!(
        api::parse_media_inbound(r#"{"mediaType":"end"}"#.into())
            .unwrap()
            .is_end,
        "mediaType END 应忽略大小写"
    );
}

#[test]
fn test_parse_media_not_end() {
    assert!(
        !api::parse_media_inbound(r#"{"mediaType":"MUSIC","terminateValue":"other"}"#.into())
            .unwrap()
            .is_end
    );
}

#[test]
fn test_parse_media_is_playing_default_true() {
    assert!(
        api::parse_media_inbound(r#"{"title":"t1"}"#.into())
            .unwrap()
            .is_playing,
        "缺失 isPlaying 应缺省为 true"
    );
}

#[test]
fn test_parse_media_is_playing_false() {
    assert!(
        !api::parse_media_inbound(r#"{"isPlaying":false}"#.into())
            .unwrap()
            .is_playing
    );
}

#[test]
fn test_parse_media_progress_from_position() {
    // 采样位置 + 采样时刻 + 播放态 → 等价的计时器口径
    let v = api::parse_media_inbound(
        r#"{"title":"t","positionMs":30000,"durationMs":180000,"positionAt":1700000000000,"isPlaying":true}"#.into(),
    )
    .unwrap();
    assert_eq!(v.timer_type, 1, "播放中应为正计时进行");
    assert_eq!(v.timer_total, 180000);
    assert_eq!(v.timer_system_current, 1700000000000i64);
    assert_eq!(v.timer_when, 1700000000000i64 - 30000);
}

#[test]
fn test_parse_media_progress_paused() {
    let v = api::parse_media_inbound(
        r#"{"positionMs":1000,"durationMs":60000,"positionAt":1700000000000,"isPlaying":false}"#
            .into(),
    )
    .unwrap();
    assert_eq!(v.timer_type, 2, "暂停应取正计时暂停");
    assert_eq!(v.timer_when, 1700000000000i64 - 1000);
}

#[test]
fn test_parse_media_progress_without_duration_is_not_advancing() {
    let v = api::parse_media_inbound(
        r#"{"positionMs":1000,"positionAt":1700000000000,"isPlaying":true}"#.into(),
    )
    .unwrap();
    assert_eq!(v.timer_type, 0, "无总时长时不可推进");
    assert_eq!(v.timer_total, 0);
}

#[test]
fn test_parse_media_progress_absent_defaults_zero() {
    let v = api::parse_media_inbound(r#"{"title":"t"}"#.into()).unwrap();
    assert_eq!(v.timer_type, 0);
    assert_eq!(v.timer_when, 0);
    assert_eq!(v.timer_total, 0);
    assert_eq!(v.timer_system_current, 0);
}

#[test]
fn test_parse_media_progress_timer_fields_win() {
    // 发送端已按计时器口径给出时直接透传，不再由位置推导
    let v = api::parse_media_inbound(
        r#"{"timerType":2,"timerWhen":100,"timerTotal":900,"timerSystemCurrent":500,"positionMs":400}"#.into(),
    )
    .unwrap();
    assert_eq!(
        v.timer_type, 1,
        "timerType 由总时长与播放态派生，暂停由 isPlaying 表达"
    );
    assert_eq!(v.timer_when, 100);
    assert_eq!(v.timer_total, 900);
    assert_eq!(v.timer_system_current, 500);
}

#[test]
fn test_parse_media_cover_image_pure_passthrough() {
    let v =
        api::parse_media_inbound(r#"{"coverUrl":"http://example.com/cover.jpg"}"#.into()).unwrap();
    assert_eq!(
        v.cover_image.as_deref(),
        Some("http://example.com/cover.jpg")
    );
}

#[test]
fn test_parse_media_missing_fields_default() {
    let v = api::parse_media_inbound(r#"{}"#.into()).unwrap();
    assert!(v.media_type.is_none(), "缺失 mediaType 应为 none");
    assert!(v.package_name.is_none(), "缺失 packageName 应为 none");
    assert!(v.app_name.is_none(), "缺失 appName 应为 none");
    assert!(v.title.is_none(), "缺失 title 应为 none");
    assert!(v.text.is_none(), "缺失 text 应为 none");
    assert!(v.cover_image.is_none(), "缺失 coverImage 应为 none");
    assert!(v.is_playing);
    assert!(!v.is_end);
    assert_eq!(v.time, 0);
}

#[test]
fn test_parse_media_invalid_json_returns_none() {
    assert!(api::parse_media_inbound("not json".into()).is_none());
}

#[test]
fn test_parse_media_non_object_returns_none() {
    assert!(api::parse_media_inbound(r#"[1,2,3]"#.into()).is_none());
}
