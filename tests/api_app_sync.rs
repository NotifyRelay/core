//! 应用同步接口语义测试（图标请求 / 图标响应 / 应用列表请求与响应）。

use notify_relay_core::api::types::{IconQuery, IconRequest};

mod common;
use common::*;

fn app_device(map: &[(&str, &[&str])]) -> std::collections::HashMap<String, Vec<String>> {
    map.iter()
        .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
        .collect()
}

fn strs(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// 发起一次图标请求；`release_pending` 决定是否先解除同批包名的旧登记。
#[allow(clippy::too_many_arguments)]
fn request_icons(
    core: &notify_relay_core::api::Core,
    packages: &[&str],
    installed: &[&str],
    cached: &[&str],
    app_device_map: &[(&str, &[&str])],
    source: &str,
    now_ms: i64,
    release_pending: bool,
) -> IconRequest {
    core.app_sync_request_icons(
        IconQuery {
            packages: strs(packages),
            installed: strs(installed),
            cached: strs(cached),
            app_device: app_device(app_device_map),
            source_device_uuid: source.into(),
            now_ms,
        },
        release_pending,
    )
    .unwrap()
}

#[test]
fn test_prepare_icon_request_filters_installed_and_cached() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let result = request_icons(
        &core,
        &["com.a", "com.b", "com.c", "com.d"],
        &["com.b"],
        &["com.c"],
        &[],
        "dev-1",
        1000,
        false,
    );
    // 仅未安装且未缓存的包进入请求
    assert_eq!(result.package_names, vec!["com.a", "com.d"]);
    assert!(result.payload.contains("ICON_REQUEST"));
}

#[test]
fn test_prepare_icon_request_single_package_uses_package_name() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let result = request_icons(
        &core,
        &["com.a", "com.b"],
        &["com.b"],
        &[],
        &[],
        "dev-1",
        1000,
        false,
    );
    // 仅剩一个待请求包时使用 packageName 字段（与平台端解析契约一致）
    assert!(result.payload.contains("\"packageName\":\"com.a\""));
}

#[test]
fn test_prepare_icon_request_device_association() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 包关联了源设备 dev-1 → 请求
    let result = request_icons(
        &core,
        &["com.a"],
        &[],
        &[],
        &[("com.a", &["dev-1"])],
        "dev-1",
        1000,
        false,
    );
    assert_eq!(result.package_names, vec!["com.a"]);
    // 包关联的是其它设备（非源设备）→ 不请求
    let result2 = request_icons(
        &core,
        &["com.other"],
        &[],
        &[],
        &[("com.other", &["dev-2"])],
        "dev-1",
        2000,
        false,
    );
    assert!(result2.package_names.is_empty());
    assert!(result2.payload.is_empty());
}

#[test]
fn test_prepare_icon_request_all_cached_empty() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let result = request_icons(
        &core,
        &["com.a"],
        &[],
        &["com.a"],
        &[],
        "dev-1",
        1000,
        false,
    );
    // 全部已缓存 → 无需请求
    assert!(result.package_names.is_empty());
}

#[test]
fn test_parse_icon_response() {
    let payload = r#"{"icons":[{"packageName":"com.a","iconData":"AAA="}],"missing":["com.b"]}"#;
    let parsed = notify_relay_core::api::app_sync_parse_icon_response(payload.into());
    assert_eq!(parsed.icons.len(), 1);
    assert_eq!(parsed.icons[0].package_name, "com.a");
    assert_eq!(parsed.icons[0].icon_data, "AAA=");
    assert_eq!(parsed.missing, vec!["com.b"]);
}

#[test]
fn test_build_applist_request() {
    let msg = notify_relay_core::api::app_sync_build_applist_request("user".into(), 1234567890);
    assert_eq!(msg.header, "DATA_APP_LIST_REQUEST");
    let v: serde_json::Value = serde_json::from_str(&msg.payload).unwrap();
    assert_eq!(v["type"], "APP_LIST_REQUEST");
    assert_eq!(v["scope"], "user");
    assert_eq!(v["time"], 1234567890);
}

#[test]
fn test_parse_applist_response() {
    let payload = r#"{"scope":"user","total":1,"apps":[{"packageName":"com.a","appName":"AppA"}]}"#;
    let parsed = notify_relay_core::api::app_sync_parse_applist_response(payload.into());
    assert_eq!(parsed.apps.len(), 1);
    assert_eq!(parsed.apps[0].package_name, "com.a");
    assert_eq!(parsed.apps[0].app_name, "AppA");
    assert_eq!(parsed.scope, "user");
}

#[test]
fn test_clear_icon_pending_after_prepare() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let _ = request_icons(
        &core,
        &["com.a", "com.b"],
        &[],
        &[],
        &[],
        "dev-1",
        1000,
        false,
    );
    // TTL 内再次 prepare 视为进行中
    let r2 = request_icons(
        &core,
        &["com.a", "com.b"],
        &[],
        &[],
        &[],
        "dev-1",
        2000,
        false,
    );
    assert!(r2.package_names.is_empty());
    // 清理后再次请求应重新生成
    core.app_sync_clear_icon_pending(strs(&["com.a", "com.b"]))
        .unwrap();
    let r3 = request_icons(
        &core,
        &["com.a", "com.b"],
        &[],
        &[],
        &[],
        "dev-1",
        3000,
        false,
    );
    assert_eq!(r3.package_names, vec!["com.a", "com.b"]);
}

#[test]
fn test_request_icons_matches_two_step_primitives() {
    // 聚合入口与「clear + prepare」两步串联的报文结果必须等价（含已有 pending 的情形）
    let agg_ctx = create_ctx();
    let two_ctx = create_ctx();
    let agg = core_of(&agg_ctx);
    let two = core_of(&two_ctx);
    let packages = ["com.a", "com.b", "com.c"];

    // 两个上下文都先登记同一批包名，使 pending 状态一致
    let _ = request_icons(&agg, &packages, &[], &[], &[], "dev-1", 900, false);
    let _ = request_icons(&two, &packages, &[], &[], &[], "dev-1", 900, false);

    // 两步：先清空候选包名登记，再 prepare
    two.app_sync_clear_icon_pending(strs(&packages)).unwrap();
    let two_step = request_icons(&two, &packages, &[], &[], &[], "dev-1", 1000, false);
    let aggregated = request_icons(&agg, &packages, &[], &[], &[], "dev-1", 1000, true);
    assert_eq!(aggregated.package_names, two_step.package_names);
    assert_eq!(aggregated.payload, two_step.payload);
    assert_eq!(aggregated.package_names.len(), 3);
}

#[test]
fn test_request_icons_clears_previous_pending() {
    // 聚合入口自带旧登记解除：连续调用仍能重新生成请求报文
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let first = request_icons(&core, &["com.a"], &[], &[], &[], "dev-1", 1000, false);
    assert_eq!(first.package_names, vec!["com.a"]);

    // 对照：两步原语不做 clear 时，同一 TTL 窗口内被判定为进行中
    let still_pending = request_icons(&core, &["com.a"], &[], &[], &[], "dev-1", 2000, false);
    assert!(still_pending.package_names.is_empty());

    // 聚合入口自带 clear，同一时间点仍能重新生成
    let second = request_icons(&core, &["com.a"], &[], &[], &[], "dev-1", 2000, true);
    assert_eq!(second.package_names, vec!["com.a"]);
}

#[test]
fn test_request_icons_still_honors_filters() {
    // 聚合入口保留 prepare 的全部过滤语义
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let result = request_icons(
        &core,
        &["com.installed", "com.cached", "com.other"],
        &["com.installed"],
        &["com.cached"],
        &[("com.other", &["dev-2"])],
        "dev-1",
        1000,
        true,
    );
    assert!(result.package_names.is_empty());
}
