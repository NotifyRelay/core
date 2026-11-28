//! 过滤接口语义测试（配置设置 / 包名映射 / 模式判定）。

mod common;
use common::*;

#[test]
fn test_set_filter_config_invalid_json_fails() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(!core.set_filter_config("not-json".into()).unwrap());
    // 非法 JSON 后配置保持默认（mode=0 不过滤）
    assert!(core
        .check_filter_mode("com.any".into(), String::new(), String::new())
        .unwrap());
}

#[test]
fn test_whitelist_mode_semantics() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core
        .set_filter_config(
            r#"{"filterMode":1,"filterList":["com.allowed","com.app|blocked"]}"#.into(),
        )
        .unwrap());
    // 白名单：列表内通过
    assert!(check(&core, "com.allowed", "", ""));
    // 白名单：列表外拦截
    assert!(!check(&core, "com.blocked", "", ""));
    // 关键词条目：标题含关键词才通过
    assert!(check(&core, "com.app", "blocked content", ""));
    assert!(!check(&core, "com.app", "normal", ""));
}

#[test]
fn test_blacklist_mode_semantics() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core
        .set_filter_config(r#"{"filterMode":2,"filterList":["com.app|blocked"]}"#.into())
        .unwrap());
    // 黑名单：关键词命中拦截
    assert!(!check(&core, "com.app", "has blocked word", ""));
    // 黑名单：关键词未命中放行
    assert!(check(&core, "com.app", "normal", ""));
    // 黑名单：其他包放行
    assert!(check(&core, "com.other", "blocked", ""));
}

#[test]
fn test_default_mode_never_filters() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(check(&core, "com.any", "anything", "anything"));
}

#[test]
fn test_package_group_mapping() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 未启用映射时返回原包名
    assert_eq!(
        core.map_local_package("com.whatsapp".into()).unwrap(),
        "com.whatsapp"
    );

    // 启用映射
    assert!(core
        .set_filter_config(
            r#"{"enablePackageGroupMapping":true,"packageGroups":[{"groupName":"messaging","packages":["com.whatsapp","com.telegram"]}],"groupEnabled":{"messaging":true}}"#
                .into(),
        )
        .unwrap());
    assert_eq!(
        core.map_local_package("com.whatsapp".into()).unwrap(),
        "messaging"
    );
    // 不在组内的包返回原包名
    assert_eq!(
        core.map_local_package("com.unknown".into()).unwrap(),
        "com.unknown"
    );
}

#[test]
fn test_package_group_mapping_disabled_group() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core
        .set_filter_config(
            r#"{"enablePackageGroupMapping":true,"packageGroups":[{"groupName":"messaging","packages":["com.whatsapp"]}],"groupEnabled":{"messaging":false}}"#
                .into(),
        )
        .unwrap());
    // 组被禁用时不映射
    assert_eq!(
        core.map_local_package("com.whatsapp".into()).unwrap(),
        "com.whatsapp"
    );
}

#[test]
fn test_filter_config_replace_semantics() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core
        .set_filter_config(r#"{"filterMode":1,"filterList":["com.a"]}"#.into())
        .unwrap());
    assert!(check(&core, "com.a", "", ""));
    // 重新设置配置应整体替换，而不是追加
    assert!(core
        .set_filter_config(r#"{"filterMode":1,"filterList":["com.b"]}"#.into())
        .unwrap());
    assert!(!check(&core, "com.a", "", ""));
    assert!(check(&core, "com.b", "", ""));
}

/// 过滤模式判定；参数为空表示该项不参与比较。
fn check(core: &notify_relay_core::api::Core, pkg: &str, title: &str, text: &str) -> bool {
    core.check_filter_mode(pkg.into(), title.into(), text.into())
        .unwrap()
}
