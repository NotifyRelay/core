//! 设备列表接口语义测试（列表读取 / 已知设备登记与移除）。

mod common;
use common::*;

/// 迁移导入固定共享密钥，使设备具备「已配对」身份。
fn migrate_key(ctx: &notify_relay_core::SafeContext, uuid: &str) {
    let core = core_of(ctx);
    assert!(core
        .migrate_shared_secret(uuid.into(), [1u8; 32].to_vec())
        .unwrap());
}

fn find_device<'a>(
    list: &'a [notify_relay_core::api::types::DeviceEntry],
    uuid: &str,
) -> &'a notify_relay_core::api::types::DeviceEntry {
    list.iter()
        .find(|d| d.uuid == uuid)
        .unwrap_or_else(|| panic!("列表应包含设备 {uuid}"))
}

#[test]
fn test_device_list_empty() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core.get_device_list(30000, 30000).unwrap().is_empty());
}

#[test]
fn test_device_list_known_device_offline_placeholder() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    add_known(&ctx, "dev-1", "192.168.1.5");
    let list = core.get_device_list(30000, 30000).unwrap();
    let d = find_device(&list, "dev-1");
    assert_eq!(d.name, "");
    assert_eq!(d.ip, "192.168.1.5");
    assert_eq!(d.port, 23333); // 默认 TCP 端口
    assert_eq!(d.battery, -101); // 未知电量
    assert!(!d.connected);
    assert!(!d.paired);
    assert!(!d.online); // lastSeen=0 视为离线
    assert_eq!(d.last_seen, 0);
    assert_eq!(d.device_type, "");
    // core 派生字段：未知电量占位 → 派生值
    assert_eq!(d.battery_percent, -1);
    assert!(!d.is_charging);
    assert!(d.battery_unknown);
    assert!(!d.has_known_device_type); // deviceType 为空
}

#[test]
fn test_device_list_paired_device_placeholder() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 已配对（有密钥）但从未有状态 → 以 paired=true 占位
    migrate_key(&ctx, "dev-paired");
    let list = core.get_device_list(30000, 30000).unwrap();
    let d = find_device(&list, "dev-paired");
    assert!(d.paired);
    assert_eq!(d.ip, "");
    assert!(!d.online);
}

#[test]
fn test_device_list_paired_known_device() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    add_known(&ctx, "dev-1", "10.0.0.2");
    migrate_key(&ctx, "dev-1");
    let list = core.get_device_list(30000, 30000).unwrap();
    let d = find_device(&list, "dev-1");
    assert!(d.paired);
    assert_eq!(d.ip, "10.0.0.2");
}

#[test]
fn test_device_list_online_judgement() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    add_known(&ctx, "dev-1", "192.168.1.5");
    // lastSeen=0：离线占位。时间差(秒*1000) 超过常规阈值 → online=false
    let list = core.get_device_list(30000, 30000).unwrap();
    assert!(!find_device(&list, "dev-1").online);
    // 阈值极大时在线判定公式成立（now - lastSeen <= threshold）
    let list2 = core.get_device_list(i64::MAX / 2, i64::MAX / 2).unwrap();
    assert!(find_device(&list2, "dev-1").online);
    // threshold=0 时恒为离线
    let list3 = core.get_device_list(0, 0).unwrap();
    assert!(!find_device(&list3, "dev-1").online);
}

#[test]
fn test_device_list_remove_known_device() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    add_known(&ctx, "dev-1", "192.168.1.5");
    assert_eq!(core.get_device_list(30000, 30000).unwrap().len(), 1);
    remove_known(&ctx, "dev-1");
    assert!(core.get_device_list(30000, 30000).unwrap().is_empty());
}

#[test]
fn test_device_list_multiple_devices() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    add_known(&ctx, "dev-b", "1.1.1.1");
    add_known(&ctx, "dev-a", "2.2.2.2");
    let list = core.get_device_list(30000, 30000).unwrap();
    assert_eq!(list.len(), 2);
    let mut uuids: Vec<&str> = list.iter().map(|d| d.uuid.as_str()).collect();
    uuids.sort_unstable();
    assert_eq!(uuids, vec!["dev-a", "dev-b"]);
}
