//! 生命周期接口语义测试（版本读取 / 关停信号 / 本机 IP）。

use notify_relay_core::api;

mod common;
use common::*;

#[test]
fn test_git_hash_returns_non_empty() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let hash = core.git_hash();
    assert!(!hash.is_empty());
    // 格式：提交哈希（7-40 位 hex），工作区未提交时带 -dirty 后缀
    let trimmed = hash.strip_suffix("-dirty").unwrap_or(&hash);
    assert!(trimmed.len() >= 7 && trimmed.len() <= 40);
    assert!(trimmed.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn test_crate_version_matches_abi() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert_eq!(core.crate_version(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn test_get_local_ip_returns_string() {
    let ip = api::get_local_ip();
    // 真实设备上应返回可解析的局域网 IP；无网络环境允许空
    if !ip.is_empty() {
        assert!(
            ip.parse::<std::net::IpAddr>().is_ok(),
            "应返回合法 IP 地址，实际: {ip}"
        );
    }
}

/// 关停信号是进程级状态：置位后可读，重建上下文时清除。
#[test]
fn test_shutdown_signal_lifecycle() {
    let _guard = SHUTDOWN_SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(!core.is_shutdown_requested());
    core.request_shutdown();
    assert!(core.is_shutdown_requested());
    notify_relay_core::lifecycle::clear_shutdown();
    assert!(!core.is_shutdown_requested());
}

static SHUTDOWN_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
