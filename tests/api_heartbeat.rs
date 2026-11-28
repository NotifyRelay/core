//! 心跳接口语义测试（调度器参数更新）。

mod common;
use common::*;

#[test]
fn test_update_heartbeat_params_without_scheduler_is_safe() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 未启动调度器（broadcast_info 为 None）时调用不崩溃
    core.update_heartbeat_scheduler_params("新设备名".into(), 85, "phone".into());
}
