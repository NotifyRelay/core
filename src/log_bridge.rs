//! 平台日志桥。
//!
//! `log` 全局 logger 只能安装一次；本模块持有唯一安装点，平台侧通过回调接收日志。
//! UniFFI 导出层与 C ABI 委托层共用同一回调槽位。

use std::ffi::CString;
use std::os::raw::c_char;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Once;

/// 日志回调签名：`(level, message)`，message 为以 NUL 结尾的 UTF-8 串。
pub type LogCb = extern "C" fn(i32, *const c_char);

static LOG_CB: AtomicUsize = AtomicUsize::new(0);
static LOG_INIT: Once = Once::new();

struct PlatformLogBridge;

/// 把一条日志格式化为平台回调消息；返回 `None` 表示不转发。
///
/// 消息统一为 `module=<target> <原始消息>`，平台侧据此按模块检索。
/// 跳过规则：
/// 1. Trace 级不转发（quinn/tokio 调栈追踪量大）；
/// 2. `mdns_sd` 自身调试输出与业务无关；
/// 3. 纯调栈打点（形如 `-> xxx;` / `<- xxx;`）与空消息；
/// 4. vendor shairplay 的逐请求调试行与 `Unhandled RTSP request` 重复，
///    只保留 `RTSP request connection_id=...` 与 `RTSP response`；
/// 5. `quinn` / `quinn_proto` 的 DEBUG（连接驱动、包收发）只保留 WARN 及以上。
fn format_record(record: &log::Record) -> Option<String> {
    if record.level() > log::Level::Debug {
        return None;
    }
    let target = record.target();
    if target.starts_with("mdns_sd") {
        return None;
    }
    if (target.starts_with("quinn") || target.starts_with("quinn_proto"))
        && record.level() == log::Level::Debug
    {
        return None;
    }
    let msg = record.args().to_string();
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return None;
    }
    if (trimmed.starts_with("->") || trimmed.starts_with("<-"))
        && trimmed.ends_with(';')
        && trimmed.len() <= 64
    {
        return None;
    }
    if target.contains("shairplay")
        && trimmed.starts_with("RTSP request")
        && !trimmed.contains("connection_id=")
    {
        return None;
    }
    Some(format!("module={} {}", target, msg))
}

impl log::Log for PlatformLogBridge {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        let Some(message) = format_record(record) else {
            return;
        };
        let val = LOG_CB.load(Ordering::Relaxed);
        if val == 0 {
            return;
        }
        let cb: LogCb = unsafe { std::mem::transmute(val) };
        if let Ok(c_msg) = CString::new(message) {
            cb(record.level() as i32, c_msg.as_ptr());
        }
    }
    fn flush(&self) {}
}

static LOG_BRIDGE: PlatformLogBridge = PlatformLogBridge;

/// 安装全局 logger（进程内只生效一次）。
pub fn init() {
    LOG_INIT.call_once(|| {
        log::set_logger(&LOG_BRIDGE).ok();
        // 上限设 Debug：更低的 Trace 由 should_skip 过滤，不进入平台通道
        log::set_max_level(log::LevelFilter::Debug);
    });
}

/// 安装/清除日志回调；`None` 表示停止转发。
pub fn set_callback(cb: Option<LogCb>) {
    let val = match cb {
        Some(f) => f as usize,
        None => 0,
    };
    LOG_CB.store(val, Ordering::Release);
}
