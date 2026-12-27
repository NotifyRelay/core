//! UniFFI 导出层。
//!
//! Kotlin 绑定由 gobley-uniffi-bindgen 生成；本层只做类型映射，
//! 业务逻辑位于各领域模块（`crypto` / `filter` / `network` / `sender_queue` / …）。

use std::os::raw::c_void;
use std::sync::Arc;

use crate::SafeContext;

pub(crate) mod callbacks;
mod file;
mod json;
mod media;
mod miplay;
mod notify;
mod pairing;
mod send;
mod state;
pub mod types;
mod util;
pub use self::notify::*;
pub use self::types::*;
pub use self::util::*;

/// 核心上下文句柄。
///
/// 内部保存上下文地址（进程生命周期内不释放）：后台线程以裸指针访问同一上下文，
/// 故不可在 `Drop` 中释放。以 `usize` 保存，满足 UniFFI 对 Object 的 Send/Sync 要求。
#[derive(uniffi::Object)]
pub struct Core {
    ptr: usize,
    miplay: Arc<crate::miplay::MiPlayManager>,
}

unsafe impl Send for Core {}
unsafe impl Sync for Core {}

/// 调用失败原因。
///
/// 上下文锁不可获取、核心未启动等「调用无法继续」的情形一律返回本错误，
/// 不返回占位字符串或占位结构。
#[derive(Debug, uniffi::Error)]
pub enum CoreError {
    /// 上下文不可用：实例已关停或内部锁中毒。
    Unavailable,
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoreError::Unavailable => write!(f, "核心上下文不可用"),
        }
    }
}

impl std::error::Error for CoreError {}

impl CoreError {
    /// 上下文锁不可获取时的统一错误。
    pub(crate) fn from_lock<T>(
        result: Result<T, std::sync::PoisonError<T>>,
    ) -> Result<T, CoreError> {
        result.map_err(|_| CoreError::Unavailable)
    }
}

impl Core {
    /// 上下文裸指针。
    pub(crate) fn ctx_ptr(&self) -> *mut c_void {
        self.ptr as *mut c_void
    }

    /// 上下文引用。
    pub(crate) fn ctx(&self) -> &SafeContext {
        unsafe { &*(self.ptr as *const SafeContext) }
    }

    /// 取上下文锁；不可用时返回 [`CoreError::Unavailable`]。
    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, crate::CoreContext>, CoreError> {
        CoreError::from_lock(self.ctx().lock())
    }
}

impl Core {
    /// 接管既有上下文指针，不初始化日志桥与后台线程。
    ///
    /// 供集成测试以隔离上下文驱动同一套导出接口，生产路径使用 [`Core::new`]。
    #[doc(hidden)]
    pub fn attach_context(ptr: usize) -> Arc<Self> {
        let miplay = create_miplay_manager(ptr);
        Arc::new(Self { ptr, miplay })
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.miplay.shutdown();
    }
}

fn create_miplay_manager(ptr: usize) -> Arc<crate::miplay::MiPlayManager> {
    let sink: crate::miplay::ConfigSink = Arc::new(move |key: &str, value: String| {
        let ctx = unsafe { &*(ptr as *const SafeContext) };
        let Ok(mut guard) = ctx.lock() else {
            return;
        };
        guard.ensure_persistence_loaded();
        let Some(store) = guard.persistence.as_ref() else {
            return;
        };
        if let Err(error) = store.save_config_value(key, &value) {
            log::warn!("MiPlay 配置保存失败: {}", error);
        }
    });
    Arc::new(crate::miplay::MiPlayManager::new(Some(sink)))
}

#[uniffi::export]
impl Core {
    /// 创建核心上下文。
    ///
    /// 初始化日志桥并启动心跳线程。
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        let ptr = crate::service::create_context();
        let ptr = ptr as usize;
        let miplay = create_miplay_manager(ptr);
        Arc::new(Self { ptr, miplay })
    }

    /// 构建版本（git 短哈希；工作区有改动时带 `-dirty`）。
    pub fn git_hash(&self) -> String {
        env!("NOTIFY_RELAY_GIT_HASH").to_string()
    }

    /// 核心库 crate 版本。
    pub fn crate_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    /// 请求关停本核心实例。
    ///
    /// 只置位全局关停信号，不获取上下文锁、不等待任何线程：
    /// 调用在上下文锁被阻塞占用时依然立即返回，用于从中枢卡死中恢复。
    /// 恢复正常工作需由平台侧重新创建核心实例。
    pub fn request_shutdown(&self) {
        self.miplay.shutdown();
        if crate::lifecycle::request_shutdown() {
            log::warn!("核心: 已请求关停");
        }
    }

    /// 是否已请求关停。
    pub fn is_shutdown_requested(&self) -> bool {
        crate::lifecycle::is_shutdown_requested()
    }
}
