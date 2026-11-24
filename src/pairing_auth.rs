//! 配对认证状态与「公钥变更需重新配对」判定。
//!
//! 认证状态的事实源是 core 自身：配对阶段锁定的长期公钥（`crypto.device_keys` 的
//! `remote_pub_key`）与库内设备行的 `is_accepted`。平台侧不再各自持有一份判定口径。
//!
//! 判据：无已接受记录即未配对；已接受且公钥一致即同一身份；已接受而公钥不一致视为
//! 对端换钥，必须重新配对，不能沿用旧密钥。

use crate::CoreContext;

/// 平台侧在缺少设备信息时使用的占位名；不作为库内设备名写入。
const PLACEHOLDER_DEVICE_NAME: &str = "未知设备";

/// 对端出示的长期公钥与 core 内认证状态的关系。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresentedKey {
    /// 无已接受的配对记录：需要配对。
    Unpaired,
    /// 已配对且公钥一致：沿用既有密钥。
    Matched,
    /// 已配对但公钥不一致：公钥变更，必须重新配对。
    Changed,
}

/// 该设备是否已接受配对。
///
/// 有库内行时以行的 `is_accepted` 为准，否则按是否已锁定密钥判定；
/// 与 `build_device_row` 的取值口径一致。
pub fn is_accepted(ctx: &CoreContext, uuid: &str) -> bool {
    let paired = ctx.crypto.device_keys.contains_key(uuid);
    ctx.persisted_devices
        .get(uuid)
        .map(|info| paired || info.is_accepted)
        .unwrap_or(paired)
}

/// 该设备锁定的长期公钥；无记录时为空串。
pub fn locked_public_key(ctx: &CoreContext, uuid: &str) -> String {
    ctx.crypto
        .device_keys
        .get(uuid)
        .map(|entry| entry.remote_pub_key.clone())
        .unwrap_or_default()
}

/// 判定对端出示的长期公钥是否可沿用。
///
/// 未接受配对时返回 [`PresentedKey::Unpaired`]；已接受且公钥逐字相同时返回
/// [`PresentedKey::Matched`]；其余（含对端未出示公钥而本机已锁定非空公钥）返回
/// [`PresentedKey::Changed`]。
///
/// 入口自行加载持久化：本函数可先于任何其它 core 调用（例如首个 HANDSHAKE）到达，
/// 未加载时会把库内设备行读成空集，从而把已配对设备判成未配对。
pub fn evaluate_presented_key(ctx: &mut CoreContext, uuid: &str, presented: &str) -> PresentedKey {
    ctx.ensure_persistence_loaded();
    if !is_accepted(ctx, uuid) {
        return PresentedKey::Unpaired;
    }
    if locked_public_key(ctx, uuid) == presented {
        PresentedKey::Matched
    } else {
        PresentedKey::Changed
    }
}

/// 配对完成：派生共享密钥、写入认证状态与展示元数据并立即落库。
///
/// 设备名只在调用方给出真实名称时写入：平台侧完成配对的两条回调路径不携带名称，
/// 传入的是占位值，落库后会盖住心跳带来的真实名称。名称的常规写入方是
/// `rename_device` 与运行时注册表。
///
/// 密钥派生失败时返回 `false` 且不改动任何状态。
///
/// 派生成功即视为配对完成：密钥与认证态已在内存生效，库内设备行也已由派生流程写过一次。
/// 本函数末尾的重写只补充展示元数据，其失败不影响返回值——返回 `false` 会让平台侧按
/// 配对失败处理并唤醒等待者，与 core 已认定配对的结果相反；写库失败由后续 flush 兜底。
pub fn complete_pairing(
    ctx: &mut CoreContext,
    uuid: &str,
    remote_lt_pub_key: &str,
    display_name: &str,
    last_ip: &str,
) -> bool {
    if uuid.is_empty() || remote_lt_pub_key.is_empty() {
        return false;
    }
    if !crate::crypto::ops::derive_shared_secret(ctx, uuid, remote_lt_pub_key) {
        return false;
    }
    let now = crate::device_registry::now_sec();
    let entry = ctx
        .persisted_devices
        .entry(uuid.to_string())
        .or_insert_with(|| crate::persistence::PersistedDevice {
            uuid: uuid.to_string(),
            created_at: now,
            ..Default::default()
        });
    let display_name = display_name.trim();
    if !display_name.is_empty() && display_name != PLACEHOLDER_DEVICE_NAME {
        entry.display_name = display_name.to_string();
    }
    if !last_ip.is_empty() {
        entry.last_ip = last_ip.to_string();
    }
    entry.public_key = remote_lt_pub_key.to_string();
    entry.is_accepted = true;
    entry.updated_at = now;
    if !ctx.persist_device_row_now(uuid) {
        log::warn!("配对完成但设备行落库失败，等待后续 flush: {}", uuid);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> CoreContext {
        crate::test_support::temp_ctx("pairing_auth")
    }

    #[test]
    fn unknown_device_is_unpaired() {
        let mut c = ctx();
        assert!(!is_accepted(&c, "uuid-a"));
        assert_eq!(
            evaluate_presented_key(&mut c, "uuid-a", "pub"),
            PresentedKey::Unpaired
        );
    }

    #[test]
    fn matching_key_is_accepted_without_repairing() {
        let mut c = ctx();
        crate::crypto::ops::generate_keypair(&mut c);
        let key = peer_pub();
        assert!(complete_pairing(
            &mut c, "uuid-a", &key, "设备A", "10.0.0.2"
        ));
        assert!(is_accepted(&c, "uuid-a"));
        assert_eq!(
            evaluate_presented_key(&mut c, "uuid-a", &key),
            PresentedKey::Matched
        );
    }

    #[test]
    fn changed_key_requires_repairing() {
        let mut c = ctx();
        crate::crypto::ops::generate_keypair(&mut c);
        let first = peer_pub();
        assert!(complete_pairing(&mut c, "uuid-a", &first, "设备A", ""));
        let other = peer_pub();
        assert_eq!(
            evaluate_presented_key(&mut c, "uuid-a", &other),
            PresentedKey::Changed
        );
        // 对端未携带公钥时同样视为变更，不得沿用旧密钥
        assert_eq!(
            evaluate_presented_key(&mut c, "uuid-a", ""),
            PresentedKey::Changed
        );
    }

    #[test]
    fn complete_pairing_succeeds_even_when_row_write_fails() {
        // 库路径位于普通文件之下：目录无法创建，设备行落库必然失败
        let blocker = crate::test_support::temp_db_path("pairing_auth_blocker");
        std::fs::create_dir_all(blocker.parent().expect("临时路径应有父目录"))
            .expect("应能创建临时目录");
        std::fs::write(&blocker, b"").expect("应能写入占位文件");
        let mut c = CoreContext::with_db_override(blocker.join("rust_core.db"));
        crate::crypto::ops::generate_keypair(&mut c);
        assert!(complete_pairing(&mut c, "uuid-a", &peer_pub(), "设备A", ""));
        // 密钥与认证态已在内存生效，返回值不得与事实相反
        assert!(is_accepted(&c, "uuid-a"));
        std::fs::remove_file(&blocker).ok();
    }

    #[test]
    fn evaluate_presented_key_loads_persisted_rows_on_first_call() {
        let path = crate::test_support::temp_db_path("pairing_auth_reload");
        let mut first = CoreContext::with_db_override(path.clone());
        crate::crypto::ops::generate_keypair(&mut first);
        let key = peer_pub();
        assert!(complete_pairing(&mut first, "uuid-a", &key, "设备A", ""));
        // 新上下文指向同一库文件：未显式加载时判定仍须读到库内设备行
        let mut fresh = CoreContext::with_db_override(path);
        assert_eq!(
            evaluate_presented_key(&mut fresh, "uuid-a", &key),
            PresentedKey::Matched
        );
    }

    #[test]
    fn complete_pairing_rejects_empty_inputs() {
        let mut c = ctx();
        assert!(!complete_pairing(&mut c, "", "pub", "n", ""));
        assert!(!complete_pairing(&mut c, "uuid-a", "", "n", ""));
        assert!(!is_accepted(&c, "uuid-a"));
    }

    #[test]
    fn complete_pairing_writes_display_name_and_ip() {
        let mut c = ctx();
        crate::crypto::ops::generate_keypair(&mut c);
        assert!(complete_pairing(
            &mut c,
            "uuid-a",
            &peer_pub(),
            "客厅电脑",
            "10.0.0.9"
        ));
        let info = c.persisted_devices.get("uuid-a").expect("应写入设备行");
        assert_eq!(info.display_name, "客厅电脑");
        assert_eq!(info.last_ip, "10.0.0.9");
        assert!(info.is_accepted);
    }

    #[test]
    fn placeholder_display_name_is_not_persisted() {
        let mut c = ctx();
        crate::crypto::ops::generate_keypair(&mut c);
        assert!(complete_pairing(
            &mut c,
            "uuid-a",
            &peer_pub(),
            PLACEHOLDER_DEVICE_NAME,
            "10.0.0.9"
        ));
        let info = c.persisted_devices.get("uuid-a").expect("应写入设备行");
        // 占位名不落库：库行留空后由心跳与运行时注册表提供真实名称
        assert!(info.display_name.is_empty());
        assert!(info.is_accepted);
    }

    /// 对端生成的合法长期公钥（ECDH 派生需要可用曲线点）。
    fn peer_pub() -> String {
        use base64::Engine;
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let secret = p256::SecretKey::random(&mut rand::thread_rng());
        base64::engine::general_purpose::STANDARD
            .encode(secret.public_key().to_encoded_point(false).as_bytes())
    }
}
