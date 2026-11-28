//! 加密接口语义测试（ECDH / 共享密钥迁移 / 状态档案 / 本地状态加解密）。

use notify_relay_core::api::types::{DeviceKeyArchive, KeyArchive};
use notify_relay_core::api::Core;
use notify_relay_core::SafeContext;

mod common;
use common::*;

// ==================== ECDH ====================

#[test]
fn test_ecdh_keypair_lifecycle() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 初始无密钥对
    assert!(!core.ecdh_has_keypair().unwrap());
    assert!(core.ecdh_get_public_key().unwrap().is_none());
    // 生成密钥对
    core.ecdh_generate_keypair().unwrap();
    assert!(core.ecdh_has_keypair().unwrap());
    let pub_key = core.ecdh_get_public_key().unwrap();
    assert!(!pub_key.unwrap().is_empty());
}

#[test]
fn test_ecdh_shared_secret_agreement() {
    let ctx_a = create_ctx();
    let ctx_b = create_ctx();
    let a = core_of(&ctx_a);
    let b = core_of(&ctx_b);
    a.ecdh_generate_keypair().unwrap();
    b.ecdh_generate_keypair().unwrap();

    let pub_a = a.ecdh_get_public_key().unwrap().unwrap();
    let pub_b = b.ecdh_get_public_key().unwrap().unwrap();

    assert!(a
        .ecdh_derive_shared_secret("peer-b".into(), pub_b.clone())
        .unwrap());
    assert!(b.ecdh_derive_shared_secret("peer-a".into(), pub_a).unwrap());

    // 双方各自导出的 AES key 必须一致（两平台端协商一致性的核心契约）
    let key_a = a.export_device_key("peer-b".into()).unwrap().unwrap();
    let key_b = b.export_device_key("peer-a".into()).unwrap().unwrap();
    assert_eq!(key_a.aes_key_b64, key_b.aes_key_b64);
    // 远端公钥被记录
    assert_eq!(key_a.remote_pub_key, pub_b);
}

#[test]
fn test_ecdh_derive_shared_secret_errors() {
    let ctx = create_ctx();
    let core = core_of(&ctx);

    // 无密钥对 → false
    assert!(!core
        .ecdh_derive_shared_secret("peer".into(), "garbage-not-base64".into())
        .unwrap());

    // 有密钥对但公钥非法 base64 → false
    core.ecdh_generate_keypair().unwrap();
    assert!(!core
        .ecdh_derive_shared_secret("peer".into(), "garbage-not-base64".into())
        .unwrap());

    // 合法 base64 但非有效 P-256 公钥 → false
    assert!(!core
        .ecdh_derive_shared_secret("peer".into(), "AAAA".into())
        .unwrap());
}

// ==================== 共享密钥迁移 ====================

#[test]
fn test_migrate_shared_secret() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let key = [9u8; 32];

    // 长度非 32 → false
    assert!(!core
        .migrate_shared_secret("device-1".into(), key[..16].to_vec())
        .unwrap());
    assert!(!core
        .migrate_shared_secret("device-1".into(), Vec::new())
        .unwrap());

    // 正确 32 字节 → true，导出可验证
    assert!(core
        .migrate_shared_secret("device-1".into(), key.to_vec())
        .unwrap());
    let exported = core.export_device_key("device-1".into()).unwrap().unwrap();
    assert_eq!(exported.aes_key_b64, expected_b64(&key));
}

#[test]
fn test_export_device_key_unknown_returns_none() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core
        .export_device_key("unknown-device".into())
        .unwrap()
        .is_none());
}

#[test]
fn test_remove_device_clears_key() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let key = [3u8; 32];
    assert!(core
        .migrate_shared_secret("device-1".into(), key.to_vec())
        .unwrap());
    assert!(core.export_device_key("device-1".into()).unwrap().is_some());
    assert!(core.remove_device("device-1".into()).unwrap());
    assert!(core.export_device_key("device-1".into()).unwrap().is_none());
}

// ==================== 状态档案 ====================

#[test]
fn test_export_import_state_roundtrip() {
    let ctx_a = create_ctx();
    let ctx_b = create_ctx();
    let a = core_of(&ctx_a);
    let b = core_of(&ctx_b);

    // A：生成密钥对 + 迁移设备密钥
    a.ecdh_generate_keypair().unwrap();
    let key = [7u8; 32];
    assert!(a
        .migrate_shared_secret("device-1".into(), key.to_vec())
        .unwrap());

    // 导出档案
    let archive = a.export_state().unwrap().unwrap();
    assert!(archive.local_private_key_pem.is_some());
    assert!(archive.local_public_key_b64.is_some());
    assert_eq!(archive.devices.len(), 1);

    // 导入到 B
    assert!(b.import_state(archive).unwrap());
    assert!(b.ecdh_has_keypair().unwrap());

    // B 与 A 的本地公钥一致（私钥随状态迁移）
    assert_eq!(
        a.ecdh_get_public_key().unwrap(),
        b.ecdh_get_public_key().unwrap()
    );

    // 设备密钥一致
    let key_a = a.export_device_key("device-1".into()).unwrap().unwrap();
    let key_b = b.export_device_key("device-1".into()).unwrap().unwrap();
    assert_eq!(key_a.aes_key_b64, key_b.aes_key_b64);
}

#[test]
fn test_import_state_invalid_archive_fails() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let empty = KeyArchive {
        local_private_key_pem: None,
        local_public_key_b64: Some("not-a-key".into()),
        devices: Vec::new(),
    };
    // 私钥缺失时导入不产生可用密钥对，但调用本身成功
    core.import_state(empty).unwrap();
    assert!(!core.ecdh_has_keypair().unwrap());
}

// ==================== 本地状态加密 ====================

#[test]
fn test_local_state_encrypt_decrypt_roundtrip() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let plain = "hello-local-state-中文".to_string();

    let enc = core
        .encrypt_local_state(plain.clone(), "device-1".into())
        .unwrap()
        .unwrap();

    let dec = core
        .decrypt_local_state(enc, "device-1".into())
        .unwrap()
        .unwrap();
    assert_eq!(dec, plain);

    // 同一明文不同 nonce 加密，仍可解出相同明文
    let enc2 = core
        .encrypt_local_state(plain.clone(), "device-1".into())
        .unwrap()
        .unwrap();
    let dec2 = core
        .decrypt_local_state(enc2, "device-1".into())
        .unwrap()
        .unwrap();
    assert_eq!(dec2, plain);
}

#[test]
fn test_decrypt_local_state_tampered_fails() {
    let ctx = create_ctx();
    let core = core_of(&ctx);

    let enc = core
        .encrypt_local_state("secret".into(), "device-1".into())
        .unwrap()
        .unwrap();
    let mut bytes = enc.into_bytes();
    // 篡改 ciphertext 段（前 16 字符为 nonce 的 base64）
    bytes[20] = if bytes[20] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert!(core
        .decrypt_local_state(tampered, "device-1".into())
        .unwrap()
        .is_none());
}

#[test]
fn test_decrypt_local_state_invalid_ciphertext_fails() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    assert!(core
        .decrypt_local_state("AA".into(), "device-1".into())
        .unwrap()
        .is_none());
}

// ==================== 本地状态反序列化聚合入口 ====================

/// 为上下文准备可导出的状态：本地密钥对 + 一个设备密钥。
fn seed_state(ctx: &SafeContext) -> std::sync::Arc<Core> {
    let core = core_of(ctx);
    core.ecdh_generate_keypair().unwrap();
    assert!(core
        .migrate_shared_secret("device-1".into(), [7u8; 32].to_vec())
        .unwrap());
    core
}

/// 密钥档案序列化为落盘 JSON；反序列化聚合入口的明文入参即此形态。
fn plain_state(core: &Core) -> String {
    let archive = core.export_state().unwrap().unwrap();
    json_archive(archive).to_string()
}

fn json_archive(archive: KeyArchive) -> serde_json::Value {
    let mut devices = serde_json::Map::new();
    for DeviceKeyArchive { uuid, key } in archive.devices {
        devices.insert(
            uuid,
            serde_json::json!({
                "remote_pub_key": key.remote_pub_key,
                "aes_key_b64": key.aes_key_b64,
            }),
        );
    }
    serde_json::json!({
        "local_private_key_pem": archive.local_private_key_pem,
        "local_public_key_b64": archive.local_public_key_b64,
        "devices": serde_json::Value::Object(devices),
    })
}

#[test]
fn test_deserialize_local_state_plain_import() {
    // 明文状态直接导入可还原到另一上下文
    let src = create_ctx();
    let dst = create_ctx();
    let src_core = seed_state(&src);
    let dst_core = core_of(&dst);

    let plain = plain_state(&src_core);
    assert!(dst_core
        .deserialize_local_state(plain, "device-1".into(), false)
        .unwrap());

    // 导入后本地公钥与设备密钥一致
    assert_eq!(
        src_core.ecdh_get_public_key().unwrap(),
        dst_core.ecdh_get_public_key().unwrap()
    );
    let src_key = src_core
        .export_device_key("device-1".into())
        .unwrap()
        .unwrap();
    let dst_key = dst_core
        .export_device_key("device-1".into())
        .unwrap()
        .unwrap();
    assert_eq!(src_key.aes_key_b64, dst_key.aes_key_b64);
}

#[test]
fn test_deserialize_roundtrip_encrypted() {
    // 加密序列化 → 加密反序列化：状态可完整还原
    let src = create_ctx();
    let dst = create_ctx();
    let src_core = seed_state(&src);
    let dst_core = core_of(&dst);

    let encrypted = src_core
        .encrypt_local_state(plain_state(&src_core), "device-1".into())
        .unwrap()
        .unwrap();
    assert!(dst_core
        .deserialize_local_state(encrypted, "device-1".into(), true)
        .unwrap());
    assert_eq!(
        src_core.ecdh_get_public_key().unwrap(),
        dst_core.ecdh_get_public_key().unwrap()
    );
    assert!(dst_core.ecdh_has_keypair().unwrap());
}

#[test]
fn test_deserialize_local_state_wrong_uuid_fails() {
    // 设备 UUID 不同 → 派生的本地状态密钥不同 → 解密失败，状态不导入
    let src = create_ctx();
    let dst = create_ctx();
    let src_core = seed_state(&src);
    let dst_core = core_of(&dst);

    let encrypted = src_core
        .encrypt_local_state(plain_state(&src_core), "device-1".into())
        .unwrap()
        .unwrap();
    assert!(!dst_core
        .deserialize_local_state(encrypted, "device-2".into(), true)
        .unwrap());
    assert!(!dst_core.ecdh_has_keypair().unwrap());
}

#[test]
fn test_deserialize_local_state_invalid_payload_fails() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    // 明文非合法状态 JSON → 解析失败
    assert!(!core
        .deserialize_local_state("not-json-at-all".into(), "device-1".into(), false)
        .unwrap());
    // 密文非法 → 解密失败
    assert!(!core
        .deserialize_local_state("AA".into(), "device-1".into(), true)
        .unwrap());
}

/// base64 编码固定字节串，供密钥比对。
fn expected_b64(key: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(key)
}
