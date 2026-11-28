//! 密钥、状态与设备管理的导出实现。

use super::types::{DeviceEntry, DeviceKey, DeviceKeyArchive, KeyArchive};
use super::Core;

/// 由设备列表 JSON 构造 record 列表。
fn device_entries(device_list_json: &str) -> Vec<DeviceEntry> {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str(device_list_json) else {
        return Vec::new();
    };
    items
        .iter()
        .map(|v| DeviceEntry {
            uuid: str_field(v, "uuid"),
            name: str_field(v, "name"),
            ip: str_field(v, "ip"),
            port: v.get("port").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            battery: v.get("battery").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
            device_type: str_field(v, "deviceType"),
            last_seen: v.get("lastSeen").and_then(|x| x.as_i64()).unwrap_or(0),
            connected: bool_field(v, "connected"),
            paired: bool_field(v, "paired"),
            online: bool_field(v, "online"),
            battery_percent: v
                .get("batteryPercent")
                .and_then(|x| x.as_i64())
                .unwrap_or(-1) as i32,
            is_charging: bool_field(v, "isCharging"),
            battery_unknown: bool_field(v, "batteryUnknown"),
            has_known_device_type: bool_field(v, "hasKnownDeviceType"),
        })
        .collect()
}

fn str_field(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

fn bool_field(v: &serde_json::Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

/// 由密钥状态 JSON 构造档案。
fn key_archive(state_json: &str) -> Option<KeyArchive> {
    let data: crate::crypto::KeyStoreData = serde_json::from_str(state_json).ok()?;
    let mut devices: Vec<DeviceKeyArchive> = data
        .devices
        .into_iter()
        .map(|(uuid, entry)| DeviceKeyArchive {
            uuid,
            key: DeviceKey {
                remote_pub_key: entry.remote_pub_key,
                aes_key_b64: entry.aes_key_b64,
            },
        })
        .collect();
    devices.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    Some(KeyArchive {
        local_private_key_pem: data.local_private_key_pem,
        local_public_key_b64: data.local_public_key_b64,
        devices,
    })
}

/// 由档案构造密钥状态 JSON。
fn key_archive_json(archive: KeyArchive) -> String {
    let devices: std::collections::HashMap<String, crate::crypto::DeviceKeyEntry> = archive
        .devices
        .into_iter()
        .map(|item| {
            (
                item.uuid,
                crate::crypto::DeviceKeyEntry {
                    remote_pub_key: item.key.remote_pub_key,
                    aes_key_b64: item.key.aes_key_b64,
                    aes_key_bytes: None,
                },
            )
        })
        .collect();
    let data = crate::crypto::KeyStoreData {
        local_private_key_pem: archive.local_private_key_pem,
        local_public_key_b64: archive.local_public_key_b64,
        devices,
    };
    serde_json::to_string(&data).unwrap_or_default()
}

#[uniffi::export]
impl Core {
    // ===== ECDH =====

    /// 生成本机 ECDH 密钥对。
    pub fn ecdh_generate_keypair(&self) -> Result<(), super::CoreError> {
        let mut guard = self.lock()?;
        crate::crypto::ops::generate_keypair(&mut guard);
        Ok(())
    }

    /// 读取本机长期 ECDH 公钥（Base64）；未生成时为 `None`。
    pub fn ecdh_get_public_key(&self) -> Result<Option<String>, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::public_key(&mut guard))
    }

    /// 本机是否已持有 ECDH 密钥对。
    pub fn ecdh_has_keypair(&self) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::has_keypair(&mut guard))
    }

    /// 由对端长期公钥派生共享密钥并登记为设备密钥；派生失败返回 false。
    pub fn ecdh_derive_shared_secret(
        &self,
        device_uuid: String,
        peer_pub_b64: String,
    ) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::derive_shared_secret(
            &mut guard,
            &device_uuid,
            &peer_pub_b64,
        ))
    }

    // ===== 密钥管理 =====

    /// 迁移导入共享密钥（32 字节 AES 密钥）。
    pub fn migrate_shared_secret(
        &self,
        device_uuid: String,
        aes_key: Vec<u8>,
    ) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::migrate_shared_secret(
            &mut guard,
            &device_uuid,
            &aes_key,
        ))
    }

    /// 移除设备（内存态、注册表与持久化行原子删除）。
    pub fn remove_device(&self, device_uuid: String) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::remove_device(&mut guard, &device_uuid))
    }

    /// 读取指定设备的密钥材料；该设备无密钥时为 `None`。
    pub fn export_device_key(
        &self,
        device_uuid: String,
    ) -> Result<Option<DeviceKey>, super::CoreError> {
        let mut guard = self.lock()?;
        let Some(json) = crate::crypto::ops::export_device_key_json(&mut guard, &device_uuid)
        else {
            return Ok(None);
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) else {
            return Ok(None);
        };
        Ok(Some(DeviceKey {
            remote_pub_key: str_field(&value, "remote_pub_key"),
            aes_key_b64: str_field(&value, "aes_key_b64"),
        }))
    }

    /// 导出完整密钥状态。
    pub fn export_state(&self) -> Result<Option<KeyArchive>, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::export_state(&mut guard).and_then(|json| key_archive(&json)))
    }

    /// 导入密钥状态。
    pub fn import_state(&self, archive: KeyArchive) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::import_state(
            &mut guard,
            &key_archive_json(archive),
        ))
    }

    /// 用设备 UUID 派生的本地状态密钥加密明文。
    pub fn encrypt_local_state(
        &self,
        plaintext: String,
        device_uuid: String,
    ) -> Result<Option<String>, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::encrypt_local_state(
            &mut guard,
            &plaintext,
            &device_uuid,
        ))
    }

    /// 用设备 UUID 派生的本地状态密钥解密密文。
    pub fn decrypt_local_state(
        &self,
        encrypted_b64: String,
        device_uuid: String,
    ) -> Result<Option<String>, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::decrypt_local_state(
            &mut guard,
            &encrypted_b64,
            &device_uuid,
        ))
    }

    /// 本地状态反序列化聚合入口：按需解密后导入。
    pub fn deserialize_local_state(
        &self,
        payload: String,
        device_uuid: String,
        encrypted: bool,
    ) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::crypto::ops::deserialize_local_state(
            &mut guard,
            &payload,
            &device_uuid,
            encrypted,
        ))
    }

    // ===== 设备状态 =====

    /// 设备列表。
    pub fn get_device_list(
        &self,
        authed_timeout_ms: i64,
        unauthed_timeout_ms: i64,
    ) -> Result<Vec<DeviceEntry>, super::CoreError> {
        let mut guard = self.lock()?;
        let json = crate::device_registry::device_list_json(
            &mut guard,
            authed_timeout_ms,
            unauthed_timeout_ms,
        );
        Ok(device_entries(&json))
    }

    /// 读取本机 UUID（不存在时由 core 生成并落盘）。
    pub fn get_local_uuid(&self) -> Result<Option<String>, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::persistence::local_uuid(&mut guard))
    }

    /// 重命名设备。
    pub fn rename_device(
        &self,
        device_uuid: String,
        name: String,
    ) -> Result<bool, super::CoreError> {
        let mut guard = self.lock()?;
        Ok(crate::persistence::rename_device(
            &mut guard,
            &device_uuid,
            &name,
        ))
    }
}
