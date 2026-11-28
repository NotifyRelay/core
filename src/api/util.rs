//! 无状态工具、入站解析与应用同步的导出实现（顶层函数，无上下文）。

use serde_json::Value;

use super::json::{array_map, bool_or, i64_or, str_or_empty, str_or_null};
use super::types::*;

/// 计算「岛」的特征 ID。
#[uniffi::export]
pub fn compute_feature_id(
    super_pkg: String,
    param_v2_raw: String,
    title: String,
    text: String,
    instance_id: String,
) -> String {
    crate::utils::compute_feature_id(&super_pkg, &param_v2_raw, &title, &text, &instance_id)
}

/// 相似度是否达到去重阈值：应用名须指向同一应用。
#[uniffi::export]
pub fn should_deduplicate(
    new_app_name: String,
    new_title: String,
    new_text: String,
    old_app_name: String,
    old_title: String,
    old_text: String,
) -> bool {
    crate::utils::should_deduplicate(
        &new_app_name,
        &new_title,
        &new_text,
        &old_app_name,
        &old_title,
        &old_text,
    )
}

/// 在一批候选中查找相似条目，返回首个命中的下标；全部不相似时返回 -1。
///
/// 候选为扁平序列：`[应用名, 标题, 正文, 应用名, 标题, 正文, ...]`。
/// 逐条调用 [\`should_deduplicate\`] 的代价随候选数量线性放大跨语言调用次数，
/// 本入口把候选整体传入，单次调用完成比较。
#[uniffi::export]
pub fn find_similar_candidate(
    new_app_name: String,
    new_title: String,
    new_text: String,
    candidates: Vec<String>,
) -> i64 {
    let triples: Vec<crate::utils::Candidate> = candidates
        .as_chunks::<3>()
        .0
        .iter()
        .map(|chunk| (chunk[0].clone(), chunk[1].clone(), chunk[2].clone()))
        .collect();
    crate::utils::find_similar_candidate(&new_app_name, &new_title, &new_text, &triples)
}

/// 计算密码哈希。
#[uniffi::export]
pub fn derive_password_hash(password: String) -> String {
    crate::utils::derive_password_hash(&password)
}

/// 生成 12 位随机密码。
#[uniffi::export]
pub fn generate_random_password() -> String {
    crate::utils::generate_random_password()
}

/// 本机局域网 IP；无可用接口时返回空串。
#[uniffi::export]
pub fn get_local_ip() -> String {
    crate::utils::get_local_ip()
}

/// 解析超级岛入站报文；报文非 JSON 对象时返回 [\`None\`]。
#[uniffi::export]
pub fn parse_superisland_inbound(
    device_uuid: String,
    pkg: String,
    full_json: String,
) -> Option<SuperIslandInbound> {
    let v = crate::state_merge::parse_superisland_inbound(&device_uuid, &pkg, &full_json);
    // 报文类型、哈希与锁屏标记不在归一结构内，取自原始报文。
    let raw: Value = serde_json::from_str(&full_json).unwrap_or(Value::Null);
    superisland_inbound_from_value(&v, &raw)
}

/// 解析通知入站报文；报文非 JSON 对象时返回 [\`None\`]。
#[uniffi::export]
pub fn parse_notification_inbound(full_json: String) -> Option<NotificationInbound> {
    let v = crate::state_merge::parse_notification_inbound(&full_json);
    notification_inbound_from_value(&v)
}

/// 解析媒体入站报文；报文非 JSON 对象时返回 [\`None\`]。
#[uniffi::export]
pub fn parse_media_inbound(full_json: String) -> Option<MediaInbound> {
    let v = crate::state_merge::parse_media_inbound(&full_json);
    media_inbound_from_value(&v)
}

/// 解析图标响应报文。
#[uniffi::export]
pub fn app_sync_parse_icon_response(payload_json: String) -> IconResponse {
    let v = serde_json::from_str::<Value>(&crate::app_sync::parse_icon_response(&payload_json))
        .unwrap_or(Value::Null);
    icon_response_from_value(&v)
}

/// 构造应用列表请求报文。
#[uniffi::export]
pub fn app_sync_build_applist_request(scope: String, now_ms: i64) -> WireMessage {
    WireMessage {
        header: "DATA_APP_LIST_REQUEST".to_string(),
        payload: crate::app_sync::build_applist_request(&scope, now_ms),
    }
}

/// 解析应用列表响应报文。
#[uniffi::export]
pub fn app_sync_parse_applist_response(payload_json: String) -> AppListResponse {
    let v = serde_json::from_str::<Value>(&crate::app_sync::parse_applist_response(&payload_json))
        .unwrap_or(Value::Null);
    applist_response_from_value(&v)
}

// ===== JSON 到 record 的映射 =====

fn superisland_inbound_from_value(v: &Value, raw: &Value) -> Option<SuperIslandInbound> {
    if !v.is_object() {
        return None;
    }
    let pics = v
        .get("pics")
        .and_then(|x| x.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    Some(SuperIslandInbound {
        feature_id: str_or_empty(v, "featureId"),
        package_name: str_or_empty(v, "packageName"),
        app_name: str_or_empty(v, "appName"),
        title: str_or_null(v, "title"),
        text: str_or_null(v, "text"),
        param_v2_raw: str_or_null(v, "paramV2Raw"),
        pics,
        is_end: bool_or(v, "isEnd", false),
        source_key: str_or_empty(v, "sourceKey"),
        message_type: str_or_empty(raw, "type"),
        hash: str_or_empty(raw, "hash"),
        is_locked: bool_or(raw, "isLocked", false),
    })
}

fn notification_inbound_from_value(v: &Value) -> Option<NotificationInbound> {
    if !v.is_object() {
        return None;
    }
    Some(NotificationInbound {
        package_name: str_or_null(v, "packageName"),
        app_name: str_or_null(v, "appName"),
        title: str_or_null(v, "title"),
        text: str_or_null(v, "text"),
        time: i64_or(v, "time", 0),
    })
}

fn media_inbound_from_value(v: &Value) -> Option<MediaInbound> {
    if !v.is_object() {
        return None;
    }
    Some(MediaInbound {
        media_type: str_or_null(v, "mediaType"),
        package_name: str_or_null(v, "packageName"),
        app_name: str_or_null(v, "appName"),
        title: str_or_null(v, "title"),
        text: str_or_null(v, "text"),
        cover_image: str_or_null(v, "coverImage"),
        song_key: str_or_null(v, "songKey"),
        is_playing: bool_or(v, "isPlaying", true),
        is_end: bool_or(v, "isEnd", false),
        time: i64_or(v, "time", 0),
        timer_type: i64_or(v, "timerType", 0) as i32,
        timer_when: i64_or(v, "timerWhen", 0),
        timer_total: i64_or(v, "timerTotal", 0),
        timer_system_current: i64_or(v, "timerSystemCurrent", 0),
    })
}

fn icon_response_from_value(v: &Value) -> IconResponse {
    IconResponse {
        icons: array_map(v, "icons", |item| {
            Some(IconEntry {
                package_name: item.get("packageName")?.as_str()?.to_string(),
                icon_data: item.get("iconData")?.as_str()?.to_string(),
            })
        }),
        missing: array_map(v, "missing", |m| m.as_str().map(|s| s.to_string())),
    }
}

fn applist_response_from_value(v: &Value) -> AppListResponse {
    AppListResponse {
        apps: array_map(v, "apps", |item| {
            let package_name = item.get("packageName")?.as_str()?.to_string();
            let app_name = item
                .get("appName")
                .and_then(|x| x.as_str())
                .unwrap_or(package_name.as_str())
                .to_string();
            Some(AppListEntry {
                package_name,
                app_name,
            })
        }),
        scope: str_or_empty(v, "scope"),
        total: i64_or(v, "total", 0),
    }
}
