//! 状态合并引擎
//!
//! 作为超级岛 / 媒体跨设备同步的唯一真相源：
//! - 发送端：平台只传入「全键值」状态，引擎负责计算差异（FULL / DELTA / SKIP）、
//!   ACK 跟踪与定期全量心跳，所有 diff 逻辑仅在 Rust 内闭环。
//! - 接收端：解密收到 DELTA 后与本端存储的上次全量合并为全量，再**复用既有的
//!   `on_data` 回调**（message_type 为 `SUPERISLAND` / `MEDIAPLAY`）交给平台；
//!   平台永远只见到全量，不再做任何合并。不再新增独立的输出回调。
//!
//! 链路仍使用 DELTA 以节省流量（沿用 `sender_queue` 的 `"changes"` 启发式），
//! 但接收端 Rust 会把 DELTA 合并回全量再交给 App。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::sender_queue::{SendItem, SenderQueue};
use crate::SafeContext;

const SI_ACK_TIMEOUT_MS: u64 = 4000;
// 假周期保活间隔：必须小于接收端卡片/岛超时周期（PC 普通岛 12s、Gamebar 10s），
// 否则数据不变时远端卡片先被移除导致"突然消失"
const SI_HEARTBEAT_MS: u64 = 8_000;
const MEDIA_HEARTBEAT_MS: u64 = 6_000;
const MEDIA_KEY: &str = "media_global";

/// 超级岛结束哨兵值，双端统一以此判定 isEnd。
pub const TERMINATE_VALUE: &str = "__END__";

/// 状态全量中的身份字段：内容不变，但接收端中途接入时只有差异包。
///
/// 差异包必须一并携带它们，否则合并出的全量缺包名与应用名，
/// 平台按全量写历史时会把该条目归入「(未知应用)」。
const IDENTITY_FIELDS: &[&str] = &[
    "packageName",
    "appName",
    "featureIdOverride",
    "time",
    "isLocked",
];

fn sha256_hex(s: &str) -> String {
    use sha2::Digest;
    let h = sha2::Sha256::digest(s.as_bytes());
    h.iter().map(|b| format!("{:02x}", b)).collect()
}

#[derive(Clone)]
struct SenderState {
    device_uuid: String,
    feature_id: String,
    is_media: bool,
    last_full: String,
    last_hash: String,
    pending_ack: Option<(String, Instant)>,
    force_full_next: bool,
    /// 上次主动推送（含 is_query 推送）时间；心跳查询间隔据此跳过活跃会话
    last_push: Instant,
}

#[derive(Clone)]
struct ReceiverState {
    last_full: String,
    /// 该会话最近一次已应用消息的 `ts`（毫秒 Unix 时间戳）。
    /// 用于丢弃乱序到达的旧包（网络重排/发送端积压回放），保证接收端只前进不后退。
    last_ts: i64,
}

/// 入站实时状态（超级岛 / 媒体）的合并结果。
///
/// 必须区分「主动丢弃」与「解析失败」：前者是时间戳系统的正常决策，
/// 调用方需把该消息视为已消费（不得再走通用 on_data 下发）；
/// 后者沿用既有兜底（返回 false 交给通用路径）。
pub enum MergeOutcome {
    /// 已合并为全量。
    Merged {
        feature_id: String,
        /// 合并后的全量 JSON。
        full: String,
        is_end: bool,
        /// 无可用基线，已请求发送端重发 FULL。
        need_full: bool,
        /// 全量缺少身份字段（包名 / 应用名）。
        ///
        /// 只可能出现在旧版发送端的差异包里：收到时仍要展示，
        /// 但它不是完整状态，平台不应据此写入历史，否则会留下「未知应用」条目。
        missing_identity: bool,
    },
    /// 过期包 / 乱序旧包：已被时间戳系统丢弃，调用方应视为已消费
    Dropped,
}

/// 同会话下发锁上限：超出时回收未被持有的条目。
const DELIVERY_LOCKS_MAX: usize = 256;

/// 会话键（`device_uuid|feature_id`）→ 下发锁。
///
/// 锁覆盖「合并 → 平台回调」全过程；锁序恒为 delivery → ctx。
static DELIVERY_LOCKS: OnceLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();

/// 取指定会话的下发锁（不存在时创建）。
fn delivery_lock(key: &str) -> Arc<Mutex<()>> {
    let map = DELIVERY_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut locks = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = locks.get(key) {
        return existing.clone();
    }
    if locks.len() >= DELIVERY_LOCKS_MAX {
        locks.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(key.to_string(), lock.clone());
    lock
}

pub struct StateMerge {
    senders: HashMap<String, SenderState>,
    receivers: HashMap<String, ReceiverState>,
}

impl StateMerge {
    pub fn new() -> Self {
        Self {
            senders: HashMap::new(),
            receivers: HashMap::new(),
        }
    }

    fn key(device_uuid: &str, feature_id: &str) -> String {
        format!("{}|{}", device_uuid, feature_id)
    }

    /// 发送端收到重同步请求时调用：标记对应发送会话 `force_full_next`，
    /// 下一个心跳 tick 即重发 FULL（与 ACK 超时恢复路径一致）。
    pub fn handle_resend_request(&mut self, remote_uuid: &str, feature_id: &str) {
        let key = StateMerge::key(remote_uuid, feature_id);
        if let Some(s) = self.senders.get_mut(&key) {
            s.force_full_next = true;
            log::debug!(
                "[state_merge] 收到重同步请求,标记 force_full_next uuid={} fid={}",
                remote_uuid,
                feature_id
            );
        }
    }

    /// 入站报文的会话 feature id：媒体为固定会话键，超级岛取 wire 的 `featureKeyValue`。
    pub fn incoming_feature_id(is_media: bool, v: &Value) -> String {
        if is_media {
            MEDIA_KEY.to_string()
        } else {
            v.get("featureKeyValue")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string()
        }
    }

    fn compute_feature_id(full: &Value) -> String {
        // 平台端必须注入稳定的 featureIdOverride（sbn.key），内容变化不再产生新会话；
        // 缺失时返回空串，不做内容哈希兜底
        full.get("featureIdOverride")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
            .to_string()
    }

    /// 平台传入全量状态（canonical 内容对象，包含 device 字段）。
    /// 引擎计算差异并据此入队 FULL / DELTA；无变化时发送空 DELTA 保活（接收端刷新时间戳）。
    /// `is_query` 表示本次推送是查询回调（`OnStateQueryCb` 返回 2 后）触发的响应推送，
    /// 与主动推送同样更新 `last_push`，仅用于心跳查询间隔判断。
    pub fn push_state(
        &mut self,
        queue: &SenderQueue,
        remote_uuid: &str,
        is_media: bool,
        full_json: &str,
        is_end: bool,
        is_query: bool,
    ) -> bool {
        let full: Value = match serde_json::from_str(full_json) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if !full.is_object() {
            return false;
        }
        let feature_id = if is_media {
            MEDIA_KEY.to_string()
        } else {
            Self::compute_feature_id(&full)
        };
        let key = Self::key(remote_uuid, &feature_id);
        let canonical = serde_json::to_string(&full).unwrap_or_default();
        let hash = sha256_hex(&canonical);
        let now = Instant::now();
        if is_query {
            log::debug!(
                "[state_merge] 查询响应推送 uuid={} fid={} is_media={}",
                remote_uuid,
                feature_id,
                is_media
            );
        }

        let mut session = self
            .senders
            .get(&key)
            .cloned()
            .unwrap_or_else(|| SenderState {
                device_uuid: remote_uuid.to_string(),
                feature_id: feature_id.clone(),
                is_media,
                last_full: String::new(),
                last_hash: String::new(),
                pending_ack: None,
                force_full_next: true,
                last_push: now,
            });

        let header = if is_media {
            "DATA_MEDIAPLAY"
        } else {
            "DATA_SUPERISLAND"
        };

        // 发送端清理：入队前先丢弃该设备同 header 下已过期的实时状态积压
        // （断线期间累积的 FULL/DELTA），避免恢复连接后按序回放造成"追逐"。
        // 丢弃过 DELTA 时强制本次为 FULL：接收端基线可能因丢弃而缺字段，FULL 可一次性重建。
        let purged = queue.purge_stale_realtime(remote_uuid, header);

        let first = session.last_full.is_empty();
        let force = session.force_full_next || purged > 0;

        let payload = if first || force || is_end {
            build_full_wire(&full, &feature_id, &hash, is_end)
        } else {
            let old_val: Value = serde_json::from_str(&session.last_full).unwrap_or(Value::Null);
            let delta = diff_island(&old_val, &full);
            build_delta_wire(&delta, &feature_id, &hash)
        };
        // `ts` 由 `SenderQueue::enqueue` 统一注入（wire 层，不进入 canonical/last_full），
        // 覆盖本路径与保活/重同步等全部实时状态发送点。
        let item = SendItem {
            device_uuid: remote_uuid.to_string(),
            header: header.to_string(),
            plaintext: payload,
            dedup_key: None,
            retries_left: 0,
            coalesce_key: None,
        };
        queue.enqueue(item);

        session.last_full = canonical;
        session.last_hash = hash.clone();
        session.force_full_next = false;
        session.last_push = now;
        if is_media {
            session.pending_ack = None;
        } else {
            session.pending_ack = Some((hash.clone(), now));
        }

        if is_end {
            self.senders.remove(&key);
        } else {
            self.senders.insert(key, session);
        }
        true
    }

    /// 接收端：把解密后的明文（FULL 或 DELTA）合并为全量。
    ///
    /// 返回 [`MergeOutcome::Merged`] 携带 `(feature_id, 全量json, is_end, need_full)`；
    /// 时间戳判定为过期/乱序时返回 [`MergeOutcome::Dropped`]（调用方须视为已消费）；
    /// 无法解析或无 featureId 时返回 `None`（沿用既有兜底，交给通用路径）。
    pub fn merge_incoming(
        &mut self,
        device_uuid: &str,
        is_media: bool,
        payload: &str,
    ) -> Option<MergeOutcome> {
        let v: Value = serde_json::from_str(payload).ok()?;
        let feature_id = Self::incoming_feature_id(is_media, &v);
        if feature_id.is_empty() {
            return None;
        }
        let key = Self::key(device_uuid, &feature_id);
        let is_end = v.get("terminateValue").and_then(|x| x.as_str()) == Some(TERMINATE_VALUE)
            || v.get("terminate").and_then(|x| x.as_bool()) == Some(true);

        // 时间戳丢弃：实时状态（超级岛 / 媒体）必须丢弃过期包与乱序旧包。
        // 结束包是会话终止信号，不参与丢弃（否则对端卡片/岛会残留）。
        let ts = v.get("ts").and_then(|x| x.as_i64()).unwrap_or(0);
        if !is_end {
            if crate::timestamp::is_stale(ts, crate::timestamp::now_ms()) {
                log::debug!(
                    "[state_merge] 丢弃过期实时状态 uuid={} fid={} media={} ts={}",
                    device_uuid,
                    feature_id,
                    is_media,
                    ts
                );
                return Some(MergeOutcome::Dropped);
            }
            if let Some(r) = self.receivers.get(&key) {
                if r.last_ts > 0 && ts > 0 && ts < r.last_ts {
                    log::debug!(
                        "[state_merge] 丢弃乱序旧包 uuid={} fid={} media={} ts={} last_ts={}",
                        device_uuid,
                        feature_id,
                        is_media,
                        ts,
                        r.last_ts
                    );
                    return Some(MergeOutcome::Dropped);
                }
            }
        }

        let mut need_full = false;
        let new_full = if v.get("type").and_then(|x| x.as_str()) == Some("delta") {
            let changes = v.get("changes").cloned().unwrap_or(Value::Null);
            let base = self.receivers.get(&key).map(|r| r.last_full.clone());
            let base_val: Value = base
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or(Value::Object(Map::new()));
            let has_base = base_val.as_object().is_some_and(|m| !m.is_empty());
            let merged = merge_island(&base_val, &changes);
            if has_base {
                merged
            } else {
                // 无前文基线：不建立合并基线，请求发送端重发 FULL
                need_full = true;
                fill_empty_fields(&merged)
            }
        } else {
            let stripped = strip_routing(&v);
            // FULL 消息：检查是否包含恢复所需的基本字段
            if let Ok(full_val) = serde_json::from_str::<Value>(&stripped) {
                let has_title = full_val
                    .get("title")
                    .and_then(|x| x.as_str())
                    .is_some_and(|s| !s.is_empty());
                let has_text = full_val
                    .get("text")
                    .and_then(|x| x.as_str())
                    .is_some_and(|s| !s.is_empty());
                if !has_title && !has_text {
                    need_full = true;
                }
            }
            stripped
        };

        if is_end {
            self.receivers.remove(&key);
        } else if !need_full {
            // 仅在拥有可靠基线（FULL 或有基线的 DELTA 合并结果）时才写入；
            // 同时推进 last_ts，保证后续乱序旧包被丢弃
            let prev_ts = self.receivers.get(&key).map(|r| r.last_ts).unwrap_or(0);
            self.receivers.insert(
                key.clone(),
                ReceiverState {
                    last_full: new_full.clone(),
                    last_ts: if ts > 0 { ts } else { prev_ts },
                },
            );
        }
        // 旧版发送端的差异包不含身份字段：合并结果缺包名，只能用于展示。
        let missing_identity = serde_json::from_str::<Value>(&new_full)
            .ok()
            .and_then(|v| {
                v.get("packageName")
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
            })
            .map(|p| p.trim().is_empty())
            .unwrap_or(true);
        Some(MergeOutcome::Merged {
            feature_id,
            full: new_full,
            is_end,
            need_full,
            missing_identity,
        })
    }

    /// 处理来自接收端的 ACK，清除对应发送会话的 pending。
    pub fn handle_ack(&mut self, device_uuid: &str, feature_id: &str, hash: &str) {
        let key = Self::key(device_uuid, feature_id);
        if let Some(s) = self.senders.get_mut(&key) {
            if let Some((pending_hash, _)) = &s.pending_ack {
                if pending_hash == hash {
                    s.pending_ack = None;
                }
            }
        }
    }

    /// 定时器（心跳线程每秒调用，锁内）：不再重发全量包，改为收集需要查询的会话。
    /// - 主动推送间隔内（now - last_push < interval）的会话跳过查询；
    /// - 超级岛 ACK 超时仅标记 `force_full_next`，等待下次变更/推送时全量重发。
    ///
    /// 返回待查询的 (device_uuid, feature_id, is_media) 快照，回调必须在锁外调用。
    pub fn heartbeat_tick(&mut self, now: Instant) -> Vec<(String, String, bool)> {
        let mut to_query: Vec<(String, String, bool)> = Vec::new();
        for s in self.senders.values_mut() {
            if s.last_full.is_empty() {
                continue;
            }
            if let Some((_, ack_time)) = &s.pending_ack {
                if now.duration_since(*ack_time).as_millis() as u64 >= SI_ACK_TIMEOUT_MS {
                    s.force_full_next = true;
                    s.pending_ack = None;
                    log::warn!(
                        "[state_merge] ACK 超时,标记下次全量重发 uuid={} fid={}",
                        s.device_uuid,
                        s.feature_id
                    );
                }
            }
            let interval = if s.is_media {
                MEDIA_HEARTBEAT_MS
            } else {
                SI_HEARTBEAT_MS
            };
            let elapsed = now.duration_since(s.last_push).as_millis() as u64;
            if elapsed < interval {
                continue;
            }
            to_query.push((s.device_uuid.clone(), s.feature_id.clone(), s.is_media));
        }
        to_query
    }

    /// 处理查询回调结果（锁内）：
    /// - 0 = 平台上不存在 → 仅移除会话，不发任何包（接收端靠超时自然消失）
    /// - 1 = 存在无变更 → 发送空差量保活包（接收端刷新时间戳，防止卡片/岛超时消失）
    /// - 2 = 存在有变更 → 平台已/将调用 push(is_query=1)，引擎无需动作
    pub fn apply_query_results(
        &mut self,
        queue: &SenderQueue,
        results: Vec<(String, String, i32)>,
    ) {
        for (device_uuid, feature_id, code) in results {
            let key = Self::key(&device_uuid, &feature_id);
            match code {
                0 => {
                    log::warn!(
                        "[state_merge] 查询到会话不存在,移除 uuid={} fid={}",
                        device_uuid,
                        feature_id
                    );
                    self.senders.remove(&key);
                }
                1 => {
                    if let Some(s) = self.senders.get_mut(&key) {
                        let header = if s.is_media {
                            "DATA_MEDIAPLAY"
                        } else {
                            "DATA_SUPERISLAND"
                        };
                        if s.force_full_next {
                            // ACK 超时后接收端需要重新建立基线：用 last_full 发送 FULL
                            let full_val: Value = serde_json::from_str(&s.last_full)
                                .unwrap_or(Value::Object(Map::new()));
                            let full_wire =
                                build_full_wire(&full_val, &s.feature_id, &s.last_hash, false);
                            queue.enqueue(SendItem {
                                device_uuid: s.device_uuid.clone(),
                                header: header.to_string(),
                                plaintext: full_wire,
                                dedup_key: None,
                                retries_left: 0,
                                coalesce_key: None,
                            });
                            s.force_full_next = false;
                            s.pending_ack = Some((s.last_hash.clone(), Instant::now()));
                        } else {
                            // 保活：发送差量包（非 pics 字段填入实际值），
                            // 接收端据此刷新时间戳，避免卡片/岛"突然消失"
                            let last_val: Value = serde_json::from_str(&s.last_full)
                                .unwrap_or(Value::Object(Map::new()));
                            let delta = diff_island(&last_val, &last_val);
                            let keepalive = build_delta_wire(&delta, &s.feature_id, &s.last_hash);
                            queue.enqueue(SendItem {
                                device_uuid: s.device_uuid.clone(),
                                header: header.to_string(),
                                plaintext: keepalive,
                                dedup_key: None,
                                retries_left: 0,
                                coalesce_key: None,
                            });
                        }
                        // 保活周期基于上次真实发送：入队成功才重置，
                        // 事件推送同样会重置，避免固定周期导致的快速触发
                        s.last_push = Instant::now();
                    }
                }
                _ => {}
            }
        }
    }
}

/// 超级岛入站解析：从全量/wire JSON 抽取展示用归一结构（纯函数，无 ctx）。
///
/// 将双端各自重复的字段抽取、featureId 计算、isEnd 判定、sourceKey 拼装统一到 core，
/// 平台只需传入 `uuid`（来自 on_data 回调，不在 wire 内）与 `pkg`（已解析的包名：
/// Android 传映射后 mappedPkg，Win 传原始 packageName）即可获得归一结构。
///
/// 归一结构字段：
/// - `featureId`：优先 `featureKeyValue`，否则 `compute_feature_id_impl(packageName, paramV2Raw, title, text, "")`
/// - `packageName` / `appName`：原始字符串（缺省 ""）
/// - `title` / `text`：非空字符串，空则 null
/// - `paramV2Raw`：非空白字符串，空白则 null
/// - `pics`：`{key: value}` 仅保留非空 string 值
/// - `isEnd`：`terminateValue == TERMINATE_VALUE`
/// - `sourceKey`：`uuid|pkg` 恒含，`featureId` 非空时追加（与 Android listOfNotNull 对齐）
pub fn parse_superisland_inbound(uuid: &str, pkg: &str, full_json: &str) -> Value {
    let v: Value = match serde_json::from_str::<Value>(full_json) {
        Ok(v) if v.is_object() => v,
        _ => return Value::Null,
    };
    let obj = v.as_object().expect("checked is_object");

    let package_name = obj
        .get("packageName")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let app_name = obj.get("appName").and_then(|x| x.as_str()).unwrap_or("");
    let title_raw = obj.get("title").and_then(|x| x.as_str()).unwrap_or("");
    let text_raw = obj.get("text").and_then(|x| x.as_str()).unwrap_or("");
    let param_raw = obj
        .get("param_v2_raw")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let feature_key_value = obj
        .get("featureKeyValue")
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let terminate_value = obj
        .get("terminateValue")
        .and_then(|x| x.as_str())
        .unwrap_or("");

    let feature_id = if !feature_key_value.trim().is_empty() {
        feature_key_value.to_string()
    } else {
        crate::utils::compute_feature_id(package_name, param_raw, title_raw, text_raw, "")
    };

    let is_end = terminate_value == TERMINATE_VALUE;

    // pics：仅保留非空白 string 值。空白与缺失同义——下游按「有值才绘制」处理，
    // 保留空白串会让空图标占用键位，兜底图标的取值顺序随之错位。
    let mut pics_map = Map::new();
    if let Some(pics_obj) = obj.get("pics").and_then(|p| p.as_object()) {
        for (k, val) in pics_obj {
            if let Some(s) = val.as_str() {
                if !s.trim().is_empty() {
                    pics_map.insert(k.clone(), Value::String(s.to_string()));
                }
            }
        }
    }

    // sourceKey：uuid|pkg 恒含，featureId 非空白时追加（与 Android listOfNotNull + isNotBlank 对齐）
    let mut parts = vec![uuid.to_string(), pkg.to_string()];
    if !feature_id.trim().is_empty() {
        parts.push(feature_id.clone());
    }
    let source_key = parts.join("|");

    // 标题与正文：空白与缺失同义。下游用「非空白才展示」判空，
    // 一侧给空串、另一侧给 null 会让预置的兜底文本在两端表现不同。
    let title_val = if title_raw.trim().is_empty() {
        Value::Null
    } else {
        Value::String(title_raw.to_string())
    };
    let text_val = if text_raw.trim().is_empty() {
        Value::Null
    } else {
        Value::String(text_raw.to_string())
    };
    let param_val = if param_raw.trim().is_empty() {
        Value::Null
    } else {
        Value::String(param_raw.to_string())
    };

    json!({
        "featureId": feature_id,
        "packageName": package_name,
        "appName": app_name,
        "title": title_val,
        "text": text_val,
        "paramV2Raw": param_val,
        "pics": Value::Object(pics_map),
        "isEnd": is_end,
        "sourceKey": source_key,
    })
}

/// 通知入站解析：从全量 JSON 抽取并归一通知字段。
///
/// 输入 `full_json`（解密后的通知全量 JSON），返回归一结构：
/// - `packageName`/`appName`/`title`/`text`：字符串，空时为 `null`（与 parse_superisland_inbound 对齐）
/// - `time`：i64，缺省 `0`（由平台自行替换为当前时间）
///
/// 非 JSON 对象时返回 `Value::Null`。
pub fn parse_notification_inbound(full_json: &str) -> Value {
    let v: Value = match serde_json::from_str::<Value>(full_json) {
        Ok(v) if v.is_object() => v,
        _ => return Value::Null,
    };
    let obj = v.as_object().expect("checked is_object");

    let opt_str = |key: &str| -> Value {
        match obj.get(key).and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => Value::String(s.to_string()),
            _ => Value::Null,
        }
    };
    let time = obj.get("time").and_then(|x| x.as_i64()).unwrap_or(0);

    json!({
        "packageName": opt_str("packageName"),
        "appName": opt_str("appName"),
        "title": opt_str("title"),
        "text": opt_str("text"),
        "time": time,
    })
}

/// 媒体入站解析：从全量 JSON 抽取并归一媒体字段。
///
/// 输入 `full_json`（解密后的媒体全量 JSON），返回归一结构：
/// - `mediaType`/`packageName`/`appName`/`title`/`text`/`coverImage`：字符串，空时为 `null`
/// - `isPlaying`：bool，缺省 `true`
/// - `time`：i64，缺省 `0`（由平台自行替换为当前时间）
/// - `timerType`/`timerWhen`/`timerTotal`/`timerSystemCurrent`：i64，缺省 `0`；
///   口径与超级岛计时器组件一致（`timerType`：1 正计时进行中、2 正计时暂停，
///   `timerWhen` 为位置归零时刻、`timerTotal` 为总时长、`timerSystemCurrent` 为采样时刻），
///   接收端据此在本地推进显示进度，发送端无需按进度高频推送
/// - `songKey`：字符串，空时为 `null`；歌词滚动期间保持不变，供接收端判定换曲
/// - `isEnd`：`mediaType` 忽略大小写等于 `"END"` 或 `terminateValue == TERMINATE_VALUE`
///
/// 非 JSON 对象时返回 `Value::Null`。
pub fn parse_media_inbound(full_json: &str) -> Value {
    let v: Value = match serde_json::from_str::<Value>(full_json) {
        Ok(v) if v.is_object() => v,
        _ => return Value::Null,
    };
    let obj = v.as_object().expect("checked is_object");

    let opt_str = |key: &str| -> Value {
        match obj.get(key).and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => Value::String(s.to_string()),
            _ => Value::Null,
        }
    };

    let media_type = obj.get("mediaType").and_then(|x| x.as_str()).unwrap_or("");
    let is_playing = obj
        .get("isPlaying")
        .and_then(|x| x.as_bool())
        .unwrap_or(true);
    let time = obj.get("time").and_then(|x| x.as_i64()).unwrap_or(0);
    let terminate_value = obj
        .get("terminateValue")
        .and_then(|x| x.as_str())
        .unwrap_or("");

    let is_end = media_type.eq_ignore_ascii_case("END") || terminate_value == TERMINATE_VALUE;

    // 播放进度：优先取计时器口径字段，缺省时由「采样位置 + 采样时刻」推导出等价的归零时刻。
    let opt_i64 = |key: &str| -> Option<i64> { obj.get(key).and_then(|x| x.as_i64()) };
    let position_ms = opt_i64("positionMs");
    let duration_ms = opt_i64("durationMs");
    let position_at = opt_i64("positionAt").filter(|v| *v > 0);
    let timer_total = opt_i64("timerTotal").or(duration_ms).unwrap_or(0);
    let timer_system_current = opt_i64("timerSystemCurrent")
        .filter(|v| *v > 0)
        .or(position_at)
        .unwrap_or(0);
    let timer_when = opt_i64("timerWhen")
        .filter(|v| *v > 0)
        .or_else(|| {
            let sampled_at = timer_system_current;
            let position = position_ms?;
            if sampled_at > 0 {
                Some(sampled_at - position)
            } else {
                None
            }
        })
        .unwrap_or(0);
    // 有总时长才视为可推进；正计时 1 前进、2 暂停，与超级岛计时器组件同口径。
    let timer_type = if timer_total > 0 {
        if is_playing {
            1
        } else {
            2
        }
    } else {
        0
    };

    json!({
        "mediaType": opt_str("mediaType"),
        "packageName": opt_str("packageName"),
        "appName": opt_str("appName"),
        "title": opt_str("title"),
        "text": opt_str("text"),
        "coverImage": opt_str("coverUrl"),
        "songKey": opt_str("songKey"),
        "isPlaying": is_playing,
        "isEnd": is_end,
        "time": time,
        "timerType": timer_type,
        "timerWhen": timer_when,
        "timerTotal": timer_total,
        "timerSystemCurrent": timer_system_current,
    })
}

// ===== 内部辅助 =====

fn build_full_wire(full: &Value, feature_id: &str, hash: &str, is_end: bool) -> String {
    let mut obj = full.clone();
    if let Value::Object(ref mut m) = obj {
        let is_media = feature_id == MEDIA_KEY;
        m.insert(
            "type".into(),
            json!(if is_media {
                "MEDIA_PLAY"
            } else {
                "SUPERISLAND"
            }),
        );
        m.insert("featureKeyValue".into(), json!(feature_id));
        m.insert("hash".into(), json!(hash));
        if is_end {
            m.insert("terminateValue".into(), json!(TERMINATE_VALUE));
            m.insert("terminate".into(), json!(true));
        } else {
            m.remove("terminate");
        }
    }
    obj.to_string()
}

fn build_delta_wire(delta: &Value, feature_id: &str, hash: &str) -> String {
    json!({
        "type": "delta",
        "featureKeyValue": feature_id,
        "hash": hash,
        "changes": delta.clone(),
    })
    .to_string()
}

fn strip_routing(v: &Value) -> String {
    let mut obj = v.clone();
    if let Value::Object(ref mut m) = obj {
        m.remove("type");
        m.remove("featureKeyValue");
        m.remove("hash");
        m.remove("device");
        // `ts` 是 wire 层时效元数据，由接收端消费后即弃：
        // 若留在基线与下发内容中，后续全量会携带上一包的过期 ts，造成平台端误判。
        m.remove("ts");
    }
    serde_json::to_string(&obj).unwrap_or_default()
}

fn field_str(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn pics_map(v: &Value) -> Map<String, Value> {
    v.get("pics")
        .and_then(|x| x.as_object())
        .cloned()
        .unwrap_or_default()
}

/// 计算 island 状态差异：pics 保持差量逻辑，其余字段填入实际值。
///
/// 除展示字段外还必须带上进度三元组：媒体每次推送都会刷新位置，
/// 若它们不进入 changes，接收端的全量里就永远是最早那一份进度，
/// 表现为播放态能同步而进度冻结。字段缺失时不写入，让接收端沿用旧值。
fn diff_island(old: &Value, new: &Value) -> Value {
    let mut changes = Map::new();
    // 身份字段：不随内容变化，但接收端可能中途接入而只有差异包。
    // 缺了它们，合并出的全量就没有包名与应用名，平台按全量写历史时会归入「(未知应用)」。
    for k in IDENTITY_FIELDS {
        if let Some(v) = new.get(*k) {
            if !v.is_null() {
                changes.insert((*k).to_string(), v.clone());
            }
        }
    }
    // 非 pics 字段：填入实际值（无论是否变化）
    for k in ["title", "text", "param_v2_raw", "coverUrl"] {
        let v = field_str(new, k);
        changes.insert(k.to_string(), json!(v.unwrap_or_default()));
    }
    if let Some(v) = new.get("isPlaying") {
        changes.insert("isPlaying".to_string(), v.clone());
    }
    // 进度三元组：数值字段，按原样透传；缺失即不携带
    for k in ["timerWhen", "timerTotal", "timerSystemCurrent"] {
        if let Some(v) = new.get(k) {
            if !v.is_null() {
                changes.insert(k.to_string(), v.clone());
            }
        }
    }
    // pics 字段：保持差量（仅变化的 key）
    let op = pics_map(old);
    let np = pics_map(new);
    let mut pics_changed = Map::new();
    for (k, v) in &np {
        if op.get(k) != Some(v) {
            pics_changed.insert(k.clone(), v.clone());
        }
    }
    let mut pics_removed: Vec<Value> = Vec::new();
    for k in op.keys() {
        if !np.contains_key(k) {
            pics_removed.push(json!(k.clone()));
        }
    }
    if !pics_changed.is_empty() {
        changes.insert("pics".to_string(), json!(pics_changed));
    }
    if !pics_removed.is_empty() {
        changes.insert("pics_removed".to_string(), json!(pics_removed));
    }
    json!(changes)
}

/// 把 delta 的 changes 合并进 base（上次全量），产出新的全量。
fn merge_island(base: &Value, changes: &Value) -> String {
    let mut merged = base.clone();
    if let Value::Object(ref mut m) = merged {
        // 身份字段：与 diff_island 对应，用于无基线时重建可展示的全量
        for k in IDENTITY_FIELDS {
            if let Some(v) = changes.get(*k) {
                if v.is_null() {
                    m.remove(*k);
                } else {
                    m.insert((*k).to_string(), v.clone());
                }
            }
        }
        for k in ["title", "text", "param_v2_raw", "coverUrl"] {
            if let Some(v) = changes.get(k) {
                if v.is_string() {
                    m.insert(k.to_string(), v.clone());
                } else if v.is_null() {
                    m.remove(k);
                } else {
                    m.insert(k.to_string(), v.clone());
                }
            }
        }
        // isPlaying 布尔字段合并（与 diff_island 对应）
        if let Some(v) = changes.get("isPlaying") {
            if v.is_boolean() {
                m.insert("isPlaying".to_string(), v.clone());
            } else if v.is_null() {
                m.remove("isPlaying");
            } else {
                m.insert("isPlaying".to_string(), v.clone());
            }
        }
        // 进度三元组：与 diff_island 对应，缺失即沿用 base 中的旧值
        for k in ["timerWhen", "timerTotal", "timerSystemCurrent"] {
            if let Some(v) = changes.get(k) {
                if v.is_null() {
                    m.remove(k);
                } else {
                    m.insert(k.to_string(), v.clone());
                }
            }
        }
        if let Some(pics_new) = changes.get("pics").and_then(|x| x.as_object()) {
            let pics = m
                .entry("pics")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .unwrap();
            for (k, v) in pics_new {
                if v.is_string() {
                    let s = v.as_str().unwrap();
                    if s.is_empty() {
                        pics.remove(k);
                    } else {
                        pics.insert(k.clone(), v.clone());
                    }
                } else if v.is_null() {
                    pics.remove(k);
                } else {
                    pics.insert(k.clone(), v.clone());
                }
            }
        }
        if let Some(removed) = changes.get("pics_removed").and_then(|x| x.as_array()) {
            if let Some(pics) = m.get_mut("pics").and_then(|x| x.as_object_mut()) {
                for r in removed {
                    if let Some(k) = r.as_str() {
                        pics.remove(k);
                    }
                }
            }
        }
    }
    serde_json::to_string(&merged).unwrap_or_default()
}

/// 当没有前文可供合并时，将空字段填充为"未知"
fn fill_empty_fields(s: &str) -> String {
    let v: Value = match serde_json::from_str(s) {
        Ok(v) => v,
        Err(_) => return s.to_string(),
    };
    let mut obj = match v {
        Value::Object(m) => m,
        _ => return s.to_string(),
    };
    let default_value = json!("未知");
    for k in ["title", "text"] {
        if let Some(val) = obj.get(k) {
            if val.as_str().is_some_and(|s| s.is_empty()) {
                obj.insert(k.to_string(), default_value.clone());
            }
        } else {
            obj.insert(k.to_string(), default_value.clone());
        }
    }
    serde_json::to_string(&obj).unwrap_or_default()
}

/// 接收端缺失基线后，向实际远端发送方请求重发 FULL。
///
/// 通过对端发送队列投递 `DATA_STATE_RESEND` 帧；对端收到后标记其发送会话
/// `force_full_next`，下一个心跳 tick 即重发 FULL（与 ACK 超时恢复路径一致），
/// 避免仅依赖本地状态导致接收端始终无法解码对端 DELTA。
pub fn enqueue_resync_request(
    queue_handle: u64,
    remote_uuid: &str,
    feature_id: &str,
    is_media: bool,
) {
    if queue_handle == 0 {
        return;
    }
    let q = unsafe { &*(crate::handle::get(queue_handle) as *const SenderQueue) };
    let payload = json!({
        "type": "RESEND_FULL",
        "feature": feature_id,
        "media": is_media,
    })
    .to_string();
    q.enqueue(SendItem {
        device_uuid: remote_uuid.to_string(),
        header: "DATA_STATE_RESEND".to_string(),
        plaintext: payload,
        dedup_key: None,
        retries_left: 0,
        coalesce_key: None,
    });
}

/// 发送端收到重同步请求：标记对应发送会话 `force_full_next`，
/// 下一个心跳 tick 即重发 FULL（与 ACK 超时恢复路径一致）。
pub fn apply_resync_request(ctx: &SafeContext, requester_uuid: &str, feature_id: &str) {
    if let Ok(mut g) = ctx.lock() {
        g.state_merge
            .handle_resend_request(requester_uuid, feature_id);
    }
}

/// 在接收路径处理超级岛 / 媒体消息：合并为全量后通过既有 `on_data` 回调交给平台，
/// 并在需要时回 ACK。返回 true 表示该消息已被引擎消费（无需再走通用 on_data）。
pub fn handle_state_message(
    ctx: &SafeContext,
    uuid: &str,
    is_media: bool,
    plaintext: &str,
) -> bool {
    let v: Value = match serde_json::from_str(plaintext) {
        Ok(v) => v,
        Err(_) => return false,
    };
    // 同会话「合并 → 平台回调」整体互斥，锁序恒为 delivery → ctx；
    // 覆盖合并与回调之间已释放 ctx 锁的窗口。无 featureId 的报文不参与串行化。
    let feature_id = StateMerge::incoming_feature_id(is_media, &v);
    let session_lock = if feature_id.is_empty() {
        None
    } else {
        Some(delivery_lock(&StateMerge::key(uuid, &feature_id)))
    };
    let _delivery_guard = session_lock
        .as_ref()
        .map(|lock| lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
    if v.get("type").and_then(|x| x.as_str()) == Some("SI_ACK") {
        let fid = v
            .get("featureKeyValue")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let hash = v
            .get("hash")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        {
            let Ok(mut g) = ctx.lock() else {
                return false;
            };
            g.state_merge.handle_ack(uuid, &fid, &hash);
        }
        return true;
    }
    let (fid, full, is_end, need_full, missing_identity) = {
        let Ok(mut g) = ctx.lock() else {
            return false;
        };
        match g.state_merge.merge_incoming(uuid, is_media, plaintext) {
            Some(MergeOutcome::Merged {
                feature_id,
                full,
                is_end,
                need_full,
                missing_identity,
            }) => (feature_id, full, is_end, need_full, missing_identity),
            // 过期/乱序包已被时间戳系统丢弃：必须视为已消费，
            // 否则会落到通用 on_data 路径把过期状态下发给平台，丢弃形同虚设
            Some(MergeOutcome::Dropped) => return true,
            None => return false,
        }
    };
    // 合并后的全量经旧的 on_data 回调传出，platform 侧无需感知 delta。
    // 重新包装成与历史 FULL wire 一致的形态（含 featureKeyValue / terminateValue），
    // 使平台既有 SUPERISLAND / MEDIAPLAY 处理逻辑（按全量替换）保持不变。
    let wire_val: Value = serde_json::from_str(&full).unwrap_or(Value::Object(Map::new()));
    let wire_hash = sha256_hex(&full);
    let mut wire = build_full_wire(&wire_val, &fid, &wire_hash, is_end);
    // 身份字段缺失的全量只能用于展示：标进 wire，平台据此跳过写历史，
    // 避免旧版发送端的差异包在历史里留下缺包名的「未知应用」条目。
    if missing_identity {
        if let Ok(mut obj) = serde_json::from_str::<Value>(&wire) {
            if let Value::Object(ref mut m) = obj {
                m.insert("partialState".into(), json!(true));
            }
            wire = obj.to_string();
        }
    }
    let cb = {
        let Ok(g) = ctx.lock() else {
            return false;
        };
        g.router.on_data.clone()
    };
    if let Some(cb_fn) = cb.as_ref() {
        cb_fn(
            uuid,
            if is_media { "MEDIAPLAY" } else { "SUPERISLAND" },
            &wire,
        );
    }
    // 超级岛需回 ACK（媒体不需要），用于发送端清除 pending / 超时强制全量
    // 无前文时不发 ACK，让发送端超时后强制发全量
    if !is_media && !is_end && !need_full {
        if let Some(hash) = v.get("hash").and_then(|x| x.as_str()) {
            let queue_handle = ctx.lock().ok().map(|g| g.sender_queue).unwrap_or(0);
            if queue_handle != 0 {
                let q = unsafe { &*(crate::handle::get(queue_handle) as *mut SenderQueue) };
                let ack = json!({
                    "type": "SI_ACK",
                    "device": uuid,
                    "featureKeyValue": fid,
                    "hash": hash,
                })
                .to_string();
                let item = SendItem {
                    device_uuid: uuid.to_string(),
                    header: "DATA_SUPERISLAND".to_string(),
                    plaintext: ack,
                    dedup_key: None,
                    retries_left: 0,
                    coalesce_key: None,
                };
                q.enqueue(item);
            }
        }
    } else if need_full {
        log::debug!(
            "[state_merge] 无前文基线,向远端发送方请求重发 FULL uuid={} fid={} media={}",
            uuid,
            fid,
            is_media
        );
        // 向实际远端发送方发送重同步请求：对端收到后标记其发送会话 force_full_next，
        // 下个心跳 tick 即重发 FULL（与 ACK 超时恢复路径一致），
        // 避免仅依赖本地状态导致接收端始终无法解码对端 DELTA
        let qh = ctx.lock().ok().map(|g| g.sender_queue).unwrap_or(0);
        if qh != 0 {
            enqueue_resync_request(qh, uuid, &fid, is_media);
        }
        // 兼容：本机后续推送该 feature 时发送全量，便于对端重建基线
        if is_media {
            if let Ok(mut g) = ctx.lock() {
                let key = StateMerge::key(uuid, &fid);
                g.state_merge
                    .senders
                    .entry(key)
                    .or_insert_with(|| SenderState {
                        device_uuid: uuid.to_string(),
                        feature_id: fid.clone(),
                        is_media,
                        last_full: String::new(),
                        last_hash: String::new(),
                        pending_ack: None,
                        force_full_next: false,
                        last_push: Instant::now(),
                    })
                    .force_full_next = true;
            }
        }
    }
    true
}

/// 启动后台心跳线程（在上下文创建时调用一次）。
/// 每秒 tick：锁内收集待查询会话快照 → 释放锁 → 调用平台查询回调（返回状态码）
/// → 重新加锁处理结果。回调必须在锁外执行，因为平台回调内可能直接调 `push_*`。
pub fn start_heartbeat_thread(ctx_ptr: usize) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        if crate::lifecycle::is_shutdown_requested() {
            log::warn!("状态合并: 收到关停请求，心跳线程退出");
            return;
        }
        let ctx = unsafe { &*(ctx_ptr as *const SafeContext) };
        let now = Instant::now();
        let (cb, queries) = {
            let mut guard = match ctx.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            (
                guard.router.on_state_query.clone(),
                guard.state_merge.heartbeat_tick(now),
            )
        };
        if queries.is_empty() {
            continue;
        }
        let Some(cb_fn) = cb else {
            // 平台未注册查询回调：跳过查询（会话保持，仅靠正常 is_end 结束）
            continue;
        };
        let mut results: Vec<(String, String, i32)> = Vec::with_capacity(queries.len());
        for (device_uuid, feature_id, is_media) in queries {
            let code = cb_fn(&device_uuid, &feature_id, is_media);
            results.push((device_uuid, feature_id, code));
        }
        if let Ok(mut guard) = ctx.lock() {
            if guard.sender_queue != 0 {
                let q = unsafe { &*(crate::handle::get(guard.sender_queue) as *mut SenderQueue) };
                guard.state_merge.apply_query_results(q, results);
            }
        }
    });
}

impl Default for StateMerge {
    fn default() -> Self {
        Self::new()
    }
}

// ===== 上下文级状态合并入口 =====

/// 推送全量状态；返回 true 表示已入队。
pub fn push_state(
    ctx_ptr: usize,
    queue_handle: u64,
    device_uuid: &str,
    full_json: &str,
    is_end: bool,
    is_query: bool,
    is_media: bool,
) -> i32 {
    if ctx_ptr == 0 || queue_handle == 0 {
        return -1;
    }
    let queue = unsafe { &*(crate::handle::get(queue_handle) as *const SenderQueue) };
    let ctx = unsafe { &*(ctx_ptr as *const SafeContext) };
    let Ok(mut guard) = ctx.lock() else {
        return -1;
    };
    if guard
        .state_merge
        .push_state(queue, device_uuid, is_media, full_json, is_end, is_query)
    {
        0
    } else {
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreContext;
    use std::ffi::c_void;
    use std::sync::Mutex;

    fn si_full(title: &str, text: &str) -> String {
        json!({
            "packageName": "com.x",
            "appName": "App",
            "time": 1,
            "isLocked": false,
            "title": title,
            "text": text,
            "param_v2_raw": "",
            "featureIdOverride": "test-sbn-key",
            "pics": {},
        })
        .to_string()
    }

    fn media_full(position_ms: i64, playing: bool) -> String {
        // timerWhen/timerSystemCurrent 之差即位置；这里直接用固定基准构造
        let sys_cur = 1_700_000_000_000i64;
        json!({
            "packageName": "tv.danmaku.bili",
            "appName": "哔哩哔哩",
            "title": "曲目",
            "text": "歌手",
            "isPlaying": playing,
            "timerType": if playing { 1 } else { 2 },
            "timerWhen": sys_cur - position_ms,
            "timerTotal": 887_296i64,
            "timerSystemCurrent": sys_cur,
        })
        .to_string()
    }

    /// 接收端中途接入、首包即差异包时，合并出的全量必须仍带包名。
    ///
    /// 差异包同时携带身份字段，因此接收端在无基线时也能给出可展示的全量；
    /// 缺了它，平台按全量写历史会把该条目归入「(未知应用)」。
    #[test]
    fn baseline_less_delta_keeps_package_identity() {
        let q = SenderQueue::new();
        let mut sender = StateMerge::new();
        // 发送端先建立会话，第二次推送走差异包
        assert!(sender.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        q.test_drain_plaintexts();
        assert!(sender.push_state(&q, "devA", false, &si_full("t2", "c2"), false, false));
        let delta = q.test_drain_plaintexts();
        assert_eq!(delta.len(), 1);
        assert!(
            delta[0].contains("\"type\":\"delta\""),
            "第二次推送应为差异包: {}",
            delta[0]
        );

        // 接收端无基线（中途接入）直接收到该差异包
        let mut receiver = StateMerge::new();
        let merged = match receiver.merge_incoming("devA", false, &delta[0]).unwrap() {
            MergeOutcome::Merged {
                full, need_full, ..
            } => {
                assert!(need_full, "首包即差异包时必须请求全量重发");
                full
            }
            MergeOutcome::Dropped => panic!("首包不应被丢弃"),
        };
        let v: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(
            v.get("packageName").and_then(|x| x.as_str()).unwrap_or(""),
            "com.x",
            "全量必须带包名，实际: {}",
            merged
        );
        assert_eq!(
            v.get("appName").and_then(|x| x.as_str()).unwrap_or(""),
            "App",
            "全量必须带应用名，实际: {}",
            merged
        );
    }

    /// 旧版发送端的差异包不含身份字段：合并结果必须被标记为不完整状态。
    ///
    /// 该全量仍可交给界面展示，但平台不得据此写历史，否则会留下缺包名的条目。
    #[test]
    fn legacy_delta_without_identity_is_marked_partial() {
        let mut receiver = StateMerge::new();
        let delta = json!({
            "type": "delta",
            "featureKeyValue": "fid",
            "changes": {"title": "标题", "text": "正文"},
            "ts": crate::timestamp::now_ms(),
        })
        .to_string();

        match receiver.merge_incoming("devA", false, &delta).unwrap() {
            MergeOutcome::Merged {
                missing_identity,
                need_full,
                full,
                ..
            } => {
                assert!(need_full, "首包即差异包时必须请求全量重发");
                assert!(
                    missing_identity,
                    "缺包名的合并结果必须标记为不完整: {}",
                    full
                );
            }
            MergeOutcome::Dropped => panic!("首包不应被丢弃"),
        }
    }

    /// 媒体位置必须随每次推送进入差量。
    ///
    /// 展示字段与进度在同一份报文里，但进度三元组是数值且每次都变；
    /// 若 diff 不带它们，接收端只在首次 FULL 看到进度，之后永远冻结。
    #[test]
    fn media_position_survives_delta_roundtrip() {
        let q = SenderQueue::new();
        let mut sender = StateMerge::new();
        let mut receiver = StateMerge::new();

        // 首次推送为 FULL，携带进度 10s
        assert!(sender.push_state(&q, "devA", true, &media_full(10_000, true), false, false));
        // 位置推进到 50s，内容其余字段不变
        assert!(sender.push_state(&q, "devA", true, &media_full(50_000, true), false, false));

        let items = q.test_drain_plaintexts();
        assert_eq!(items.len(), 2);
        assert!(items[1].contains("\"type\":\"delta\""));
        // 差量必须携带进度三元组
        assert!(
            items[1].contains("timerWhen") && items[1].contains("timerSystemCurrent"),
            "差量应携带进度字段，实际: {}",
            items[1]
        );

        // 接收端依次合并：最终全量里的进度应为最新值
        let mut merged = String::new();
        for item in &items {
            if let Some(MergeOutcome::Merged {
                full: full_json, ..
            }) = receiver.merge_incoming("devA", true, item)
            {
                merged = full_json;
            }
        }
        assert!(!merged.is_empty(), "接收端应产出媒体全量");
        let v: Value = serde_json::from_str(&merged).unwrap();
        let when = v.get("timerWhen").and_then(|x| x.as_i64()).unwrap();
        let sys_cur = v
            .get("timerSystemCurrent")
            .and_then(|x| x.as_i64())
            .unwrap();
        assert_eq!(sys_cur - when, 50_000, "合并后位置应为最新的 50s");
    }

    /// 空白与缺失必须同义：两端按「非空白才展示」判空，
    /// 一侧给空串、另一侧给 null 会让预置的兜底文本与图标在两端表现不同。
    #[test]
    fn blank_fields_normalize_to_null() {
        let payload = json!({
            "packageName": "com.x",
            "appName": "App",
            "title": "   ",
            "text": "",
            "param_v2_raw": "  ",
            "featureIdOverride": "k",
            "pics": { "miui.focus.pic_a": "", "miui.focus.pic_b": "   ", "miui.focus.pic_c": "http://x" },
        })
        .to_string();
        let v = parse_superisland_inbound("devA", "com.x", &payload);
        assert!(
            v["title"].is_null(),
            "全空白的标题应为 null，实际 {:?}",
            v["title"]
        );
        assert!(v["text"].is_null(), "空正文应为 null");
        assert!(v["paramV2Raw"].is_null(), "全空白的 paramV2 应为 null");

        let pics = v["pics"].as_object().expect("pics 应为对象");
        assert_eq!(pics.len(), 1, "只应保留非空白的图片项，实际 {:?}", pics);
        assert!(pics.contains_key("miui.focus.pic_c"), "应保留有效图片项");
    }

    #[test]
    fn test_diff_and_merge_roundtrip() {
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        // 首次推送应为 FULL
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        // 相同内容 → 发送差量保活包（非 pics 字段填入实际值）
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        let items = q.test_drain_plaintexts();
        assert_eq!(items.len(), 2);
        assert!(items[1].contains("\"type\":\"delta\""));
        assert!(items[1].contains("\"title\":\"t1\""));
        // 变化产生 delta（通过队列内容判断）
        // 这里只验证 merge 往返：模拟接收端
        let full1 = si_full("t1", "c1");
        let merged1 = {
            let mut r = StateMerge::new();
            match r
                .merge_incoming(
                    "devA",
                    false,
                    &build_full_wire(&serde_json::from_str(&full1).unwrap(), "fid", "h1", false),
                )
                .unwrap()
            {
                MergeOutcome::Merged { full: f, .. } => f,
                MergeOutcome::Dropped => panic!("首次 FULL 不应被丢弃"),
            }
        };
        assert_eq!(merged1, full1);
    }

    #[test]
    fn test_delta_merge_updates_fields() {
        let full_a =
            json!({"device":"self","title":"a","text":"x","param_v2_raw":"","pics":{"k":"v"}});
        let full_b = json!({"device":"self","title":"b","text":"x","param_v2_raw":"","pics":{"k":"v","k2":"v2"}});
        let delta = diff_island(&full_a, &full_b);
        // 非 pics 字段填入实际值
        assert_eq!(delta["title"], json!("b"));
        assert_eq!(delta["text"], json!("x"));
        // pics 保持差量
        assert_eq!(delta["pics"]["k2"], json!("v2"));
        let merged = merge_island(&full_a, &delta);
        let merged_v: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(merged_v["title"], json!("b"));
        assert_eq!(merged_v["pics"]["k2"], json!("v2"));
    }

    #[test]
    fn test_media_fields_diff_and_merge() {
        let full_playing =
            json!({"device":"self","title":"t","text":"a","coverUrl":"url1","isPlaying":true});
        let full_paused =
            json!({"device":"self","title":"t","text":"a","coverUrl":"url1","isPlaying":false});
        let delta = diff_island(&full_playing, &full_paused);
        // 非 pics 字段填入实际值（无论是否变化）
        assert_eq!(delta["isPlaying"], json!(false));
        assert_eq!(delta["coverUrl"], json!("url1"));
        // 无变化时 delta 仍包含非 pics 字段实际值
        let no_change = diff_island(&full_paused, &full_paused);
        assert_eq!(no_change["isPlaying"], json!(false));
        assert_eq!(no_change["coverUrl"], json!("url1"));

        // pics 变化时 delta 非空
        let full_with_pic = json!({"device":"self","title":"t","text":"a","coverUrl":"url2","isPlaying":false,"pics":{"k":"v"}});
        let delta2 = diff_island(&full_paused, &full_with_pic);
        assert_ne!(delta2, json!({}));
        assert_eq!(delta2["coverUrl"], json!("url2"));
        assert_eq!(delta2["pics"]["k"], json!("v"));
        let merged2 = merge_island(&full_paused, &delta2);
        let merged2_v: Value = serde_json::from_str(&merged2).unwrap();
        assert_eq!(merged2_v["coverUrl"], json!("url2"));
        assert_eq!(merged2_v["isPlaying"], json!(false));
        assert_eq!(merged2_v["pics"]["k"], json!("v"));
    }

    #[test]
    fn test_heartbeat_query_and_removal() {
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        // 主动推送后心跳查询应跳过（活跃推送无查询开销）
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        assert!(sm.heartbeat_tick(Instant::now()).is_empty());
        // 超过查询间隔后收集快照
        let later = Instant::now() + Duration::from_secs(31);
        let queries = sm.heartbeat_tick(later);
        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].0, "devA");
        assert!(!queries[0].1.is_empty());
        // 查询不存在 → 仅移除会话，不再查询（不发任何包）
        sm.apply_query_results(&q, vec![(queries[0].0.clone(), queries[0].1.clone(), 0)]);
        assert!(sm.heartbeat_tick(later + Duration::from_secs(1)).is_empty());
        // 会话移除后再次推送会重新创建
        assert!(sm.push_state(&q, "devA", false, &si_full("t2", "c2"), false, false));
        let queries2 = sm.heartbeat_tick(Instant::now() + Duration::from_secs(31));
        assert_eq!(queries2.len(), 1);
        // 存在无变更 → 保活（发送空差量包并重置 last_push），间隔内不再查询
        sm.apply_query_results(&q, vec![(queries2[0].0.clone(), queries2[0].1.clone(), 1)]);
        assert!(sm
            .heartbeat_tick(Instant::now() + Duration::from_secs(7))
            .is_empty());
        // 存在有变更（2）→ 引擎等待平台随后的 push，不主动动作
        let queries3 = sm.heartbeat_tick(Instant::now() + Duration::from_secs(31));
        assert_eq!(queries3.len(), 1);
        sm.apply_query_results(&q, vec![(queries3[0].0.clone(), queries3[0].1.clone(), 2)]);
    }

    #[test]
    fn test_query_keepalive_sends_empty_delta() {
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        q.test_drain_plaintexts();
        // 模拟已收到 ACK：清除 pending_ack，避免 ACK 超时干扰保活测试
        {
            let s = sm
                .senders
                .get_mut(&StateMerge::key("devA", "test-sbn-key"))
                .unwrap();
            s.pending_ack = None;
        }
        // 存在无变更 → 差量保活包入队（非 pics 字段填入实际值）
        let queries = sm.heartbeat_tick(Instant::now() + Duration::from_secs(31));
        assert_eq!(queries.len(), 1);
        sm.apply_query_results(&q, vec![(queries[0].0.clone(), queries[0].1.clone(), 1)]);
        let items = q.test_drain_plaintexts();
        assert_eq!(items.len(), 1);
        assert!(items[0].contains("\"type\":\"delta\""));
        assert!(items[0].contains("\"title\":\"t1\""));
        // 保活基于上次真实发送：重置后间隔内不再查询（无快速触发）
        assert!(sm
            .heartbeat_tick(Instant::now() + Duration::from_secs(7))
            .is_empty());
        // 媒体会话同样走保活（媒体 6s 间隔）
        let mut sm2 = StateMerge::new();
        assert!(sm2.push_state(&q, "devA", true, &si_full("t1", "c1"), false, false));
        q.test_drain_plaintexts();
        let queries2 = sm2.heartbeat_tick(Instant::now() + Duration::from_secs(7));
        assert_eq!(queries2.len(), 1);
        sm2.apply_query_results(&q, vec![(queries2[0].0.clone(), queries2[0].1.clone(), 1)]);
        let items2 = q.test_drain_plaintexts();
        assert_eq!(items2.len(), 1);
        assert!(items2[0].contains("\"title\":\"t1\""));
    }

    #[test]
    fn test_is_end_removes_session() {
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        // 正常结束包照常发送并移除会话
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), true, false));
        assert!(sm
            .heartbeat_tick(Instant::now() + Duration::from_secs(31))
            .is_empty());
    }

    #[test]
    fn test_ack_timeout_query_result_1_sends_full() {
        // 场景：首次推送后接收端未回 ACK → ACK 超时标记 force_full_next →
        // 心跳查询结果为 1（存在无变更）→ 应发送 FULL 而非空 DELTA
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        // 首次推送 FULL
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        q.test_drain_plaintexts();

        // 模拟 ACK 超时：将 pending_ack 时间设为足够旧
        {
            let s = sm
                .senders
                .get_mut(&StateMerge::key("devA", "test-sbn-key"))
                .unwrap();
            s.pending_ack = Some((
                s.last_hash.clone(),
                Instant::now() - Duration::from_secs(10),
            ));
        }

        // 心跳 tick：ACK 超时 → force_full_next = true
        let later = Instant::now() + Duration::from_secs(31);
        let queries = sm.heartbeat_tick(later);
        assert_eq!(queries.len(), 1);

        // 查询结果为 1（存在无变更）→ 应发送 FULL（因为 force_full_next）
        sm.apply_query_results(&q, vec![(queries[0].0.clone(), queries[0].1.clone(), 1)]);
        let items = q.test_drain_plaintexts();
        assert_eq!(items.len(), 1);
        // 验证发送的是 FULL 而非 delta
        assert!(items[0].contains("\"type\":\"SUPERISLAND\""));
        assert!(!items[0].contains("\"type\":\"delta\""));
        // 验证 force_full_next 已消费
        let s = sm
            .senders
            .get(&StateMerge::key("devA", "test-sbn-key"))
            .unwrap();
        assert!(!s.force_full_next);
        // 验证 pending_ack 已重新建立
        assert!(s.pending_ack.is_some());
    }

    #[test]
    fn test_media_need_full_enqueues_resync_request() {
        use crate::handle as hdl;
        let ctx = Mutex::new(CoreContext::new());
        let queue = Box::new(SenderQueue::new());
        let qh = hdl::put(Box::into_raw(queue) as *mut c_void);
        {
            let mut g = ctx.lock().unwrap();
            g.sender_queue = qh;
        }
        let q = unsafe { &*(hdl::get(qh) as *const SenderQueue) };

        // 先建立 peer 的媒体发送会话（FULL 入队）
        {
            let mut g = ctx.lock().unwrap();
            g.state_merge
                .push_state(q, "peer", true, &si_full("t1", "c1"), false, false);
        }
        let before = q.pending_count();
        assert_eq!(before, 1);

        // 接收路径：注入无基线 DELTA（对端媒体基线丢失）→ 应请求对端重发 FULL
        let delta = r#"{"type":"delta","changes":{"title":"x"}}"#;
        let consumed = handle_state_message(&ctx, "peer", true, delta);
        assert!(consumed);
        assert_eq!(
            q.pending_count(),
            before + 1,
            "缺失基线应向远端发送方投递重同步请求"
        );
        let items = q.test_drain_plaintexts();
        assert!(
            items
                .iter()
                .any(|p| { p.contains("\"type\":\"RESEND_FULL\"") && p.contains("media_global") }),
            "重同步请求应携带着 media 特征（feature=media_global）发往对端"
        );
    }

    #[test]
    fn test_resync_request_triggers_full_resend() {
        use crate::handle as hdl;
        let ctx = Mutex::new(CoreContext::new());
        let queue = Box::new(SenderQueue::new());
        let qh = hdl::put(Box::into_raw(queue) as *mut c_void);
        let q = unsafe { &*(hdl::get(qh) as *const SenderQueue) };

        // 建立 peer 的媒体发送会话（带基线）
        {
            let mut g = ctx.lock().unwrap();
            g.state_merge
                .push_state(q, "peer", true, &si_full("t1", "c1"), false, false);
        }
        q.test_drain_plaintexts(); // 清空基线推送产生的 FULL

        // 收到 peer 的重同步请求 → 标记 force_full_next
        {
            let mut g = ctx.lock().unwrap();
            g.state_merge.handle_resend_request("peer", MEDIA_KEY);
        }

        // 后续推送应发送 FULL（而非 DELTA）
        {
            let mut g = ctx.lock().unwrap();
            g.state_merge
                .push_state(q, "peer", true, &si_full("t2", "c2"), false, false);
        }
        let items = q.test_drain_plaintexts();
        assert!(
            items.iter().any(|p| {
                // 媒体 FULL 帧的 type 为 MEDIA_PLAY（见 build_full_wire）；重同步后应重发全量而非 delta
                p.contains("\"type\":\"MEDIA_PLAY\"") && !p.contains("\"type\":\"delta\"")
            }),
            "重同步后应重发 FULL (MEDIA_PLAY)"
        );
    }

    // ===== 时间戳系统 =====

    /// 发送端：入队实时状态应自动注入 `ts`（覆盖主动推送与保活等所有路径）。
    #[test]
    fn test_realtime_push_injects_timestamp() {
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        assert!(sm.push_state(&q, "devA", false, &si_full("t1", "c1"), false, false));
        let items = q.test_drain_plaintexts();
        assert_eq!(items.len(), 1);
        let ts = crate::timestamp::extract_ts(&items[0]);
        assert!(ts.is_some(), "实时状态必须携带 ts: {}", items[0]);
        assert!(ts.unwrap() > 0);
    }

    /// 接收端：过期实时状态包必须被丢弃（返回 Dropped，且不建立/不覆盖基线）。
    #[test]
    fn test_stale_realtime_state_is_dropped() {
        let mut sm = StateMerge::new();
        let stale_ts = crate::timestamp::now_ms() - crate::timestamp::STATE_MAX_AGE_MS - 1;
        let full = json!({
            "packageName": "com.x",
            "appName": "App",
            "title": "t1",
            "text": "c1",
            "featureKeyValue": "fid",
            "ts": stale_ts,
        });
        let payload = full.to_string();
        match sm.merge_incoming("devA", false, &payload).unwrap() {
            MergeOutcome::Dropped => {}
            MergeOutcome::Merged { .. } => panic!("过期包必须被丢弃"),
        }
        // 丢弃后不应留下基线：后续带基线的 DELTA 仍会因无基线而请求 FULL
        let delta = json!({
            "type": "delta",
            "featureKeyValue": "fid",
            "changes": {"title": "t2"},
            "ts": crate::timestamp::now_ms(),
        })
        .to_string();
        match sm.merge_incoming("devA", false, &delta).unwrap() {
            MergeOutcome::Merged { need_full, .. } => {
                assert!(need_full, "丢弃过期包后不应留下可用基线")
            }
            MergeOutcome::Dropped => panic!("新包不应被丢弃"),
        }
    }

    /// 接收端：乱序旧包（ts 小于该会话已应用 ts）必须被丢弃，保证只前进不后退。
    #[test]
    fn test_out_of_order_old_packet_is_dropped() {
        let mut sm = StateMerge::new();
        let now = crate::timestamp::now_ms();
        let newer = json!({
            "packageName": "com.x",
            "appName": "App",
            "title": "new",
            "text": "c",
            "featureKeyValue": "fid",
            "ts": now,
        })
        .to_string();
        match sm.merge_incoming("devA", false, &newer).unwrap() {
            MergeOutcome::Merged { .. } => {}
            MergeOutcome::Dropped => panic!("首个新包不应被丢弃"),
        }

        let older = json!({
            "packageName": "com.x",
            "appName": "App",
            "title": "old",
            "text": "c",
            "featureKeyValue": "fid",
            "ts": now - 1000,
        })
        .to_string();
        match sm.merge_incoming("devA", false, &older).unwrap() {
            MergeOutcome::Dropped => {}
            MergeOutcome::Merged { .. } => panic!("乱序旧包必须被丢弃"),
        }
    }

    /// 结束包不参与时间戳丢弃：即便 ts 过期也必须送达（否则对端卡片/岛残留）。
    #[test]
    fn test_end_packet_bypasses_staleness() {
        let mut sm = StateMerge::new();
        let stale_ts = crate::timestamp::now_ms() - crate::timestamp::STATE_MAX_AGE_MS - 1;
        let end = json!({
            "featureKeyValue": "fid",
            "terminateValue": TERMINATE_VALUE,
            "terminate": true,
            "ts": stale_ts,
        })
        .to_string();
        match sm.merge_incoming("devA", false, &end).unwrap() {
            MergeOutcome::Merged { is_end, .. } => assert!(is_end, "结束标记应保留"),
            MergeOutcome::Dropped => panic!("结束包不得被时间戳丢弃"),
        }
    }

    /// 发送端：断线积压的过期实时状态在下次推送前被清理，并强制本次为 FULL。
    #[test]
    fn test_sender_purges_stale_backlog_and_forces_full() {
        let q = SenderQueue::new();
        let mut sm = StateMerge::new();
        // 首次推送建立基线并清空队列
        assert!(sm.push_state(&q, "devA", true, &si_full("t1", "c1"), false, false));
        q.test_drain_plaintexts();

        // 模拟断线期间积压：手工入队两条过期媒体状态。
        // 使用 DELTA 负载：全量项会按 coalesce_key 相互替换（只留最新），
        // 而增量项依赖前序消息、按设计不替换，故用其验证"多条积压"被整体清理。
        let stale_ts = crate::timestamp::now_ms() - crate::timestamp::STATE_MAX_AGE_MS - 1;
        for title in ["stale1", "stale2"] {
            let payload = json!({
                "type": "delta",
                "featureKeyValue": MEDIA_KEY,
                "changes": {"title": title},
                "ts": stale_ts,
            })
            .to_string();
            q.enqueue(SendItem {
                device_uuid: "devA".to_string(),
                header: "DATA_MEDIAPLAY".to_string(),
                plaintext: payload,
                dedup_key: None,
                retries_left: 0,
                coalesce_key: None,
            });
        }
        assert_eq!(q.pending_count(), 2, "积压应已入队");

        // 新状态推送：过期积压被清理，且本次强制 FULL
        assert!(sm.push_state(&q, "devA", true, &si_full("t2", "c2"), false, false));
        let items = q.test_drain_plaintexts();
        assert!(
            items
                .iter()
                .all(|p| !p.contains("stale1") && !p.contains("stale2")),
            "过期积压必须被清理: {:?}",
            items
        );
        assert!(
            items
                .iter()
                .any(|p| p.contains("\"type\":\"MEDIA_PLAY\"") && p.contains("t2")),
            "清理积压后本次应发送 FULL: {:?}",
            items
        );
    }

    /// 通知（非实时）不参与丢弃：过期 ts 的通知仍应正常合并下发。
    #[test]
    fn test_notification_not_dropped_by_timestamp() {
        let v = crate::state_merge::parse_notification_inbound(
            &json!({
                "packageName": "com.x",
                "title": "t",
                "time": 1,
                "ts": crate::timestamp::now_ms() - 600_000,
            })
            .to_string(),
        );
        assert_eq!(v["title"], "t", "通知解析不受时间戳影响");
    }

    /// 同会话并发下发：不得重叠，且按时间戳单调递增、末次为最新状态。
    #[test]
    fn test_concurrent_media_states_deliver_in_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Probe {
            in_flight: AtomicUsize,
            max_in_flight: AtomicUsize,
        }

        let probe = Arc::new(Probe {
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
        });
        let delivered: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));

        let ctx = Arc::new(Mutex::new(CoreContext::new()));
        {
            let probe_cb = probe.clone();
            let delivered_cb = delivered.clone();
            let mut guard = ctx.lock().unwrap();
            guard.router.on_data = Some(Arc::new(
                move |_uuid: &str, _msg_type: &str, plaintext: &str| {
                    let in_flight = probe_cb.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    probe_cb
                        .max_in_flight
                        .fetch_max(in_flight, Ordering::SeqCst);
                    // 单次下发窗口 5ms
                    std::thread::sleep(Duration::from_millis(5));
                    let title = serde_json::from_str::<Value>(plaintext)
                        .ok()
                        .and_then(|v| v.get("title").and_then(|x| x.as_str()).map(str::to_string))
                        .unwrap_or_default();
                    delivered_cb
                        .lock()
                        .unwrap()
                        .push(title.trim_start_matches("track").parse().unwrap_or(-1));
                    probe_cb.in_flight.fetch_sub(1, Ordering::SeqCst);
                },
            ));
        }

        let base = crate::timestamp::now_ms();
        let mut handles = Vec::new();
        for index in 0..8i64 {
            let ctx = ctx.clone();
            handles.push(std::thread::spawn(move || {
                let payload = json!({
                    "type": "MEDIA_PLAY",
                    "title": format!("track{}", index),
                    "text": "artist",
                    "coverUrl": "",
                    "isPlaying": true,
                    "ts": base + index,
                })
                .to_string();
                handle_state_message(&ctx, "order-peer", true, &payload);
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        let sequence = delivered.lock().unwrap().clone();
        assert_eq!(
            probe.max_in_flight.load(Ordering::SeqCst),
            1,
            "同会话下发不得并发"
        );
        assert!(
            sequence.windows(2).all(|pair| pair[0] < pair[1]),
            "下发必须按时间戳单调递增: {:?}",
            sequence
        );
        assert_eq!(
            sequence.last().copied(),
            Some(7),
            "末次下发必须是时间戳最新的状态: {:?}",
            sequence
        );
    }
}
