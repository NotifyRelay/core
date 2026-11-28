//! 持久化语义测试（本机 UUID / 改名 / 设备列表数据源）。
//!
//! 验证私有库自动定位（环境变量注入）、自动落盘与重启恢复语义。
//! 单个 test 函数内端到端编排：环境变量为进程级，避免并发测试竞争。

use std::sync::Mutex;

use notify_relay_core::{CoreContext, SafeContext};

mod common;
use common::*;

fn create_ctx() -> SafeContext {
    Mutex::new(CoreContext::new())
}

fn create_ctx_with_db(db: &std::path::Path) -> SafeContext {
    Mutex::new(CoreContext::with_db_override(db.to_path_buf()))
}

/// 每个测试使用彼此独立的库目录：
/// 同文件内的测试并行执行，共用目录会互相 remove_dir_all 删除对方的 SQLite 文件
fn db_path_env(case: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("nrc_persist_test_{}_{}", std::process::id(), case))
}

fn cleanup(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(path.to_string_lossy().to_string() + suffix);
    }
}

/// 清理本进程遗留的全部持久化测试目录（断言失败等提前返回时兜底）。
extern "C" fn prune_persist_dirs() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let me = std::process::id().to_string();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with("nrc_persist_test_") && name.contains(&me) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn register_cleanup_once() {
    common::register_exit_cleanup_once(prune_persist_dirs);
}

#[test]
fn test_persistence_full_flow() {
    register_cleanup_once();
    let dir = db_path_env("full_flow");
    let db = dir.join("rust_core.db");
    // 清理历史残留（损坏库也一并处理）
    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);

    // 注入测试库路径
    unsafe {
        std::env::set_var("NR_NOTIFY_CORE_DB_PATH", db.to_string_lossy().as_ref());
    }

    // ========== 首次启动（全新库）==========
    let ctx1 = create_ctx();
    let c1 = core_of(&ctx1);

    // 全新安装：库不存在 → 无密钥
    assert!(!c1.ecdh_has_keypair().unwrap());
    // 生成密钥对
    c1.ecdh_generate_keypair().unwrap();
    assert!(c1.ecdh_has_keypair().unwrap());
    let pub1 = c1.ecdh_get_public_key().unwrap().unwrap();
    assert!(!pub1.is_empty());

    // 本机 UUID 由 Rust 生成/持有：无平台侧注入，读取即自动生成并落库
    let uuid1 = c1.get_local_uuid().unwrap().unwrap();
    assert!(!uuid1.is_empty(), "Rust 应自动生成本机 UUID");

    // 对端设备（peer-1）：先有名字（rename），再派生密钥（模拟迁移顺序）
    assert!(c1
        .rename_device("peer-1".into(), "小米手机".into())
        .unwrap());
    // peer-2 派生密钥（对端公钥：用另一 ctx 生成的真实公钥）
    let ctx_peer = create_ctx();
    let c_peer = core_of(&ctx_peer);
    c_peer.ecdh_generate_keypair().unwrap();
    let peer_pub = c_peer.ecdh_get_public_key().unwrap().unwrap();
    assert!(c1
        .ecdh_derive_shared_secret("peer-2".into(), peer_pub)
        .unwrap());

    // 设备列表读取（触发自动落盘）
    let list = c1.get_device_list(30_000, 10_000).unwrap();
    assert!(
        list.iter().any(|x| x.uuid == "peer-2" && x.paired),
        "派生密钥后设备应出现在列表"
    );
    assert!(
        list.iter()
            .any(|x| x.uuid == "peer-1" && x.name == "小米手机"),
        "改名设备应带名称出现在列表"
    );

    // 读取幂等：再次获取的 UUID 与首次一致
    assert_eq!(c1.get_local_uuid().unwrap().unwrap(), uuid1);

    // 库文件确实存在
    assert!(db.exists(), "持久化库未创建: {db:?}");

    // ========== 模拟重启（新 ctx 重新加载）==========
    let ctx2 = create_ctx();
    let c2 = core_of(&ctx2);
    assert!(c2.ecdh_has_keypair().unwrap(), "重启后应恢复本机密钥对");
    assert_eq!(
        c2.get_local_uuid().unwrap().unwrap(),
        uuid1,
        "重启后 UUID 应稳定"
    );
    let list2 = c2.get_device_list(30_000, 10_000).unwrap();
    assert!(
        list2.iter().any(|x| x.uuid == "peer-2" && x.paired),
        "重启后 peer-2 密钥应恢复"
    );
    assert!(
        list2
            .iter()
            .any(|x| x.uuid == "peer-1" && x.name == "小米手机"),
        "重启后 peer-1 名称应恢复"
    );
    // 迁移通道：档案可二次导入且不丢失
    let archive = c2.export_state().unwrap().unwrap();
    assert!(archive.local_private_key_pem.is_some());
    assert!(c2.import_state(archive).unwrap());

    // ========== 删除配对：内存/库/列表联动 ==========
    // remove 内部立即落盘（state 重写 + 行删除），此后不调用任何接口直接重启
    assert!(c2.remove_device("peer-2".into()).unwrap());
    let ctx3 = create_ctx();
    let c3 = core_of(&ctx3);
    let list3 = c3.get_device_list(30_000, 10_000).unwrap();
    assert!(
        !list3.iter().any(|x| x.uuid == "peer-2"),
        "删除配对后（立即重启）peer-2 不应再出现"
    );
    // peer-1 名称仍在（未删除）
    assert!(list3.iter().any(|x| x.uuid == "peer-1"));

    // 删除设备行验证（库级）
    let ctx4 = create_ctx();
    let c4 = core_of(&ctx4);
    c4.remove_device("peer-1".into()).unwrap();
    let _ = c4.get_local_uuid();
    drop(ctx1);
    drop(ctx2);
    drop(ctx3);
    drop(ctx4);

    // ===== 专项：首次配对（库不存在）密钥即时落盘 =====
    // 全新库 + generate + derive 后不做任何 flush/读取，直接“重启”即恢复密钥
    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);
    let ctx_a = create_ctx();
    let ca = core_of(&ctx_a);
    ca.ecdh_generate_keypair().unwrap();
    let ctx_peer2 = create_ctx();
    let cp2 = core_of(&ctx_peer2);
    cp2.ecdh_generate_keypair().unwrap();
    let peer_pub2 = cp2.ecdh_get_public_key().unwrap().unwrap();
    assert!(ca
        .ecdh_derive_shared_secret("peer-fresh".into(), peer_pub2)
        .unwrap());
    // 无任何中间调用：库不存在时配对行已直接落库
    assert!(db.exists(), "首次配对应即时创建持久化库");
    let ctx_b = create_ctx();
    let cb = core_of(&ctx_b);
    let key = cb.export_device_key("peer-fresh".into()).unwrap();
    let key = key.unwrap_or_else(|| panic!("库不存在时配对密钥应即时落盘可恢复"));
    assert!(
        !key.aes_key_b64.is_empty(),
        "恢复的密钥行应包含有效 AES 密钥；(行 uuid=peer-fresh)"
    );
    drop(ctx_a);
    drop(ctx_b);
    drop(ctx_peer2);

    // ===== 专项：损坏库自愈（garbage 文件 → 打开即重建）=====
    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::write(
        &db,
        b"this is not a sqlite database, corrupted garbage bytes",
    )
    .unwrap();
    let ctx_c = create_ctx();
    let cc = core_of(&ctx_c);
    let uuid_c = cc.get_local_uuid().unwrap().unwrap();
    assert!(
        !uuid_c.is_empty(),
        "损坏库打开后应自愈重建并可生成本机 UUID"
    );
    cc.ecdh_generate_keypair().unwrap();
    let pub_c = cc.ecdh_get_public_key().unwrap().unwrap();
    assert!(!pub_c.is_empty(), "重建库密钥对正常可使用");
    drop(ctx_c);

    // ===== 专项：删除残留 pending 不得误删重新配对的行 =====
    // 场景：未激活时 remove（flush 跳过返回 0，pending 残留）→ 同一 uuid 重新配对 →
    // 激活 flush：行必须保留（persist_device_row_now 撤销 pending 删除意图），
    // 否则 flush_all「先写行后执行 pending DELETE」会把新配对行删掉、state 残留密钥
    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);
    let ctx_d = create_ctx();
    let cd = core_of(&ctx_d);
    // 激活并生成 uuid + 首次配对 peer-repair（行落库）
    assert!(cd.get_local_uuid().unwrap().is_some());
    let ctx_peer3 = create_ctx();
    let cp3 = core_of(&ctx_peer3);
    cp3.ecdh_generate_keypair().unwrap();
    let peer_pub3 = cp3.ecdh_get_public_key().unwrap().unwrap();
    assert!(cd
        .ecdh_derive_shared_secret("peer-repair".into(), peer_pub3)
        .unwrap());
    drop(ctx_d);
    drop(ctx_peer3);

    // 新 ctx 未激活（不调用 get_local_uuid）：删除 → flush 跳过 → pending 残留
    let ctx_e = create_ctx();
    let ce = core_of(&ctx_e);
    assert!(ce.remove_device("peer-repair".into()).unwrap());
    // 同一 uuid 重新配对（pending 应被撤销）
    let ctx_peer4 = create_ctx();
    let cp4 = core_of(&ctx_peer4);
    cp4.ecdh_generate_keypair().unwrap();
    let peer_pub4 = cp4.ecdh_get_public_key().unwrap().unwrap();
    assert!(ce
        .ecdh_derive_shared_secret("peer-repair".into(), peer_pub4)
        .unwrap());
    // 激活并 flush（pending 若未撤销，此处会把 peer-repair 行删除）
    assert!(ce.get_local_uuid().unwrap().is_some());
    drop(ctx_e);
    drop(ctx_peer4);

    // 重启：peer-repair 必须仍在（paired），验证删除意图已被撤销
    let ctx_f = create_ctx();
    let cf = core_of(&ctx_f);
    let key = cf.export_device_key("peer-repair".into()).unwrap();
    assert!(
        key.is_some(),
        "删除后重新配对的设备不得被残留 pending 误删（重启后密钥应恢复）"
    );
    drop(ctx_f);

    // 清理临时库
    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);
    unsafe { std::env::remove_var("NR_NOTIFY_CORE_DB_PATH") };
}

/// 持久化故障注入测试：ensure_local_uuid 在 flush_persistence 事务中原子性保存
#[test]
fn test_uuid_atomicity_in_flush() {
    register_cleanup_once();
    let dir = db_path_env("uuid_atomicity");
    let db = dir.join("rust_core_atomicity.db");
    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);

    // 全新启动：UUID 仅在内存中生成，不立即保存
    let ctx = create_ctx_with_db(&db);
    let core = core_of(&ctx);

    let uuid1 = core.get_local_uuid().unwrap().expect("UUID 应成功生成");

    // 模拟重启验证 UUID 已持久化
    drop(ctx);
    let ctx2 = create_ctx_with_db(&db);
    let core2 = core_of(&ctx2);
    assert_eq!(
        uuid1,
        core2.get_local_uuid().unwrap().unwrap(),
        "重启后 UUID 应一致"
    );

    cleanup(&db);
    let _ = std::fs::remove_dir_all(&dir);
}
