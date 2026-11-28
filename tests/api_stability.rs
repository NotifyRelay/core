//! 接口稳定性测试：反复调用、组合流程、多线程并发下的稳定工作（不崩溃、状态一致）。

use std::os::raw::c_void;
use std::thread;

use notify_relay_core::handle;

mod common;
use common::*;

// ==================== 反复调用稳定 ====================

#[test]
fn test_ecdh_repeated_generation_stable() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    for _ in 0..100 {
        core.ecdh_generate_keypair().unwrap();
        assert!(core.ecdh_has_keypair().unwrap());
        assert!(!core.ecdh_get_public_key().unwrap().unwrap().is_empty());
    }
}

#[test]
fn test_ecdh_negotiation_rounds_stable() {
    // 多轮完整协商，双方密钥始终一致且为合法 32 字节 AES key
    use base64::Engine;
    for round in 0..5 {
        let ctx_a = create_ctx();
        let ctx_b = create_ctx();
        let a = core_of(&ctx_a);
        let b = core_of(&ctx_b);
        a.ecdh_generate_keypair().unwrap();
        b.ecdh_generate_keypair().unwrap();
        let pub_a = a.ecdh_get_public_key().unwrap().unwrap();
        let pub_b = b.ecdh_get_public_key().unwrap().unwrap();
        assert!(a.ecdh_derive_shared_secret("peer-b".into(), pub_b).unwrap());
        assert!(b.ecdh_derive_shared_secret("peer-a".into(), pub_a).unwrap());
        let exp_a = a.export_device_key("peer-b".into()).unwrap().unwrap();
        let exp_b = b.export_device_key("peer-a".into()).unwrap().unwrap();
        assert_eq!(
            exp_a.aes_key_b64, exp_b.aes_key_b64,
            "第 {round} 轮协商密钥不一致"
        );
        // 协商产物必须是合法 32 字节密钥（可直接用于 AES）
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&exp_a.aes_key_b64)
            .unwrap();
        assert_eq!(decoded.len(), 32);
    }
}

#[test]
fn test_key_lifecycle_loop_stable() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    for _ in 0..100 {
        assert!(core
            .migrate_shared_secret("dev-loop".into(), [5u8; 32].to_vec())
            .unwrap());
        assert!(core.export_device_key("dev-loop".into()).unwrap().is_some());
    }
    // 最终可正常移除
    assert!(core.remove_device("dev-loop".into()).unwrap());
    assert!(core.export_device_key("dev-loop".into()).unwrap().is_none());
}

#[test]
fn test_state_export_import_loop_stable() {
    let ctx_a = create_ctx();
    let ctx_b = create_ctx();
    let a = core_of(&ctx_a);
    let b = core_of(&ctx_b);
    for _ in 0..20 {
        a.ecdh_generate_keypair().unwrap();
        assert!(a
            .migrate_shared_secret("dev-1".into(), [7u8; 32].to_vec())
            .unwrap());
        let archive = a.export_state().unwrap().unwrap();
        assert!(b.import_state(archive).unwrap());
        // 导入后 B 的本地公钥与 A 一致（私钥随状态稳定迁移）
        assert!(b.ecdh_has_keypair().unwrap());
        assert_eq!(
            a.ecdh_get_public_key().unwrap(),
            b.ecdh_get_public_key().unwrap()
        );
    }
}

/// 提取设备列表中的 uuid 并排序，用于与遍历顺序无关的比较。
fn sorted_uuids(list: &[notify_relay_core::api::types::DeviceEntry]) -> Vec<String> {
    let mut uuids: Vec<String> = list.iter().map(|d| d.uuid.clone()).collect();
    uuids.sort();
    uuids
}

#[test]
fn test_device_known_loop_stable() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    for i in 0..50 {
        add_known(&ctx, &format!("dev-{}", i % 5), "192.168.1.10");
    }
    // 去重后共 5 个设备
    let list = core.get_device_list(30000, 30000).unwrap();
    assert_eq!(list.len(), 5);
    // 连续查询结果幂等。
    // 比较 uuid 集合而非整个数组：设备列表来自 HashMap 遍历，元素顺序不保证稳定，
    // 直接比较数组会把「顺序变化」误判为状态不一致。
    let expect = sorted_uuids(&list);
    for _ in 0..20 {
        let got = sorted_uuids(&core.get_device_list(30000, 30000).unwrap());
        assert_eq!(got, expect);
    }
    // 全部移除后为空
    for i in 0..5 {
        remove_known(&ctx, &format!("dev-{i}"));
    }
    assert!(core.get_device_list(30000, 30000).unwrap().is_empty());
}

#[test]
fn test_dedup_high_frequency_stable() {
    let ctx = create_ctx();
    let core = core_of(&ctx);
    let mut sent_count = 0;
    for i in 0..1000 {
        if core.dedup(0, "hot-key".into(), 60000) == 1 {
            sent_count += 1;
        }
        if i % 2 == 1 {
            assert_eq!(core.dedup(2, "hot-key".into(), 0), 0);
        }
    }
    // 每两轮至少一次可发送（偶数轮 check 成功、奇数轮被 pending 阻断后清除）
    assert_eq!(sent_count, 500);
}

#[test]
fn test_state_merge_continuous_push_stable() {
    let ctx = create_ctx();
    let queue_handle = make_queue_handle();
    for i in 0..50 {
        let state = format!(r#"{{"featureId":"f{i}","title":"t{i}","text":"c{i}"}}"#);
        assert!(
            push_superisland(&ctx, queue_handle, "dev-1", &state, false, false),
            "第 {i} 次推送失败"
        );
    }
    // is_end 交替收尾稳定
    let full = r#"{"featureId":"end","title":"t","text":"c"}"#;
    for i in 0..20 {
        assert!(push_superisland(
            &ctx,
            queue_handle,
            "dev-1",
            full,
            i % 2 == 1,
            false
        ));
    }
}

// ==================== 多线程并发稳定 ====================

#[test]
fn test_concurrent_handle_put_take_stable() {
    // 句柄表为全局共享（handle_registry.rs 已单独验证 count 语义），此处验证并发 put/get/take 正确性
    let handles: Vec<u64> = (0..8)
        .map(|_| {
            let dummy: u8 = 1;
            let ptr = (&dummy as *const u8 as *mut u8) as *mut c_void;
            handle::put(ptr)
        })
        .collect();
    let mut threads = Vec::new();
    for _ in 0..8 {
        threads.push(thread::spawn(|| {
            for _ in 0..200 {
                let dummy: u8 = 2;
                let ptr = (&dummy as *const u8 as *mut u8) as *mut c_void;
                let h = handle::put(ptr);
                assert!(!handle::get(h).is_null());
                handle::take(h);
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    for h in handles {
        // 清理（指针指向已销毁的栈变量，仅 take 不 deref）
        assert!(!handle::take(h).is_null());
    }
}

#[test]
fn test_concurrent_dedup_distinct_keys_stable() {
    // 每线程独立 ctx（core 假定同一 ctx 的调用由调用方串行化，跨线程各自 ctx 并发）
    let mut threads = Vec::new();
    for t in 0..8 {
        threads.push(thread::spawn(move || {
            let ctx = create_ctx();
            let core = core_of(&ctx);
            let key = format!("thread-key-{t}");
            for _ in 0..100 {
                assert_eq!(core.dedup(0, key.clone(), 60000), 1);
                assert_eq!(core.dedup(0, key.clone(), 60000), 0);
                assert_eq!(core.dedup(2, key.clone(), 0), 0);
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
}

#[test]
fn test_concurrent_clipboard_received_stable() {
    let mut threads = Vec::new();
    for t in 0..8 {
        threads.push(thread::spawn(move || {
            let ctx = create_ctx();
            let core = core_of(&ctx);
            let payload = format!(r#"{{"clipboardType":"text/plain","content":"c{t}"}}"#);
            for _ in 0..50 {
                let r = core.clipboard_on_received(payload.clone(), 1000).unwrap();
                assert_eq!(r.clipboard_type, "text");
                assert_eq!(r.content, format!("c{t}"));
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
}

#[test]
fn test_concurrent_filter_check_stable() {
    let mut threads = Vec::new();
    for _ in 0..8 {
        threads.push(thread::spawn(move || {
            let ctx = create_ctx();
            let core = core_of(&ctx);
            assert!(core
                .set_filter_config(r#"{"filterMode":1,"filterList":["com.allowed"]}"#.into())
                .unwrap());
            for _ in 0..100 {
                assert!(core
                    .check_filter_mode("com.allowed".into(), String::new(), String::new())
                    .unwrap());
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
}

#[test]
fn test_concurrent_migrate_distinct_devices_stable() {
    use base64::Engine;
    let mut threads = Vec::new();
    for t in 0..8 {
        threads.push(thread::spawn(move || {
            let ctx = create_ctx();
            let core = core_of(&ctx);
            let uuid = format!("concurrent-dev-{t}");
            for _ in 0..100 {
                assert!(core
                    .migrate_shared_secret(uuid.clone(), vec![t as u8; 32])
                    .unwrap());
            }
            // 各线程密钥保持各自值
            let exp = core.export_device_key(uuid).unwrap().unwrap();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&exp.aes_key_b64)
                .unwrap();
            assert_eq!(decoded, vec![t as u8; 32]);
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
}
