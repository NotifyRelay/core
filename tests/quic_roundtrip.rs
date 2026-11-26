//! 发送→接收完整闭环验证：A 发送的业务载荷必须完整到达 B 的分发入口。
//!
//! 覆盖 P2c 的核心主张：发送侧已接上 QUIC，且与接收侧的分帧/解码口径一致。
//! 互连与入站帧通道由 `common::quic_pair` 提供，与文件通道测试共用同一套脚手架。

mod common;

use std::time::Duration;

use common::quic_pair;

#[test]
fn send_reaches_receiver_with_header_and_payload() {
    let pair = quic_pair();
    let client = &pair.client;

    // 发送两条不同类型的消息
    let notification = br#"{"packageName":"com.a","title":"hello"}"#;
    let media = br#"{"title":"song","isPlaying":true}"#;
    client
        .send("device-b", "DATA_NOTIFICATION", notification)
        .expect("发送通知");
    client
        .send("device-b", "DATA_MEDIAPLAY", media)
        .expect("发送媒体");

    // 接收端必须完整收到两条，且 header / payload 原样
    let first = pair
        .frames
        .recv_timeout(Duration::from_secs(5))
        .expect("收到第一条");
    let second = pair
        .frames
        .recv_timeout(Duration::from_secs(5))
        .expect("收到第二条");

    let mut got = [first, second];
    got.sort_by(|a, b| a.0.cmp(&b.0));

    assert_eq!(got[0].0, "DATA_MEDIAPLAY");
    assert_eq!(got[0].1, media.to_vec());
    assert_eq!(got[1].0, "DATA_NOTIFICATION");
    assert_eq!(got[1].1, notification.to_vec());

    client.shutdown();
    pair.server.shutdown();
}

/// 多条消息并发发送时，每条都独立成流且完整到达（不互相截断）。
#[test]
fn concurrent_sends_each_deliver_intact() {
    let pair = quic_pair();
    let client = &pair.client;

    const COUNT: usize = 8;
    for i in 0..COUNT {
        let body = format!(r#"{{"seq":{i},"text":"payload-{i}"}}"#);
        client
            .send("device-b", "DATA_NOTIFICATION", body.as_bytes())
            .expect("发送");
    }

    let mut seqs = Vec::new();
    for _ in 0..COUNT {
        let (_, payload) = pair
            .frames
            .recv_timeout(Duration::from_secs(5))
            .expect("收到");
        let text = String::from_utf8(payload).expect("UTF-8");
        let v: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        seqs.push(v["seq"].as_i64().expect("seq"));
    }
    seqs.sort_unstable();
    assert_eq!(
        seqs,
        (0..COUNT as i64).collect::<Vec<_>>(),
        "每条消息都应完整到达"
    );

    client.shutdown();
    pair.server.shutdown();
}
