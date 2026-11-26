//! 文件通道端到端验证：单条双向流上完成 OFFER → ACCEPT → FETCH → CHUNK → COMPLETE。
//!
//! 数据走真实路径：发送端写流，接收端由 `conn_reader_loop` 增量派发到分发入口；
//! 接收端取走同一条流的写侧回帧。覆盖「整笔传输复用一条流」与「二进制载荷原样到达」。

use std::sync::mpsc;
use std::time::Duration;

use notify_relay_core::crypto::{cert, ecdh};
use notify_relay_core::file_transfer::{
    encode_accept, encode_chunk, encode_complete, encode_fetch, encode_offer, WIRE_HEADER,
};
use notify_relay_core::quic::QuicTransport;

/// 构造一段可校验的载荷：每字节由位置决定，错位或截断都会被逐字节比对发现。
fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn single_stream_transfer_delivers_bytes_exactly() {
    let (secret_a, _) = ecdh::generate_keypair();
    let (secret_b, _) = ecdh::generate_keypair();
    let cert_a = cert::derive_cert(&secret_a, "device-a").expect("A 证书");
    let cert_b = cert::derive_cert(&secret_b, "device-b").expect("B 证书");
    let fp_b = cert_b.fingerprint.clone();

    let server = QuicTransport::new().expect("创建服务端");
    let (tx, rx) = mpsc::channel::<(String, Vec<u8>)>();
    let port = server
        .start_server(
            0,
            cert_b,
            |_, _| {},
            move |_uuid, header, payload| {
                let _ = tx.send((header, payload));
            },
        )
        .expect("启动服务端");

    let client = QuicTransport::new().expect("创建客户端");
    client.set_local_cert(cert_a);
    client
        .connect("device-b", "127.0.0.1", port, Some(&fp_b))
        .expect("连接");

    let total = 4096usize;
    let source = payload(total);
    let stream = client.open_transfer_stream("device-b").expect("打开传输流");

    // 1. 发送端 OFFER
    let meta = serde_json::json!({
        "kind": "file",
        "archive": false,
        "total": total,
        "files": [{"name": "payload.bin", "size": total, "mime": "application/octet-stream"}],
    })
    .to_string();
    stream
        .write_frame(WIRE_HEADER, &encode_offer(&meta))
        .expect("发送 OFFER");

    let (header, offer) = rx.recv_timeout(Duration::from_secs(5)).expect("收到 OFFER");
    assert_eq!(header, WIRE_HEADER);
    assert_eq!(offer.first().copied(), Some(1), "首字节为 OFFER 操作码");

    // 2. 接收端取走同一条流的写侧回 ACCEPT
    let writer = server.take_file_writer("device-a").expect("取得入站流写侧");
    writer
        .write_frame(WIRE_HEADER, &encode_accept(true, 0))
        .expect("回 ACCEPT");

    let (_, accept) = stream
        .read_frame(Duration::from_secs(5))
        .expect("读 ACCEPT")
        .expect("ACCEPT 未超时");
    assert_eq!(accept.first().copied(), Some(2), "首字节为 ACCEPT 操作码");
    assert_eq!(accept.get(1).copied(), Some(1), "应接受");

    // 3. 接收端 FETCH，发送端 CHUNK
    writer
        .write_frame(WIRE_HEADER, &encode_fetch(0, 0, total as u32))
        .expect("发送 FETCH");
    let (_, fetch) = stream
        .read_frame(Duration::from_secs(5))
        .expect("读 FETCH")
        .expect("FETCH 未超时");
    assert_eq!(fetch.first().copied(), Some(3), "首字节为 FETCH 操作码");

    stream
        .write_frame(WIRE_HEADER, &encode_chunk(0, 0, &source, true))
        .expect("发送 CHUNK");
    let (_, chunk) = rx.recv_timeout(Duration::from_secs(5)).expect("收到 CHUNK");
    assert_eq!(chunk.first().copied(), Some(4), "首字节为 CHUNK 操作码");
    // 帧布局：[op][u16 index][u64 position][u32 len][data][u8 flags]
    let index = u16::from_le_bytes([chunk[1], chunk[2]]);
    let position = u64::from_le_bytes([
        chunk[3], chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9], chunk[10],
    ]);
    let data_len = u32::from_le_bytes([chunk[11], chunk[12], chunk[13], chunk[14]]) as usize;
    assert_eq!(index, 0);
    assert_eq!(position, 0);
    assert_eq!(data_len, total, "载荷长度应与文件大小一致");
    assert_eq!(
        &chunk[15..15 + data_len],
        &source[..],
        "二进制载荷必须原样到达"
    );
    assert_eq!(chunk[15 + data_len], 1, "eof 标志置位");

    // 4. COMPLETE 收尾
    writer
        .write_frame(WIRE_HEADER, &encode_complete())
        .expect("发送 COMPLETE");
    writer.finish();
    let (_, done) = stream
        .read_frame(Duration::from_secs(5))
        .expect("读 COMPLETE")
        .expect("COMPLETE 未超时");
    assert_eq!(done.first().copied(), Some(5), "首字节为 COMPLETE 操作码");

    client.shutdown();
    server.shutdown();
}
