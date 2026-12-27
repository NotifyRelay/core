//! 逐 IPv4 接口的 MiPlay mDNS 与 SSDP 发现。

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

pub use miplay_core::MdnsServiceRecord;
use miplay_core::{
    build_mdns_ptr_query, build_ssdp_msearch, parse_mdns_response, parse_ssdp_location,
};
use socket2::{Domain, Protocol, Socket, Type};

const MDNS_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;
const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;

/// 枚举发送组播所用的 IPv4 接口地址；枚举失败时退回默认路由。
fn interface_ips() -> Vec<Ipv4Addr> {
    let addrs = crate::utils::local_ipv4_addrs();
    if addrs.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED]
    } else {
        addrs
    }
}

fn bind_interface(ip: Ipv4Addr) -> Option<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    socket.set_reuse_address(true).ok()?;
    socket.bind(&SocketAddrV4::new(ip, 0).into()).ok()?;
    if !ip.is_unspecified() {
        socket.set_multicast_if_v4(&ip).ok()?;
        let _ = socket.set_multicast_loop_v4(true);
    }
    socket.set_nonblocking(true).ok()?;
    Some(socket.into())
}

fn send_and_collect(
    port: u16,
    multicast: Ipv4Addr,
    packet: &[u8],
    timeout_ms: u64,
    mut on_packet: impl FnMut(&[u8]),
) {
    let mut sockets = Vec::new();
    for ip in interface_ips() {
        let Some(socket) = bind_interface(ip) else {
            continue;
        };
        if socket
            .send_to(packet, SocketAddrV4::new(multicast, port))
            .is_ok()
        {
            sockets.push(socket);
        }
    }
    if sockets.is_empty() {
        return;
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(100));
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        let mut received = false;
        for socket in &sockets {
            loop {
                match socket.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        received = true;
                        on_packet(&buf[..n]);
                    }
                    Err(_) => break,
                }
            }
        }
        if !received {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// 向每个 IPv4 接口发送 mDNS PTR 查询并合并响应。
pub fn discover_mdns_services(service_name: &str, timeout_ms: u64) -> Vec<MdnsServiceRecord> {
    let Ok(query) = build_mdns_ptr_query(service_name) else {
        return Vec::new();
    };
    let mut results: Vec<MdnsServiceRecord> = Vec::new();
    send_and_collect(
        MDNS_PORT,
        MDNS_MULTICAST_ADDR,
        &query,
        timeout_ms,
        |packet| {
            for rec in parse_mdns_response(packet) {
                if let Some(existing) = results
                    .iter_mut()
                    .find(|r| r.instance_name.eq_ignore_ascii_case(&rec.instance_name))
                {
                    if existing.ipv4.is_none() && rec.ipv4.is_some() {
                        existing.ipv4 = rec.ipv4;
                    }
                    if existing.port == 0 && rec.port != 0 {
                        existing.port = rec.port;
                    }
                    if existing.host_name.is_empty() && !rec.host_name.is_empty() {
                        existing.host_name = rec.host_name;
                    }
                    if existing.txt.is_empty() && !rec.txt.is_empty() {
                        existing.txt = rec.txt;
                    }
                } else {
                    results.push(rec);
                }
            }
        },
    );
    results
}

/// 向每个 IPv4 接口发送 SSDP M-SEARCH 并收集 LOCATION。
pub fn discover_ssdp_locations(search_target: &str, timeout_ms: u64) -> Vec<String> {
    let packet = build_ssdp_msearch(search_target, 2);
    let mut locations = Vec::new();
    let mut seen = HashSet::new();
    send_and_collect(
        SSDP_PORT,
        SSDP_MULTICAST_ADDR,
        &packet,
        timeout_ms,
        |packet| {
            if let Ok(text) = std::str::from_utf8(packet) {
                if let Some((loc, _)) = parse_ssdp_location(text) {
                    if seen.insert(loc.clone()) {
                        locations.push(loc);
                    }
                }
            }
        },
    );
    locations
}
