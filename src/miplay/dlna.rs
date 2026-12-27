//! DLNA MediaRenderer 发现与 AVTransport 控制。

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::time::Duration;

const MEDIA_RENDERER_ST: &str = "urn:schemas-upnp-org:device:MediaRenderer:1";
const AV_TRANSPORT: &str = "urn:schemas-upnp-org:service:AVTransport:1";
const MAX_HTTP_BYTES: usize = 2 * 1024 * 1024;

/// 发现到的 DLNA MediaRenderer。
#[derive(Debug, Clone)]
pub struct DlnaRenderer {
    pub ip: Ipv4Addr,
    pub name: String,
    pub control_url: String,
}

/// DLNA 传输控制动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlnaTransportCommand {
    Play,
    Pause,
    Stop,
}

/// 通过 SSDP 发现 MediaRenderer 并读取设备描述。
pub fn discover_renderers(timeout_ms: u64) -> Vec<DlnaRenderer> {
    let locations = super::discovery::discover_ssdp_locations(MEDIA_RENDERER_ST, timeout_ms);
    let mut seen = HashSet::new();
    let mut renderers: BTreeMap<Ipv4Addr, DlnaRenderer> = BTreeMap::new();
    for location in locations {
        if !seen.insert(location.clone()) {
            continue;
        }
        if let Ok(renderer) = describe_location(&location) {
            renderers.entry(renderer.ip).or_insert(renderer);
        }
    }
    renderers.into_values().collect()
}

/// 解析指定 IP 对应的 DLNA 渲染器；用于发送前取得控制地址。
pub fn resolve_renderer(target_ip: Ipv4Addr) -> Result<DlnaRenderer, String> {
    discover_renderers(1500)
        .into_iter()
        .find(|renderer| renderer.ip == target_ip)
        .ok_or_else(|| "未发现目标 DLNA MediaRenderer".to_string())
}

/// 将实时 WAV 地址交给渲染器并开始播放。
pub fn start_stream(control_url: &str, stream_url: &str) -> Result<(), String> {
    let didl = format!(
        "<DIDL-Lite xmlns=\"urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:upnp=\"urn:schemas-upnp-org:metadata-1-0/upnp/\"><item id=\"0\" parentID=\"-1\" restricted=\"1\"><dc:title>NotifyRelay Audio</dc:title><upnp:class>object.item.audioItem.musicTrack</upnp:class><res protocolInfo=\"http-get:*:audio/wav:*\">{}</res></item></DIDL-Lite>",
        escape_xml(stream_url)
    );
    let set_body = format!(
        "<InstanceID>0</InstanceID><CurrentURI>{}</CurrentURI><CurrentURIMetaData>{}</CurrentURIMetaData>",
        escape_xml(stream_url),
        escape_xml(&didl)
    );
    soap(control_url, "SetAVTransportURI", &set_body)?;
    soap(
        control_url,
        "Play",
        "<InstanceID>0</InstanceID><Speed>1</Speed>",
    )
}

/// 发送播放、暂停或停止。
pub fn send_transport(control_url: &str, command: DlnaTransportCommand) -> Result<(), String> {
    match command {
        DlnaTransportCommand::Play => soap(
            control_url,
            "Play",
            "<InstanceID>0</InstanceID><Speed>1</Speed>",
        ),
        DlnaTransportCommand::Pause => soap(control_url, "Pause", "<InstanceID>0</InstanceID>"),
        DlnaTransportCommand::Stop => soap(control_url, "Stop", "<InstanceID>0</InstanceID>"),
    }
}

fn describe_location(location: &str) -> Result<DlnaRenderer, String> {
    let parsed = parse_http_url(location)?;
    let ip = resolve_ipv4(&parsed.host)?;
    let (status, body) = http_request(location, "GET", &[], &[])?;
    if !(200..300).contains(&status) {
        return Err(format!("读取 DLNA 设备描述失败: HTTP {status}"));
    }
    let name = extract_tag(&body, "friendlyName")
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| format!("DLNA 设备 {ip}"));
    let control_url = extract_avtransport_control_url(&body)
        .ok_or_else(|| "DLNA 设备未提供 AVTransport 控制地址".to_string())?;
    let base = extract_tag(&body, "URLBase").unwrap_or_else(|| location.to_string());
    let control_url = resolve_url(&base, &control_url)?;
    Ok(DlnaRenderer {
        ip,
        name,
        control_url,
    })
}

fn extract_avtransport_control_url(xml: &str) -> Option<String> {
    let mut cursor = 0usize;
    while let Some(relative_start) = xml[cursor..].find("<service") {
        let start = cursor + relative_start;
        let end_offset = xml[start..].find("</service>")?;
        let end = start + end_offset + "</service>".len();
        let block = &xml[start..end];
        if block.contains(AV_TRANSPORT) {
            if let Some(control) = extract_tag(block, "controlURL") {
                return Some(control);
            }
        }
        cursor = end;
    }
    None
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let open_end = xml[start..].find('>')? + start + 1;
    let end = xml[open_end..].find(&close)? + open_end;
    let value = xml[open_end..end].trim();
    Some(unescape_xml(value))
}

fn unescape_xml(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

struct ParsedHttpUrl {
    host: String,
    port: u16,
    path: String,
    authority: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("不支持的 DLNA 地址: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("无效的 DLNA 地址: {url}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') || host.contains('[') {
                return Err(format!("不支持 IPv6 DLNA 地址: {url}"));
            }
            (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| format!("无效端口: {url}"))?,
            )
        }
        None => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return Err(format!("无效主机: {url}"));
    }
    Ok(ParsedHttpUrl {
        host,
        port,
        path: if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
        authority: authority.to_string(),
    })
}

fn resolve_url(base: &str, reference: &str) -> Result<String, String> {
    if reference.starts_with("http://") {
        return Ok(reference.to_string());
    }
    if reference.starts_with("https://") {
        return Err("不支持 HTTPS DLNA 控制地址".to_string());
    }
    let base = parse_http_url(base)?;
    if reference.starts_with('/') {
        return Ok(format!("http://{}{}", base.authority, reference));
    }
    let directory = match base.path.rfind('/') {
        Some(index) => &base.path[..=index],
        None => "/",
    };
    Ok(format!(
        "http://{}{}{}",
        base.authority, directory, reference
    ))
}

fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    (host, 0u16)
        .to_socket_addrs()
        .map_err(|error| format!("无法解析 DLNA 主机 {host}: {error}"))?
        .find_map(|address| match address {
            std::net::SocketAddr::V4(value) => Some(*value.ip()),
            std::net::SocketAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("DLNA 主机 {host} 没有 IPv4 地址"))
}

fn soap(control_url: &str, action: &str, body: &str) -> Result<(), String> {
    let envelope = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{AV_TRANSPORT}\">{body}</u:{action}></s:Body></s:Envelope>"
    );
    let headers = [
        ("CONTENT-TYPE", "text/xml; charset=\"utf-8\"".to_string()),
        ("SOAPACTION", format!("\"{AV_TRANSPORT}#{action}\"")),
    ];
    let (status, _) = http_request(control_url, "POST", &headers, envelope.as_bytes())?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!("DLNA {action} 失败: HTTP {status}"))
    }
}

fn http_request(
    url: &str,
    method: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let parsed = parse_http_url(url)?;
    let ip = resolve_ipv4(&parsed.host)?;
    let socket = SocketAddrV4::new(ip, parsed.port);
    let mut stream = TcpStream::connect_timeout(&socket.into(), Duration::from_millis(1200))
        .map_err(|error| format!("连接 DLNA 设备失败: {error}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1200)));
    let mut request = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        parsed.path,
        parsed.authority,
        body.len()
    );
    for (name, value) in headers {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|error| format!("发送 DLNA HTTP 请求失败: {error}"))?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => {
                if response.len().saturating_add(size) > MAX_HTTP_BYTES {
                    response.extend_from_slice(&chunk[..MAX_HTTP_BYTES - response.len()]);
                    break;
                }
                response.extend_from_slice(&chunk[..size]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&response);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "DLNA HTTP 响应状态行无效".to_string())?;
    Ok((status, body.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn description_extracts_avtransport_control_url() {
        let xml = r#"<root><device><friendlyName>客厅音响</friendlyName></device><serviceList><service><serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType><controlURL>/upnp/control/avt</controlURL></service></serviceList></root>"#;
        assert_eq!(
            extract_tag(xml, "friendlyName").as_deref(),
            Some("客厅音响")
        );
        assert_eq!(
            extract_avtransport_control_url(xml).as_deref(),
            Some("/upnp/control/avt")
        );
    }

    #[test]
    fn relative_control_url_uses_description_authority() {
        assert_eq!(
            resolve_url("http://192.168.1.20:5000/desc.xml", "/upnp/avt").unwrap(),
            "http://192.168.1.20:5000/upnp/avt"
        );
        assert_eq!(
            resolve_url("http://192.168.1.20:5000/device/desc.xml", "avt").unwrap(),
            "http://192.168.1.20:5000/device/avt"
        );
    }

    #[test]
    fn xml_escape_round_trips_special_characters() {
        let escaped = escape_xml("a&b<c>\"'");
        assert_eq!(escaped, "a&amp;b&lt;c&gt;&quot;&apos;");
        assert_eq!(unescape_xml(&escaped), "a&b<c>\"'");
    }
}
