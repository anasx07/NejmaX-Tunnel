//! NejmaX Core — Lightweight Pure-Rust VLESS-WS-TLS Engine for Morocco *6
//! Supports:
//!   - HTTP Proxy (127.0.0.1:10809)
//!   - SOCKS5 Proxy (127.0.0.1:10808)
//!   - Full PC TUN Mode via Wintun + netstack-smoltcp (TCP + UDP/DNS)

#[path = "../reality.rs"]
mod reality;

use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rustls::ClientConfig;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{client_async_tls_with_config, Connector};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const TUN_NAME: &str = "NejmaX-TUN";

#[derive(Debug, Clone, Deserialize)]
struct CoreConfig {
    server: String,
    port: u16,
    uuid: String,
    #[serde(default)]
    sni: String,
    #[serde(default)]
    host: String,
    #[serde(default = "default_path")]
    path: String,
    #[serde(default = "default_http_port")]
    http_port: u16,
    #[serde(default = "default_socks_port")]
    socks_port: u16,
    #[serde(default)]
    tun: bool,
    #[serde(default)]
    bypass_domains: Vec<String>,
    #[serde(default)]
    bypass_apps: Vec<String>,
    #[serde(default = "default_split_mode")]
    split_mode: String,
    #[serde(default)]
    security: String,
    #[serde(default)]
    pbk: String,
    #[serde(default)]
    sid: String,
}

impl CoreConfig {
    fn is_reality(&self) -> bool {
        self.security.eq_ignore_ascii_case("reality") && !self.pbk.is_empty()
    }
}

fn should_bypass_domain(host: &str, rules: &[String]) -> bool {
    if rules.is_empty() {
        return false;
    }
    let h = host.trim().to_ascii_lowercase();
    for raw in rules {
        let r = raw.trim().to_ascii_lowercase();
        let r = r.trim_start_matches("*.").trim_start_matches('.');
        if r.is_empty() {
            continue;
        }
        if h == r || h.ends_with(&format!(".{}", r)) {
            return true;
        }
    }
    false
}

/// Sniff TLS ClientHello SNI or plain HTTP Host header from the first TCP payload
/// so Domain Split-Tunneling works in Full PC TUN Mode (where target_host is a raw IP).
fn extract_sniffed_host(payload: &[u8]) -> Option<String> {
    if payload.len() < 16 {
        return None;
    }
    // 1. TLS ClientHello (Record 0x16, Handshake 0x01)
    if payload[0] == 0x16 && payload[5] == 0x01 {
        let mut pos = 5 + 4 + 2 + 32; // record(5) + hs_hdr(4) + version(2) + random(32)
        if pos >= payload.len() {
            return None;
        }
        let sid_len = payload[pos] as usize;
        pos += 1 + sid_len;
        if pos + 2 > payload.len() {
            return None;
        }
        let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2 + cs_len;
        if pos + 1 > payload.len() {
            return None;
        }
        let comp_len = payload[pos] as usize;
        pos += 1 + comp_len;
        if pos + 2 > payload.len() {
            return None;
        }
        let ext_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
        pos += 2;
        let end = (pos + ext_len).min(payload.len());
        while pos + 4 <= end {
            let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
            let len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
            pos += 4;
            if pos + len > end {
                break;
            }
            if ext_type == 0x0000 && len >= 5 {
                // server_name list: list_len(2) + name_type(1=host_name) + name_len(2) + name
                let name_type = payload[pos + 2];
                let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
                if name_type == 0x00 && pos + 5 + name_len <= end {
                    if let Ok(sni) = std::str::from_utf8(&payload[pos + 5..pos + 5 + name_len]) {
                        return Some(sni.to_string());
                    }
                }
            }
            pos += len;
        }
        return None;
    }

    // 2. Plain HTTP Host header
    let head = std::str::from_utf8(&payload[..payload.len().min(1024)]).ok()?;
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim().split(':').next().unwrap_or("").trim();
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

fn default_path() -> String {
    "/vless".to_string()
}
fn default_http_port() -> u16 {
    10809
}
fn default_socks_port() -> u16 {
    10808
}
fn default_split_mode() -> String {
    "exclude".to_string()
}

type WsStream = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

struct PooledWs {
    stream: WsStream,
    created_at: Instant,
}

const WS_POOL_SIZE: usize = 4;
const WS_POOL_MAX_AGE_SECS: u64 = 20;

#[derive(Clone)]
struct SharedState {
    cfg: CoreConfig,
    uuid_bytes: [u8; 16],
    tls_config: Arc<ClientConfig>,
    ws_pool: Arc<tokio::sync::Mutex<VecDeque<PooledWs>>>,
    pool_notify: Arc<tokio::sync::Notify>,
}

fn parse_uuid(s: &str) -> Result<[u8; 16], String> {
    let hex_str: String = s.chars().filter(|c| *c != '-').collect();
    if hex_str.len() != 32 {
        return Err(format!("Invalid UUID length: {}", s));
    }
    let bytes = hex::decode(&hex_str).map_err(|e| format!("Invalid UUID hex: {}", e))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn build_tls_config() -> Arc<ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn build_vless_header(
    uuid: &[u8; 16],
    cmd: u8,
    target_host: &str,
    target_port: u16,
    first_payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(32 + target_host.len() + first_payload.len());
    buf.push(0x00); // VLESS version 0
    buf.extend_from_slice(uuid);
    buf.push(0x00); // Addons length 0
    buf.push(cmd); // 0x01 = TCP, 0x02 = UDP
    buf.extend_from_slice(&target_port.to_be_bytes());

    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(0x03);
                buf.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        buf.push(0x02);
        buf.push(host_bytes.len() as u8);
        buf.extend_from_slice(host_bytes);
    }

    if !first_payload.is_empty() {
        buf.extend_from_slice(first_payload);
    }
    buf
}

fn parse_early_data_limit(path: &str) -> (String, usize) {
    if let Some(idx) = path.find("?ed=") {
        let ed_str = &path[idx + 4..];
        let num_str: String = ed_str.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(limit) = num_str.parse::<usize>() {
            return (path[..idx].to_string(), limit);
        }
    }
    (path.to_string(), 0)
}

async fn connect_vless_ws(
    state: &SharedState,
    early_data: Option<&[u8]>,
) -> Result<(WsStream, bool), String> {
    // 1. Fast-path: grab a pre-warmed TLS+WS connection from the pool (0ms handshake!)
    {
        let mut pool = state.ws_pool.lock().await;
        while let Some(item) = pool.pop_front() {
            if item.created_at.elapsed().as_secs() < WS_POOL_MAX_AGE_SECS {
                state.pool_notify.notify_one();
                return Ok((item.stream, false));
            }
        }
    }
    state.pool_notify.notify_one();

    // 2. Fallback: dial a fresh TLS+WS connection (with 0-RTT early-data if configured)
    dial_vless_ws(state, early_data).await
}

async fn dial_vless_ws(
    state: &SharedState,
    early_data: Option<&[u8]>,
) -> Result<(WsStream, bool), String> {
    let remote_addr = format!("{}:{}", state.cfg.server, state.cfg.port);
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&remote_addr))
        .await
        .map_err(|_| format!("TCP timeout connecting to {}", remote_addr))?
        .map_err(|e| format!("TCP connect error to {}: {}", remote_addr, e))?;
    let _ = tcp.set_nodelay(true);

    let sni = if !state.cfg.sni.is_empty() {
        state.cfg.sni.clone()
    } else if !state.cfg.host.is_empty() {
        state.cfg.host.clone()
    } else {
        state.cfg.server.clone()
    };
    let host_hdr = if !state.cfg.host.is_empty() {
        state.cfg.host.clone()
    } else {
        sni.clone()
    };
    let raw_path = if state.cfg.path.starts_with('/') {
        state.cfg.path.clone()
    } else {
        format!("/{}", state.cfg.path)
    };
    let (clean_path, ed_limit) = parse_early_data_limit(&raw_path);

    let ws_url = format!("wss://{}{}", sni, clean_path);
    let mut req = ws_url
        .into_client_request()
        .map_err(|e| format!("WS request error: {}", e))?;
    req.headers_mut().insert(
        "Host",
        HeaderValue::from_str(&host_hdr).map_err(|e| format!("Invalid Host header: {}", e))?,
    );
    req.headers_mut().insert(
        "User-Agent",
        HeaderValue::from_static("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    );

    let mut sent_early = false;
    if ed_limit > 0 {
        if let Some(ed) = early_data {
            if !ed.is_empty() && ed.len() <= ed_limit {
                use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
                let encoded = URL_SAFE_NO_PAD.encode(ed);
                if let Ok(hv) = HeaderValue::from_str(&encoded) {
                    req.headers_mut().insert("Sec-WebSocket-Protocol", hv);
                    sent_early = true;
                }
            }
        }
    }

    let connector = Connector::Rustls(state.tls_config.clone());
    let (ws_stream, _) = tokio::time::timeout(
        Duration::from_secs(10),
        client_async_tls_with_config(req, tcp, None, Some(connector)),
    )
    .await
    .map_err(|_| "TLS/WS handshake timeout".to_string())?
    .map_err(|e| format!("TLS/WS handshake failed: {}", e))?;

    Ok((ws_stream, sent_early))
}

fn should_bypass_app(exe_name: &str, rules: &[String]) -> bool {
    if rules.is_empty() {
        return false;
    }
    let e = exe_name.trim().to_ascii_lowercase();
    let e_stem = e.strip_suffix(".exe").unwrap_or(&e);
    for raw in rules {
        let r = raw.trim().to_ascii_lowercase();
        let r_stem = r.strip_suffix(".exe").unwrap_or(&r);
        if !r_stem.is_empty() && (e == r || e_stem == r_stem) {
            return true;
        }
    }
    false
}

/// Fast native Windows lookup (<0.2ms): maps a local TCP port to the owning process `.exe` filename
/// using `GetExtendedTcpTable` + `QueryFullProcessImageNameW`.
fn get_process_name_for_local_port(local_port: u16) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET_U32: u32 = 2;
    let target_port_net = local_port.to_be() as u32;
    let mut size: u32 = 0;

    unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET_U32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let res = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET_U32,
            TCP_TABLE_OWNER_PID_CONNECTIONS,
            0,
        );
        if res != 0 {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let num = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID;
        let rows = std::slice::from_raw_parts(rows_ptr, num);

        let mut found_pid: Option<u32> = None;
        for row in rows {
            if (row.dwLocalPort & 0xFFFF) == target_port_net && row.dwOwningPid > 4 {
                found_pid = Some(row.dwOwningPid);
                break;
            }
        }
        let pid = found_pid?;
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut path_buf = [0u16; 260];
        let mut path_len: u32 = path_buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len);
        CloseHandle(handle);
        if ok == 0 || path_len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&path_buf[..path_len as usize]);
        std::path::Path::new(&full)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_string())
    }
}

async fn relay_vless_stream<S>(
    state: Arc<SharedState>,
    client: S,
    target_host: String,
    target_port: u16,
    initial_payload: Vec<u8>,
    local_port: Option<u16>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let mut buf = vec![0u8; 32768];

    // First-packet piggybacking: grab the client's first chunk (e.g. TLS ClientHello)
    // and use it both for SNI/Host split-tunneling sniffing AND VLESS piggybacking!
    let first_payload = if !initial_payload.is_empty() {
        initial_payload
    } else {
        match tokio::time::timeout(Duration::from_millis(50), client_read.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => buf[..n].to_vec(),
            _ => Vec::new(),
        }
    };

    // Domain & Application Split-Tunneling (supports both "exclude" [bypass] and "include" [VPN-only] modes)
    let has_split_rules = !state.cfg.bypass_domains.is_empty() || !state.cfg.bypass_apps.is_empty();
    let bypass = if has_split_rules {
        let sniffed_host = extract_sniffed_host(&first_payload);
        let mut matched = should_bypass_domain(&target_host, &state.cfg.bypass_domains)
            || sniffed_host
                .as_deref()
                .map(|h| should_bypass_domain(h, &state.cfg.bypass_domains))
                .unwrap_or(false);

        if !matched && !state.cfg.bypass_apps.is_empty() {
            if let Some(lp) = local_port {
                if let Some(exe) = get_process_name_for_local_port(lp) {
                    if should_bypass_app(&exe, &state.cfg.bypass_apps) {
                        matched = true;
                    }
                }
            }
        }

        if state.cfg.split_mode.eq_ignore_ascii_case("include") {
            !matched
        } else {
            matched
        }
    } else {
        false
    };

    if bypass {
        // In TUN mode, add a /32 bypass route for the target IP via the physical gateway to prevent TUN loops
        if state.cfg.tun && target_host.parse::<Ipv4Addr>().is_ok() {
            let ip_clone = target_host.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Some(gw) = get_default_gateway() {
                    let _ = Command::new("route")
                        .args(["add", &ip_clone, "mask", "255.255.255.255", &gw, "metric", "1"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output();
                }
            })
            .await;
        }
        let mut direct = tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect((target_host.as_str(), target_port)),
        )
        .await
        .map_err(|_| format!("Direct bypass timeout to {}:{}", target_host, target_port))?
        .map_err(|e| format!("Direct bypass error to {}:{}: {}", target_host, target_port, e))?;
        let _ = direct.set_nodelay(true);
        if !first_payload.is_empty() {
            direct
                .write_all(&first_payload)
                .await
                .map_err(|e| format!("Direct bypass write error: {}", e))?;
        }
        let (mut d_read, mut d_write) = direct.into_split();
        let c2s = tokio::io::copy(&mut client_read, &mut d_write);
        let s2c = tokio::io::copy(&mut d_read, &mut client_write);
        let _ = tokio::join!(c2s, s2c);
        return Ok(());
    }

    let header = build_vless_header(
        &state.uuid_bytes,
        0x01,
        &target_host,
        target_port,
        &first_payload,
    );

    // Native Pure-Rust VLESS Reality transport (direct TCP + TLS 1.3 REALITY, zero Cloudflare hop!)
    if state.cfg.is_reality() {
        let remote_addr = format!("{}:{}", state.cfg.server, state.cfg.port);
        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&remote_addr))
            .await
            .map_err(|_| format!("Reality TCP timeout to {}", remote_addr))?
            .map_err(|e| format!("Reality TCP error to {}: {}", remote_addr, e))?;
        let _ = tcp.set_nodelay(true);
        let sni = if !state.cfg.sni.is_empty() {
            state.cfg.sni.as_str()
        } else {
            "www.instagram.com"
        };
        let mut rstream = tokio::time::timeout(
            Duration::from_secs(10),
            reality::RealityStream::connect(tcp, sni, &state.cfg.pbk, &state.cfg.sid),
        )
        .await
        .map_err(|_| "Reality TLS handshake timeout".to_string())??;

        rstream.write_app_data(&header).await?;

        let mut vless_resp_parsed = false;
        let mut cbuf = vec![0u8; 32768];
        loop {
            tokio::select! {
                res = client_read.read(&mut cbuf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if rstream.write_app_data(&cbuf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                res = rstream.read_app_data() => {
                    match res {
                        Ok(Some(data)) => {
                            if data.is_empty() { continue; }
                            let payload = if !vless_resp_parsed {
                                vless_resp_parsed = true;
                                if data.len() >= 2 {
                                    let addon_len = data[1] as usize;
                                    let hdr_len = 2 + addon_len;
                                    if data.len() > hdr_len { &data[hdr_len..] } else { &[] }
                                } else {
                                    &[]
                                }
                            } else {
                                &data[..]
                            };
                            if !payload.is_empty() && client_write.write_all(payload).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
        return Ok(());
    }

    let (ws_stream, sent_early) = connect_vless_ws(&state, Some(&header)).await?;
    let (mut ws_write, mut ws_read) = ws_stream.split();

    if !sent_early {
        ws_write
            .send(Message::Binary(header))
            .await
            .map_err(|e| format!("Failed to send VLESS header: {}", e))?;
    }

    let mut first_resp = true;
    let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
    ping_interval.tick().await; // skip immediate first tick
    let mut awaiting_pong = false;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if awaiting_pong {
                    // Server/Cloudflare/NAT silently dropped this idle socket -> close cleanly so client reconnects immediately
                    let _ = ws_write.close().await;
                    break;
                }
                if ws_write.send(Message::Ping(vec![0x4E, 0x58])).await.is_err() {
                    break;
                }
                awaiting_pong = true;
            }
            res = client_read.read(&mut buf) => {
                match res {
                    Ok(0) => {
                        let _ = ws_write.close().await;
                        break;
                    }
                    Ok(n) => {
                        if ws_write.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            msg = ws_read.next() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        awaiting_pong = false;
                        let slice = if first_resp {
                            first_resp = false;
                            if data.len() >= 2 {
                                let addons_len = data[1] as usize;
                                let offset = 2 + addons_len;
                                if offset <= data.len() { &data[offset..] } else { &[] }
                            } else {
                                &[]
                            }
                        } else {
                            &data[..]
                        };
                        if !slice.is_empty() && client_write.write_all(slice).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        awaiting_pong = false;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        awaiting_pong = false;
                        let _ = ws_write.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

async fn handle_http_client(mut client: TcpStream, state: Arc<SharedState>) {
    let _ = client.set_nodelay(true);
    let mut buf = vec![0u8; 8192];
    let n = match client.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };

    let req_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = match req_str.lines().next() {
        Some(l) => l,
        None => return,
    };
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }

    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match target.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
            None => (target.to_string(), 443),
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
            let lp = client.peer_addr().ok().map(|a| a.port());
    if let Err(e) = relay_vless_stream(state, client, host, port, Vec::new(), lp).await {
            eprintln!("[WARN] HTTP CONNECT relay error: {}", e);
        }
    } else {
        let stripped = target.strip_prefix("http://").unwrap_or(target);
        let (host_port, rest_path) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], &stripped[idx..]),
            None => (stripped, "/"),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
            None => (host_port.to_string(), 80),
        };

        let mut rebuilt = format!("{} {} {}\r\n", method, rest_path, parts[2]);
        if let Some(hdr_end) = req_str.find("\r\n") {
            rebuilt.push_str(&req_str[hdr_end + 2..]);
        }

        let lp = client.peer_addr().ok().map(|a| a.port());
        if let Err(e) = relay_vless_stream(state, client, host, port, rebuilt.into_bytes(), lp).await {
            eprintln!("[WARN] HTTP relay error: {}", e);
        }
    }
}

async fn handle_socks5_client(mut client: TcpStream, state: Arc<SharedState>) {
    let _ = client.set_nodelay(true);
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
        return;
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
        return;
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut domain = vec![0u8; len[0] as usize];
            if client.read_exact(&mut domain).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            Ipv6Addr::from(ip).to_string()
        }
        _ => return,
    };

    let mut port_bytes = [0u8; 2];
    if client.read_exact(&mut port_bytes).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_bytes);

    let reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    if client.write_all(&reply).await.is_err() {
        return;
    }

        let lp = client.peer_addr().ok().map(|a| a.port());
    if let Err(e) = relay_vless_stream(state, client, host, port, Vec::new(), lp).await {
        eprintln!("[WARN] SOCKS5 relay error: {}", e);
    }
}

/// Detect the current physical default gateway IP on Windows (excluding TUN gateways)
/// Uses native `route print 0.0.0.0` (<5ms, zero PowerShell overhead) so it can be polled every 3s.
fn get_default_gateway() -> Option<String> {
    let out = Command::new("route")
        .args(["print", "0.0.0.0"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut best: Option<(u32, String)> = None;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Format: NetworkDestination  Netmask  Gateway  Interface  Metric
        if cols.len() >= 5 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            let gw = cols[2];
            if gw == "On-link" || gw == "0.0.0.0" || gw == "198.18.0.2" || gw == "172.19.0.2" {
                continue;
            }
            if gw.parse::<std::net::Ipv4Addr>().is_err() {
                continue;
            }
            let metric: u32 = cols[4].parse().unwrap_or(9999);
            if best.as_ref().map(|(m, _)| metric < *m).unwrap_or(true) {
                best = Some((metric, gw.to_string()));
            }
        }
    }
    best.map(|(_, gw)| gw)
}

fn get_tun_if_index() -> Option<String> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!("(Get-NetAdapter -Name '{}' -ErrorAction SilentlyContinue).ifIndex", TUN_NAME),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let idx = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if idx.is_empty() { None } else { Some(idx) }
}

fn configure_tun_interface(server_ip: &str) {
    // 0. Clean up any legacy 172.19.0.2 or stale 198.18.0.2 routes first
    for gw in ["172.19.0.2", "198.18.0.2"] {
        let _ = Command::new("route")
            .args(["delete", "0.0.0.0", "mask", "128.0.0.0", gw])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("route")
            .args(["delete", "128.0.0.0", "mask", "128.0.0.0", gw])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    // 1. Bypass server IP & private LAN/Hotspot ranges via physical gateway
    // Always delete any stale server_ip route first so switching Wi-Fi <-> USB Tethering never loops!
    let _ = Command::new("route")
        .args(["delete", server_ip])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Some(gw) = get_default_gateway() {
        let _ = Command::new("route")
            .args(["add", server_ip, "mask", "255.255.255.255", &gw, "metric", "1"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        for (net, mask) in [
            ("192.168.0.0", "255.255.0.0"),
            ("172.16.0.0", "255.240.0.0"),
            ("10.0.0.0", "255.0.0.0"),
        ] {
            let _ = Command::new("route")
                .args(["delete", net, "mask", mask])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            let _ = Command::new("route")
                .args(["add", net, "mask", mask, &gw, "metric", "2"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    // 2. Assign RFC 2544 IP 198.18.0.1/30 (zero overlap with 172.16/12!) & DNS 1.1.1.1 to NejmaX-TUN
    let _ = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "address",
            &format!("name={}", TUN_NAME),
            "static",
            "198.18.0.1",
            "255.255.255.252",
            "198.18.0.2",
            "gwmetric=1",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let _ = Command::new("netsh")
        .args([
            "interface",
            "ip",
            "set",
            "dns",
            &format!("name={}", TUN_NAME),
            "static",
            "1.1.1.1",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let _ = Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "subinterface",
            TUN_NAME,
            "mtu=1400",
            "store=active",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    // Give Windows a brief moment to bind 198.18.0.1 before attaching explicit IF routes
    std::thread::sleep(Duration::from_millis(350));

    // 3. Route all traffic (0.0.0.0/1 + 128.0.0.0/1) explicitly on NejmaX-TUN's Interface Index!
    if let Some(if_idx) = get_tun_if_index() {
        let _ = Command::new("route")
            .args(["add", "0.0.0.0", "mask", "128.0.0.0", "198.18.0.2", "metric", "5", "IF", &if_idx])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("route")
            .args(["add", "128.0.0.0", "mask", "128.0.0.0", "198.18.0.2", "metric", "5", "IF", &if_idx])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

fn cleanup_tun_routes(server_ip: &str) {
    for gw in ["198.18.0.2", "172.19.0.2"] {
        let _ = Command::new("route")
            .args(["delete", "0.0.0.0", "mask", "128.0.0.0", gw])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("route")
            .args(["delete", "128.0.0.0", "mask", "128.0.0.0", gw])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    let _ = Command::new("route")
        .args(["delete", server_ip])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    for (net, mask) in [
        ("192.168.0.0", "255.255.0.0"),
        ("172.16.0.0", "255.240.0.0"),
        ("10.0.0.0", "255.0.0.0"),
    ] {
        let _ = Command::new("route")
            .args(["delete", net, "mask", mask])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

async fn start_tun_mode(state: Arc<SharedState>) -> Result<(), String> {
    let dll_path = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("wintun.dll")))
        .filter(|p| p.exists())
        .unwrap_or_else(|| std::path::PathBuf::from("wintun.dll"));

    let wintun = unsafe { wintun::load_from_path(&dll_path) }
        .map_err(|e| format!("Failed to load wintun.dll ({:?}): {}", dll_path, e))?;

    let adapter = wintun::Adapter::create(&wintun, TUN_NAME, "NejmaX", None)
        .map_err(|e| format!("Failed to create Wintun adapter (need Admin/Service): {}", e))?;

    let session = Arc::new(
        adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .map_err(|e| format!("Failed to start Wintun session: {}", e))?,
    );

    configure_tun_interface(&state.cfg.server);
    println!("[INFO] Wintun adapter '{}' active (198.18.0.1/30)", TUN_NAME);

    // Network-Change & Sleep/Wake Route Auto-Recovery:
    // Polls the physical default gateway every 3s (via fast native `route print`).
    // - If Windows wakes from Sleep/Modern Standby, restores all TUN routes.
    // - If the user switches networks (e.g. Wi-Fi <-> iPhone USB Tethering <-> Ethernet),
    //   immediately updates the server bypass route to the new gateway to prevent routing loops (os error 10048).
    let wake_server_ip = state.cfg.server.clone();
    tokio::spawn(async move {
        let mut last_wall = std::time::SystemTime::now();
        let mut last_gw = tokio::task::spawn_blocking(get_default_gateway)
            .await
            .ok()
            .flatten();
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let now_wall = std::time::SystemTime::now();
            if let Ok(delta) = now_wall.duration_since(last_wall) {
                if delta.as_secs() > 20 {
                    println!(
                        "[INFO] System wake detected ({}s elapsed) — restoring TUN routes...",
                        delta.as_secs()
                    );
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let srv = wake_server_ip.clone();
                    let _ = tokio::task::spawn_blocking(move || configure_tun_interface(&srv)).await;
                    last_gw = tokio::task::spawn_blocking(get_default_gateway)
                        .await
                        .ok()
                        .flatten();
                    last_wall = std::time::SystemTime::now();
                    continue;
                }
            }
            last_wall = now_wall;

            let current_gw = tokio::task::spawn_blocking(get_default_gateway)
                .await
                .ok()
                .flatten();
            if let Some(ref gw) = current_gw {
                if last_gw.as_deref() != Some(gw.as_str()) {
                    println!(
                        "[INFO] Network change detected (gateway {:?} -> {}) — updating TUN bypass routes...",
                        last_gw, gw
                    );
                    let srv = wake_server_ip.clone();
                    let _ = tokio::task::spawn_blocking(move || configure_tun_interface(&srv)).await;
                    last_gw = current_gw;
                }
            }
        }
    });

    // Supervisor loop: if smoltcp-0.12.0 ever panics (e.g. TCP seq number underflow),
    // automatically restart the userspace TCP/IP stack in <50ms on the same Wintun session!
    let sup_state = state.clone();
    let sup_session = session.clone();
    tokio::spawn(async move {
        loop {
            match start_netstack_instance(sup_state.clone(), sup_session.clone()) {
                Ok(runner_handle) => {
                    let _ = runner_handle.await;
                    eprintln!("[WARN] TUN stack panicked or exited — restarting automatically in 50ms...");
                }
                Err(e) => {
                    eprintln!("[ERROR] Failed to start TUN stack: {}", e);
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    // Keep adapter alive forever
    std::mem::forget(adapter);
    Ok(())
}

fn start_netstack_instance(
    state: Arc<SharedState>,
    session: Arc<wintun::Session>,
) -> Result<tokio::task::JoinHandle<()>, String> {
    let (stack, runner, udp_socket, tcp_listener) = netstack_smoltcp::StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(1400)
        .tcp_recv_buffer_size(512 * 1024)
        .tcp_send_buffer_size(512 * 1024)
        .stack_buffer_size(4096)
        .tcp_buffer_size(4096)
        .udp_buffer_size(2048)
        .build()
        .map_err(|e| format!("Failed to build netstack-smoltcp: {}", e))?;

    let runner_handle = tokio::spawn(async move {
        if let Some(r) = runner {
            let _ = r.await;
        }
    });

    let (mut stack_sink, mut stack_stream) = stack.split();

    // Wintun -> netstack (ignore malformed non-IP packets; never exit loop unless channel closes)
    let rx_session = session.clone();
    tokio::task::spawn_blocking(move || {
        let rt = tokio::runtime::Handle::current();
        while let Ok(pkt) = rx_session.receive_blocking() {
            let bytes = pkt.bytes().to_vec();
            if let Err(e) = rt.block_on(stack_sink.send(bytes)) {
                if e.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
            }
        }
    });

    // netstack -> Wintun
    let tx_session = session.clone();
    tokio::spawn(async move {
        while let Some(Ok(pkt)) = stack_stream.next().await {
            if let Ok(mut w_pkt) = tx_session.allocate_send_packet(pkt.len() as u16) {
                w_pkt.bytes_mut().copy_from_slice(&pkt);
                tx_session.send_packet(w_pkt);
            }
        }
    });

    // Handle UDP (DNS with 5-min local RAM cache + Online Games with 60s VLESS-UDP Session Reuse)
    if let Some(udp) = udp_socket {
        let (mut udp_read, udp_write) = udp.split();
        let udp_write = Arc::new(tokio::sync::Mutex::new(udp_write));
        let sessions: Arc<tokio::sync::Mutex<HashMap<(SocketAddr, SocketAddr), tokio::sync::mpsc::Sender<Vec<u8>>>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let dns_cache: Arc<tokio::sync::Mutex<HashMap<Vec<u8>, (Vec<u8>, std::time::Instant)>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let udp_state = state.clone();

        tokio::spawn(async move {
            while let Some((mut data, local_addr, remote_addr)) = udp_read.next().await {
                // Drop QUIC (UDP:443) so Chrome/YouTube instantly falls back to fast HTTP/2 over TCP
                if remote_addr.port() == 443 {
                    continue;
                }

                // Fast-path Local DNS Cache (port 53, 5-min TTL -> <1ms response!)
                let dns_key = if remote_addr.port() == 53 && data.len() >= 12 {
                    let key = data[2..].to_vec();
                    let cached = {
                        let guard = dns_cache.lock().await;
                        guard.get(&key).and_then(|(resp, ts)| {
                            if ts.elapsed() < Duration::from_secs(300) {
                                Some(resp.clone())
                            } else {
                                None
                            }
                        })
                    };
                    if let Some(mut resp) = cached {
                        resp[0] = data[0];
                        resp[1] = data[1];
                        let mut guard = udp_write.lock().await;
                        let _ = guard.send((resp, remote_addr, local_addr)).await;
                        continue;
                    }
                    Some(key)
                } else {
                    None
                };

                let key = (local_addr, remote_addr);
                let existing_tx = {
                    let guard = sessions.lock().await;
                    guard.get(&key).cloned()
                };

                if let Some(tx) = existing_tx {
                    match tx.try_send(data) {
                        Ok(()) => continue,
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(d))
                        | Err(tokio::sync::mpsc::error::TrySendError::Full(d)) => {
                            data = d;
                        }
                    }
                }

                // Create a new persistent VLESS-UDP session for this (local_addr, remote_addr) flow
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                let _ = tx.try_send(data);
                {
                    let mut guard = sessions.lock().await;
                    guard.insert(key, tx);
                }

                let s = udp_state.clone();
                let w = udp_write.clone();
                let sessions_ref = sessions.clone();
                let dns_cache_ref = dns_cache.clone();

                tokio::spawn(async move {
                    if s.cfg.is_reality() {
                        let remote_ep = format!("{}:{}", s.cfg.server, s.cfg.port);
                        if let Ok(Ok(tcp)) = tokio::time::timeout(
                            Duration::from_secs(10),
                            TcpStream::connect(&remote_ep),
                        )
                        .await
                        {
                            let _ = tcp.set_nodelay(true);
                            let sni = if !s.cfg.sni.is_empty() {
                                s.cfg.sni.as_str()
                            } else {
                                "www.instagram.com"
                            };
                            if let Ok(Ok(mut rstream)) = tokio::time::timeout(
                                Duration::from_secs(10),
                                reality::RealityStream::connect(tcp, sni, &s.cfg.pbk, &s.cfg.sid),
                            )
                            .await
                            {
                                let mut first_send = true;
                                let mut first_resp = true;
                                let mut rbuf: Vec<u8> = Vec::new();

                                loop {
                                    tokio::select! {
                                        maybe_pkt = tokio::time::timeout(Duration::from_secs(60), rx.recv()) => {
                                            match maybe_pkt {
                                                Ok(Some(pkt)) => {
                                                    let mut framed = Vec::with_capacity(2 + pkt.len());
                                                    framed.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                                                    framed.extend_from_slice(&pkt);

                                                    let out_msg = if first_send {
                                                        first_send = false;
                                                        build_vless_header(
                                                            &s.uuid_bytes,
                                                            0x02,
                                                            &remote_addr.ip().to_string(),
                                                            remote_addr.port(),
                                                            &framed,
                                                        )
                                                    } else {
                                                        framed
                                                    };

                                                    if rstream.write_app_data(&out_msg).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                        res = rstream.read_app_data() => {
                                            match res {
                                                Ok(Some(chunk)) => {
                                                    if chunk.is_empty() { continue; }
                                                    rbuf.extend_from_slice(&chunk);
                                                    if first_resp {
                                                        if rbuf.len() < 2 { continue; }
                                                        let hdr_len = 2 + (rbuf[1] as usize);
                                                        if rbuf.len() < hdr_len { continue; }
                                                        rbuf.drain(..hdr_len);
                                                        first_resp = false;
                                                    }
                                                    while rbuf.len() >= 2 {
                                                        let ulen = u16::from_be_bytes([rbuf[0], rbuf[1]]) as usize;
                                                        if rbuf.len() < 2 + ulen { break; }
                                                        rbuf.drain(..2);
                                                        let payload: Vec<u8> = rbuf.drain(..ulen).collect();
                                                        if let Some(ref dkey) = dns_key {
                                                            if payload.len() >= 12 {
                                                                let mut cguard = dns_cache_ref.lock().await;
                                                                if cguard.len() >= 1000 {
                                                                    cguard.clear();
                                                                }
                                                                cguard.insert(dkey.clone(), (payload.clone(), std::time::Instant::now()));
                                                            }
                                                        }
                                                        let mut guard = w.lock().await;
                                                        let _ = guard.send((payload, remote_addr, local_addr)).await;
                                                    }
                                                }
                                                Ok(None) | Err(_) => break,
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Ok((ws, _)) = connect_vless_ws(&s, None).await {
                        let (mut ws_w, mut ws_r) = ws.split();
                        let mut first_send = true;
                        let mut first_resp = true;
                        let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
                        ping_interval.tick().await;

                        loop {
                            tokio::select! {
                                _ = ping_interval.tick() => {
                                    if ws_w.send(Message::Ping(vec![0x4E, 0x58])).await.is_err() {
                                        break;
                                    }
                                }
                                maybe_pkt = tokio::time::timeout(Duration::from_secs(60), rx.recv()) => {
                                    match maybe_pkt {
                                        Ok(Some(pkt)) => {
                                            let mut framed = Vec::with_capacity(2 + pkt.len());
                                            framed.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                                            framed.extend_from_slice(&pkt);

                                            let out_msg = if first_send {
                                                first_send = false;
                                                build_vless_header(
                                                    &s.uuid_bytes,
                                                    0x02,
                                                    &remote_addr.ip().to_string(),
                                                    remote_addr.port(),
                                                    &framed,
                                                )
                                            } else {
                                                framed
                                            };

                                            if ws_w.send(Message::Binary(out_msg)).await.is_err() {
                                                break;
                                            }
                                        }
                                        _ => break, // Channel closed or 60s idle timeout
                                    }
                                }
                                msg = ws_r.next() => {
                                    match msg {
                                        Some(Ok(Message::Binary(resp))) => {
                                            let mut off = 0usize;
                                            if first_resp {
                                                first_resp = false;
                                                if resp.len() < 2 { continue; }
                                                off = 2 + (resp[1] as usize);
                                            }
                                            while off + 2 <= resp.len() {
                                                let ulen = u16::from_be_bytes([resp[off], resp[off + 1]]) as usize;
                                                off += 2;
                                                if off + ulen <= resp.len() {
                                                    let payload = resp[off..off + ulen].to_vec();
                                                    off += ulen;
                                                    if let Some(ref dkey) = dns_key {
                                                        if payload.len() >= 12 {
                                                            let mut cguard = dns_cache_ref.lock().await;
                                                            if cguard.len() >= 1000 {
                                                                cguard.clear();
                                                            }
                                                            cguard.insert(dkey.clone(), (payload.clone(), std::time::Instant::now()));
                                                        }
                                                    }
                                                    let mut guard = w.lock().await;
                                                    let _ = guard.send((payload, remote_addr, local_addr)).await;
                                                } else {
                                                    break;
                                                }
                                            }
                                        }
                                        Some(Ok(Message::Ping(p))) => {
                                            let _ = ws_w.send(Message::Pong(p)).await;
                                        }
                                        Some(Ok(Message::Close(_))) | None => break,
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    let mut guard = sessions_ref.lock().await;
                    guard.remove(&key);
                });
            }
        });
    }

    // Handle TCP via VLESS TCP
    if let Some(mut listener) = tcp_listener {
        let tcp_state = state.clone();
        tokio::spawn(async move {
            while let Some((stream, local_addr, remote_addr)) = listener.next().await {
                let s = tcp_state.clone();
                tokio::spawn(async move {
                    let _ = relay_vless_stream(
                        s,
                        stream,
                        remote_addr.ip().to_string(),
                        remote_addr.port(),
                        Vec::new(),
                        Some(local_addr.port()),
                    )
                    .await;
                });
            }
        });
    }

    Ok(runner_handle)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let cfg_path = args
        .windows(2)
        .find(|w| w[0] == "-c" || w[0] == "--config")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| {
            eprintln!("Usage: nejmax-core run -c <config.json>");
            std::process::exit(1);
        });

    let raw = fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
        eprintln!("[ERROR] Failed to read {}: {}", cfg_path, e);
        std::process::exit(1);
    });

    let mut cfg: CoreConfig = serde_json::from_str(&raw).unwrap_or_else(|e| {
        eprintln!("[ERROR] Invalid JSON config: {}", e);
        std::process::exit(1);
    });

    // Resolve domain server to IPv4 once so Windows `route add` & TUN bypass never fail
    if cfg.server.parse::<Ipv4Addr>().is_err() {
        use std::net::ToSocketAddrs;
        if cfg.sni.is_empty() {
            cfg.sni = cfg.server.clone();
        }
        if cfg.host.is_empty() {
            cfg.host = cfg.server.clone();
        }
        if let Ok(addrs) = (cfg.server.as_str(), cfg.port).to_socket_addrs() {
            if let Some(v4) = addrs.filter_map(|a| match a.ip() { IpAddr::V4(ip) => Some(ip), _ => None }).next() {
                println!("[INFO] Resolved server {} -> {}", cfg.server, v4);
                cfg.server = v4.to_string();
            }
        }
    }

    let uuid_bytes = parse_uuid(&cfg.uuid).unwrap_or_else(|e| {
        eprintln!("[ERROR] {}", e);
        std::process::exit(1);
    });

    let state = Arc::new(SharedState {
        cfg: cfg.clone(),
        uuid_bytes,
        tls_config: build_tls_config(),
        ws_pool: Arc::new(tokio::sync::Mutex::new(VecDeque::with_capacity(WS_POOL_SIZE))),
        pool_notify: Arc::new(tokio::sync::Notify::new()),
    });

    if cfg.tun {
        if let Err(e) = start_tun_mode(state.clone()).await {
            eprintln!("[ERROR] TUN mode failed: {}", e);
            std::process::exit(1);
        }
    }

    // Background WebSocket Pre-Warming Pool (only for WS-TLS mode; Reality dials directly)
    if !cfg.is_reality() {
        let pool_state = state.clone();
        tokio::spawn(async move {
            loop {
                // Evict expired connections and check how many we need
                let needed = {
                    let mut pool = pool_state.ws_pool.lock().await;
                    pool.retain(|item| item.created_at.elapsed().as_secs() < WS_POOL_MAX_AGE_SECS);
                    WS_POOL_SIZE.saturating_sub(pool.len())
                };

                if needed > 0 {
                    let mut had_error = false;
                    for _ in 0..needed {
                        match dial_vless_ws(&pool_state, None).await {
                            Ok((ws, _)) => {
                                let mut pool = pool_state.ws_pool.lock().await;
                                if pool.len() < WS_POOL_SIZE {
                                    pool.push_back(PooledWs {
                                        stream: ws,
                                        created_at: Instant::now(),
                                    });
                                }
                            }
                            Err(_) => {
                                had_error = true;
                                break;
                            }
                        }
                    }
                    if had_error {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                }

                tokio::select! {
                    _ = pool_state.pool_notify.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        });
    }

    let http_addr = format!("127.0.0.1:{}", cfg.http_port);
    let socks_addr = format!("127.0.0.1:{}", cfg.socks_port);

    let http_listener = TcpListener::bind(&http_addr).await.unwrap_or_else(|e| {
        eprintln!("[ERROR] Failed to bind HTTP {}: {}", http_addr, e);
        std::process::exit(1);
    });
    let socks_listener = TcpListener::bind(&socks_addr).await.unwrap_or_else(|e| {
        eprintln!("[ERROR] Failed to bind SOCKS5 {}: {}", socks_addr, e);
        std::process::exit(1);
    });

    println!(
        "[INFO] nejmax-core started | TUN={} | HTTP={} | SOCKS5={} | Server={}:{} | SNI={}",
        cfg.tun, http_addr, socks_addr, cfg.server, cfg.port, cfg.sni
    );

    let http_state = state.clone();
    tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = http_listener.accept().await {
                let s = http_state.clone();
                tokio::spawn(handle_http_client(stream, s));
            }
        }
    });

    let server_ip_for_cleanup = cfg.server.clone();
    let is_tun = cfg.tun;
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            if is_tun {
                cleanup_tun_routes(&server_ip_for_cleanup);
            }
            std::process::exit(0);
        }
    });

    loop {
        if let Ok((stream, _)) = socks_listener.accept().await {
            let s = state.clone();
            tokio::spawn(handle_socks5_client(stream, s));
        }
    }
}
