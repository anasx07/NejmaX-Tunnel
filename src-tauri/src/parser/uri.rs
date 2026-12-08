use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::Deserialize;
use std::collections::HashMap;
use url::Url;

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct VmessJson {
    v: Option<serde_json::Value>,
    ps: Option<String>,
    add: Option<String>,
    port: Option<serde_json::Value>,
    id: Option<String>,
    aid: Option<serde_json::Value>,
    net: Option<String>,
    #[serde(rename = "type")]
    type_field: Option<String>,
    host: Option<String>,
    path: Option<String>,
    tls: Option<String>,
    sni: Option<String>,
    alpn: Option<String>,
    fp: Option<String>,
}

pub fn parse_uri(input: &str) -> Result<UnifiedConfig, String> {
    let raw = input.trim();
    if raw.starts_with("vless://") {
        parse_vless(raw)
    } else if raw.starts_with("vmess://") {
        parse_vmess(raw)
    } else if raw.starts_with("trojan://") {
        parse_trojan(raw)
    } else if raw.starts_with("ss://") {
        parse_shadowsocks(raw)
    } else {
        Err(format!("Unsupported URI scheme in: {}", raw))
    }
}

pub fn parse_vless(raw: &str) -> Result<UnifiedConfig, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid VLESS URL: {}", e))?;
    let uuid = url.username().to_string();
    if uuid.is_empty() {
        return Err("Missing UUID in VLESS URL".to_string());
    }
    let server = url
        .host_str()
        .ok_or_else(|| "Missing host in VLESS URL".to_string())?
        .to_string();
    let port = url.port().unwrap_or(443);
    let name = url
        .fragment()
        .map(|f| urlencoding_decode(f))
        .unwrap_or_else(|| format!("{}:{}", server, port));

    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();

    let security_str = query.get("security").map(|s| s.as_str()).unwrap_or("none");
    let security = match security_str.to_lowercase().as_str() {
        "tls" => SecurityType::Tls,
        "reality" => SecurityType::Reality,
        _ => SecurityType::None,
    };

    let net_type = query.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    let transport = match net_type.to_lowercase().as_str() {
        "ws" | "websocket" => TransportType::Ws,
        "grpc" => TransportType::Grpc,
        "httpupgrade" => TransportType::HttpUpgrade,
        _ => TransportType::Tcp,
    };

    let sni = query.get("sni").cloned();
    let alpn: Vec<String> = query
        .get("alpn")
        .map(|a| a.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();
    let fingerprint = query.get("fp").cloned();
    let path = query.get("path").cloned();
    let host = query.get("host").cloned();
    let grpc_service_name = query.get("serviceName").cloned();

    let reality_public_key = query.get("pbk").cloned();
    let reality_short_id = query.get("sid").cloned();
    let reality_spider_x = query.get("spx").cloned();

    let allow_insecure = query
        .get("allowInsecure")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);

    let mut headers = HashMap::new();
    if let Some(ref h) = host {
        headers.insert("Host".to_string(), h.clone());
    }

    Ok(UnifiedConfig {
        id: uuid.clone(),
        name,
        protocol: Protocol::Vless,
        server,
        port,
        uuid: Some(uuid),
        password: None,
        username: None,
        cipher: None,
        security,
        sni,
        alpn,
        fingerprint,
        allow_insecure,
        reality_public_key,
        reality_short_id,
        reality_spider_x,
        transport,
        path,
        host,
        grpc_service_name,
        headers,
        raw_source: Some(raw.to_string()),
        ..Default::default()
    })
}

pub fn parse_vmess(raw: &str) -> Result<UnifiedConfig, String> {
    let payload = raw.strip_prefix("vmess://").unwrap_or(raw);
    let (encoded_json, fragment) = match payload.find('#') {
        Some(pos) => (&payload[..pos], Some(&payload[pos + 1..])),
        None => (payload, None),
    };

    let json_bytes = base64_decode_safe(encoded_json)?;
    let vmess: VmessJson = serde_json::from_slice(&json_bytes)
        .map_err(|e| format!("Invalid VMess JSON payload: {}", e))?;

    let server = vmess.add.unwrap_or_default();
    let port: u16 = match vmess.port {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(443) as u16,
        Some(serde_json::Value::String(s)) => s.parse().unwrap_or(443),
        _ => 443,
    };
    let uuid = vmess.id.unwrap_or_default();

    let name = fragment
        .map(|f| urlencoding_decode(f))
        .or(vmess.ps)
        .unwrap_or_else(|| format!("{}:{}", server, port));

    let security = match vmess.tls.as_deref().unwrap_or("none").to_lowercase().as_str() {
        "tls" => SecurityType::Tls,
        "reality" => SecurityType::Reality,
        _ => SecurityType::None,
    };

    let transport = match vmess.net.as_deref().unwrap_or("tcp").to_lowercase().as_str() {
        "ws" | "websocket" => TransportType::Ws,
        "grpc" => TransportType::Grpc,
        "httpupgrade" => TransportType::HttpUpgrade,
        _ => TransportType::Tcp,
    };

    let alpn: Vec<String> = vmess
        .alpn
        .map(|a| a.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    let mut headers = HashMap::new();
    if let Some(ref h) = vmess.host {
        headers.insert("Host".to_string(), h.clone());
    }

    Ok(UnifiedConfig {
        id: uuid.clone(),
        name,
        protocol: Protocol::Vmess,
        server,
        port,
        uuid: Some(uuid),
        password: None,
        username: None,
        cipher: Some("auto".to_string()),
        security,
        sni: vmess.sni.or_else(|| vmess.host.clone()),
        alpn,
        fingerprint: vmess.fp,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
        reality_spider_x: None,
        transport,
        path: vmess.path,
        host: vmess.host,
        grpc_service_name: None,
        headers,
        raw_source: Some(raw.to_string()),
        ..Default::default()
    })
}

pub fn parse_trojan(raw: &str) -> Result<UnifiedConfig, String> {
    let url = Url::parse(raw).map_err(|e| format!("Invalid Trojan URL: {}", e))?;
    let password = url.username().to_string();
    if password.is_empty() {
        return Err("Missing password in Trojan URL".to_string());
    }
    let server = url
        .host_str()
        .ok_or_else(|| "Missing host in Trojan URL".to_string())?
        .to_string();
    let port = url.port().unwrap_or(443);
    let name = url
        .fragment()
        .map(|f| urlencoding_decode(f))
        .unwrap_or_else(|| format!("{}:{}", server, port));

    let query: HashMap<String, String> = url.query_pairs().into_owned().collect();

    let security = match query.get("security").map(|s| s.as_str()).unwrap_or("tls") {
        "none" => SecurityType::None,
        _ => SecurityType::Tls,
    };

    let net_type = query.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    let transport = match net_type.to_lowercase().as_str() {
        "ws" | "websocket" => TransportType::Ws,
        "grpc" => TransportType::Grpc,
        _ => TransportType::Tcp,
    };

    let sni = query.get("sni").cloned().or_else(|| Some(server.clone()));
    let alpn: Vec<String> = query
        .get("alpn")
        .map(|a| a.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();
    let allow_insecure = query
        .get("allowInsecure")
        .map(|v| v == "1" || v == "true")
        .unwrap_or(false);

    let mut headers = HashMap::new();
    if let Some(h) = query.get("host") {
        headers.insert("Host".to_string(), h.clone());
    }

    Ok(UnifiedConfig {
        id: password.clone(),
        name,
        protocol: Protocol::Trojan,
        server,
        port,
        uuid: None,
        password: Some(password),
        username: None,
        cipher: None,
        security,
        sni,
        alpn,
        fingerprint: query.get("fp").cloned(),
        allow_insecure,
        reality_public_key: None,
        reality_short_id: None,
        reality_spider_x: None,
        transport,
        path: query.get("path").cloned(),
        host: query.get("host").cloned(),
        grpc_service_name: query.get("serviceName").cloned(),
        headers,
        raw_source: Some(raw.to_string()),
        ..Default::default()
    })
}

pub fn parse_shadowsocks(raw: &str) -> Result<UnifiedConfig, String> {
    let payload = raw.strip_prefix("ss://").unwrap_or(raw);
    let (body, fragment) = match payload.find('#') {
        Some(pos) => (&payload[..pos], Some(&payload[pos + 1..])),
        None => (payload, None),
    };

    let (cipher, password, server, port) = if body.contains('@') {
        // SIP002: ss://userinfo@host:port
        let mut parts = body.splitn(2, '@');
        let userinfo = parts.next().unwrap();
        let hostport = parts.next().unwrap();

        let decoded_userinfo = if let Ok(dec) = base64_decode_safe(userinfo) {
            String::from_utf8(dec).unwrap_or_else(|_| userinfo.to_string())
        } else {
            userinfo.to_string()
        };

        let mut userinfo_parts = decoded_userinfo.splitn(2, ':');
        let c = userinfo_parts.next().unwrap_or("aes-256-gcm").to_string();
        let p = userinfo_parts.next().unwrap_or("").to_string();

        let (s, prt) = parse_host_port(hostport)?;
        (c, p, s, prt)
    } else {
        // Legacy: ss://base64(method:password@host:port)
        let dec = base64_decode_safe(body)?;
        let full = String::from_utf8(dec).map_err(|e| format!("Invalid SS string: {}", e))?;
        let mut parts = full.splitn(2, '@');
        let userinfo = parts
            .next()
            .ok_or_else(|| "Missing userinfo in SS URI".to_string())?;
        let hostport = parts
            .next()
            .ok_or_else(|| "Missing hostport in SS URI".to_string())?;

        let mut userinfo_parts = userinfo.splitn(2, ':');
        let c = userinfo_parts.next().unwrap_or("aes-256-gcm").to_string();
        let p = userinfo_parts.next().unwrap_or("").to_string();

        let (s, prt) = parse_host_port(hostport)?;
        (c, p, s, prt)
    };

    let name = fragment
        .map(|f| urlencoding_decode(f))
        .unwrap_or_else(|| format!("{}:{}", server, port));

    Ok(UnifiedConfig {
        id: format!("{}:{}", server, port),
        name,
        protocol: Protocol::Shadowsocks,
        server,
        port,
        uuid: None,
        password: Some(password),
        username: None,
        cipher: Some(cipher),
        security: SecurityType::None,
        sni: None,
        alpn: Vec::new(),
        fingerprint: None,
        allow_insecure: false,
        reality_public_key: None,
        reality_short_id: None,
        reality_spider_x: None,
        transport: TransportType::Tcp,
        path: None,
        host: None,
        grpc_service_name: None,
        headers: HashMap::new(),
        raw_source: Some(raw.to_string()),
        ..Default::default()
    })
}

fn parse_host_port(s: &str) -> Result<(String, u16), String> {
    // Strip query parameters if any (SIP003 plugin params)
    let clean = match s.find('?') {
        Some(pos) => &s[..pos],
        None => s,
    };
    if let Some(pos) = clean.rfind(':') {
        let host = clean[..pos].trim_matches(|c| c == '[' || c == ']').to_string();
        let port: u16 = clean[pos + 1..]
            .parse()
            .map_err(|_| format!("Invalid port in: {}", clean))?;
        Ok((host, port))
    } else {
        Err(format!("Missing port in: {}", clean))
    }
}

pub fn base64_decode_safe(input: &str) -> Result<Vec<u8>, String> {
    let clean = input.trim().replace('-', "+").replace('_', "/");
    let pad = (4 - (clean.len() % 4)) % 4;
    let padded = format!("{}{}", clean, "=".repeat(pad));
    BASE64
        .decode(padded.as_bytes())
        .map_err(|e| format!("Base64 decode error: {}", e))
}

fn urlencoding_decode(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| if v.is_empty() { k.into_owned() } else { format!("{}={}", k, v) })
        .collect::<Vec<_>>()
        .join("")
}
