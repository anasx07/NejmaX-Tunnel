use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use super::uri::{base64_decode_safe, parse_uri};
use aes::{Aes192, Aes256};
use cfb_mode::Decryptor;
use cipher::{AsyncStreamCipher, KeyIvInit};
use rmpv::Value as RmpValue;
use std::collections::HashMap;

const KEY_256: &[u8; 32] = b"$B&E)H@McQfThWmZq4t7w!z%C*F-JaNd";
const KEY_192: &[u8; 24] = b"F)J@NcRfUjXn2r4u7x!A%D*G";
const IV: [u8; 16] = [
    0x23, 0x2e, 0x39, 0x18, 0x55, 0x23, 0x18, 0x4a, 0x57, 0x23, 0x58, 0x62, 0x42, 0x20, 0x0e, 0x05,
];

fn aes256_cfb_decrypt(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Vec<u8> {
    let mut buf = data.to_vec();
    let cipher = Decryptor::<Aes256>::new(key.into(), iv.into());
    cipher.decrypt(&mut buf);
    buf
}

fn aes192_cfb_decrypt(data: &[u8], key: &[u8; 24], iv: &[u8; 16]) -> Vec<u8> {
    let mut buf = data.to_vec();
    let cipher = Decryptor::<Aes192>::new(key.into(), iv.into());
    cipher.decrypt(&mut buf);
    buf
}

pub fn parse_darktunnel(input: &str) -> Result<UnifiedConfig, String> {
    let trimmed = input.trim();
    let raw_payload = if let Some(stripped) = trimmed.strip_prefix("darktunnel://") {
        stripped
    } else {
        trimmed
    };

    // The outer structure is base64 encoded JSON
    let outer_bytes = base64_decode_safe(raw_payload)
        .or_else(|_| Ok::<Vec<u8>, String>(trimmed.as_bytes().to_vec()))?;

    let outer: serde_json::Value = serde_json::from_slice(&outer_bytes)
        .map_err(|e| format!("Invalid DarkTunnel JSON outer container: {}", e))?;

    let enc_locked_str = outer
        .get("encryptedLockedConfig")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing encryptedLockedConfig in DarkTunnel JSON".to_string())?;

    let enc_locked_bytes = base64_decode_safe(enc_locked_str)?;

    // Decrypt outer config with AES-256-CFB
    let dec_outer_bytes = aes256_cfb_decrypt(&enc_locked_bytes, KEY_256, &IV);

    // Unpack MessagePack
    let mut cursor = std::io::Cursor::new(&dec_outer_bytes);
    let unpacked_outer = rmpv::decode::read_value(&mut cursor)
        .map_err(|e| format!("MsgPack unpack error on outer config: {}", e))?;

    let mut config_name = outer
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("DarkTunnel Profile")
        .to_string();

    // Check LockedAppConfig for remarks / messages
    if let Some(locked_app) = get_map_field(&unpacked_outer, "LockedAppConfig") {
        if let Some(msg) = get_map_field(locked_app, "Message").and_then(|v| v.as_str()) {
            if !msg.is_empty() {
                config_name = msg.chars().take(40).collect();
            }
        }
    }

    // Now look for EncryptedLockedConfig
    let enc_inner_val = get_map_field(&unpacked_outer, "EncryptedLockedConfig");
    let unpacked_inner = if let Some(RmpValue::Binary(inner_bytes)) = enc_inner_val {
        let dec_inner = aes192_cfb_decrypt(inner_bytes, KEY_192, &IV);
        let mut inner_cursor = std::io::Cursor::new(&dec_inner);
        rmpv::decode::read_value(&mut inner_cursor).ok()
    } else {
        None
    };

    let inner_ref = unpacked_inner.as_ref().unwrap_or(&unpacked_outer);

    // 1. Check for V2RayConfig
    if let Some(v2ray) = get_map_field(inner_ref, "V2RayConfig") {
        if let Some(enc_config_val) = get_map_field(v2ray, "EncryptedConfig") {
            let enc_bytes = match enc_config_val {
                RmpValue::Binary(b) => Some(b.clone()),
                RmpValue::String(s) => s.as_str().and_then(|st| hex::decode(st).ok()),
                _ => None,
            };

            if let Some(bytes) = enc_bytes {
                let dec = aes192_cfb_decrypt(&bytes, KEY_192, &IV);
                if let Ok(text) = String::from_utf8(dec) {
                    let text_clean = text.trim();
                    // Could be a URI or JSON
                    if text_clean.starts_with("vless://")
                        || text_clean.starts_with("vmess://")
                        || text_clean.starts_with("trojan://")
                        || text_clean.starts_with("ss://")
                    {
                        if let Ok(mut unified) = parse_uri(text_clean) {
                            unified.name = config_name;
                            attach_dark_inject(inner_ref, &mut unified);
                            return Ok(unified);
                        }
                    } else if text_clean.starts_with('{') {
                        // Could be an Xray / V2Ray JSON configuration
                        if let Ok(mut unified) = parse_v2ray_json(text_clean) {
                            unified.name = config_name;
                            attach_dark_inject(inner_ref, &mut unified);
                            return Ok(unified);
                        }
                    }
                }
            }
        }
    }

    // 2. Check for SshConfig
    if let Some(ssh) = get_map_field(inner_ref, "SshConfig") {
        let host = decrypt_string_field(ssh, "EncryptedHost").unwrap_or_default();
        let port_str = decrypt_string_field(ssh, "EncryptedPort").unwrap_or_else(|| "22".to_string());
        let port: u16 = port_str.parse().unwrap_or(22);
        let username = decrypt_string_field(ssh, "EncryptedUsername");
        let password = decrypt_string_field(ssh, "EncryptedPassword");

        let mut unified = UnifiedConfig {
            id: format!("dark-ssh-{}:{}", host, port),
            name: config_name,
            protocol: Protocol::Ssh,
            server: host,
            port,
            uuid: None,
            password,
            username,
            cipher: None,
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
            raw_source: Some(input.to_string()),
            ..Default::default()
        };
        attach_dark_inject(inner_ref, &mut unified);
        return Ok(unified);
    }

    Err("Could not extract runnable config from DarkTunnel envelope".to_string())
}

fn attach_dark_inject(inner: &RmpValue, unified: &mut UnifiedConfig) {
    if let Some(inject) = get_map_field(inner, "InjectConfig") {
        if let Some(payload) = decrypt_string_field(inject, "EncryptedPayload") {
            unified.payload = Some(payload);
        }
        if let Some(phost) = decrypt_string_field(inject, "EncryptedProxyHost") {
            unified.proxy_host = Some(phost);
        }
        if let Some(pport) = decrypt_string_field(inject, "EncryptedProxyPort") {
            if let Ok(p) = pport.parse::<u16>() {
                unified.proxy_port = Some(p);
            }
        }
        if let Some(sni) = decrypt_string_field(inject, "EncryptedServerNameIndication") {
            if !sni.is_empty() {
                unified.sni = Some(sni);
            }
        }
    }
}

fn decrypt_string_field(map_val: &RmpValue, field: &str) -> Option<String> {
    let f = get_map_field(map_val, field)?;
    let raw_bytes = match f {
        RmpValue::Binary(b) => b.clone(),
        RmpValue::String(s) => {
            let str_val = s.as_str()?;
            if let Ok(dec) = hex::decode(str_val) {
                dec
            } else {
                str_val.as_bytes().to_vec()
            }
        }
        _ => return None,
    };
    if raw_bytes.is_empty() {
        return None;
    }
    let decrypted = aes192_cfb_decrypt(&raw_bytes, KEY_192, &IV);
    String::from_utf8(decrypted).ok().map(|s| s.trim().to_string())
}

fn get_map_field<'a>(val: &'a RmpValue, key: &str) -> Option<&'a RmpValue> {
    if let RmpValue::Map(entries) = val {
        for (k, v) in entries {
            if let Some(k_str) = k.as_str() {
                if k_str == key {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn parse_v2ray_json(json_str: &str) -> Result<UnifiedConfig, String> {
    // Sanitize unquoted bare template placeholders like : $SOCKS5_LISTEN_PORT or : $MUX_ENABLED
    let re = regex::Regex::new(r":\s*(\$[A-Za-z0-9_]+)").map_err(|e| e.to_string())?;
    let sanitized = re.replace_all(json_str, r#": "$1""#);

    let root: serde_json::Value = serde_json::from_str(&sanitized)
        .map_err(|e| format!("Failed to parse V2Ray JSON: {}", e))?;

    let outbounds = root
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "No outbounds array in V2Ray JSON".to_string())?;

    for ob in outbounds {
        let protocol_str = ob.get("protocol").and_then(|p| p.as_str()).unwrap_or("");
        let settings = ob.get("settings");
        let stream_settings = ob.get("streamSettings");

        let protocol = match protocol_str {
            "vless" => Protocol::Vless,
            "vmess" => Protocol::Vmess,
            "trojan" => Protocol::Trojan,
            "shadowsocks" => Protocol::Shadowsocks,
            _ => continue,
        };

        let mut server = String::new();
        let mut port = 443;
        let mut uuid = None;
        let mut password = None;

        if let Some(vnext) = settings
            .and_then(|s| s.get("vnext"))
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
        {
            server = vnext
                .get("address")
                .and_then(|a| a.as_str())
                .unwrap_or("")
                .to_string();
            port = vnext.get("port").and_then(|p| p.as_u64()).unwrap_or(443) as u16;
            if let Some(user) = vnext
                .get("users")
                .and_then(|u| u.as_array())
                .and_then(|a| a.first())
            {
                uuid = user.get("id").and_then(|i| i.as_str()).map(|s| s.to_string());
            }
        } else if let Some(servers) = settings
            .and_then(|s| s.get("servers"))
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
        {
            server = servers
                .get("address")
                .and_then(|a| a.as_str())
                .unwrap_or("")
                .to_string();
            port = servers.get("port").and_then(|p| p.as_u64()).unwrap_or(443) as u16;
            password = servers
                .get("password")
                .and_then(|p| p.as_str())
                .map(|s| s.to_string());
        }

        let mut security = SecurityType::None;
        let mut sni = None;
        let mut transport = TransportType::Tcp;
        let mut path = None;
        let mut host = None;

        if let Some(stream) = stream_settings {
            let sec_str = stream.get("security").and_then(|s| s.as_str()).unwrap_or("");
            if sec_str == "tls" {
                security = SecurityType::Tls;
                if let Some(tls) = stream.get("tlsSettings") {
                    sni = tls.get("serverName").and_then(|s| s.as_str()).map(|s| s.to_string());
                }
            } else if sec_str == "reality" {
                security = SecurityType::Reality;
            }

            let net_str = stream.get("network").and_then(|n| n.as_str()).unwrap_or("tcp");
            if net_str == "ws" {
                transport = TransportType::Ws;
                if let Some(ws) = stream.get("wsSettings") {
                    path = ws.get("path").and_then(|p| p.as_str()).map(|s| s.to_string());
                    host = ws
                        .get("headers")
                        .and_then(|h| h.get("Host"))
                        .and_then(|h| h.as_str())
                        .map(|s| s.to_string());
                }
            } else if net_str == "grpc" {
                transport = TransportType::Grpc;
            }
        }

        let mut headers = HashMap::new();
        if let Some(ref h) = host {
            headers.insert("Host".to_string(), h.clone());
        }

        return Ok(UnifiedConfig {
            id: format!("{}:{}", server, port),
            name: format!("{}:{}", server, port),
            protocol,
            server,
            port,
            uuid,
            password,
            username: None,
            cipher: None,
            security,
            sni,
            alpn: Vec::new(),
            fingerprint: None,
            allow_insecure: false,
            reality_public_key: None,
            reality_short_id: None,
            reality_spider_x: None,
            transport,
            path,
            host,
            grpc_service_name: None,
            headers,
            raw_source: Some(json_str.to_string()),
            ..Default::default()
        });
    }

    Err("No compatible outbound in V2Ray JSON".to_string())
}
