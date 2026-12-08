use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use super::uri::{base64_decode_safe, parse_uri};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use pbkdf2::pbkdf2_hmac_array;
use sha2::Sha256;
use std::collections::HashMap;

pub fn parse_npv(input: &[u8], password: Option<&str>) -> Result<UnifiedConfig, String> {
    // 1. Check for NPVO1 (Open export)
    if let Ok(text) = std::str::from_utf8(input) {
        let trimmed = text.trim();
        if trimmed.starts_with("NPVO1") {
            return parse_npv_open(trimmed);
        }
        if trimmed.starts_with("NPVT1") || trimmed.starts_with("NPVTSUB1") {
            return parse_npv_sub_or_legacy(trimmed);
        }
        if trimmed.starts_with('{') && trimmed.contains("\"configs\"") {
            return parse_npv_open(trimmed);
        }
    }

    // 2. Check for binary NPVS container
    if input.len() >= 89 && &input[0..4] == b"NPVS" {
        return parse_npvs_binary(input, password.unwrap_or(""));
    }

    // 3. Fallback: check if base64-encoded NPVS or NPVO1
    if let Ok(text) = std::str::from_utf8(input) {
        if let Ok(decoded) = base64_decode_safe(text.trim()) {
            if decoded.len() >= 4 && &decoded[0..4] == b"NPVS" {
                return parse_npvs_binary(&decoded, password.unwrap_or(""));
            }
        }
    }

    Err("Unrecognized NapsternetV / NPV Tunnel configuration format".to_string())
}

fn parse_npv_open(text: &str) -> Result<UnifiedConfig, String> {
    let clean_json = text
        .strip_prefix("NPVO1\n")
        .or_else(|| text.strip_prefix("NPVO1"))
        .unwrap_or(text)
        .trim();

    let root: serde_json::Value =
        serde_json::from_str(clean_json).map_err(|e| format!("Invalid NPVO1 JSON: {}", e))?;

    let configs = root
        .get("configs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Missing configs array in NPVO1".to_string())?;

    for item in configs {
        if let Some(uri_str) = item.as_str() {
            if let Ok(unified) = parse_uri(uri_str) {
                return Ok(unified);
            }
        } else if let Some(map) = item.as_object() {
            if let Ok(unified) = parse_npv_object(map) {
                return Ok(unified);
            }
        }
    }

    Err("No valid configuration found inside NPVO1 container".to_string())
}

fn parse_npv_sub_or_legacy(text: &str) -> Result<UnifiedConfig, String> {
    let payload = text
        .strip_prefix("NPVTSUB1\n")
        .or_else(|| text.strip_prefix("NPVTSUB1"))
        .or_else(|| text.strip_prefix("NPVT1\n"))
        .or_else(|| text.strip_prefix("NPVT1"))
        .unwrap_or(text)
        .trim();

    // Often base64 encoded lines
    if let Ok(decoded_bytes) = base64_decode_safe(payload) {
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
            for line in decoded_str.lines() {
                let l = line.trim();
                if l.starts_with("vless://")
                    || l.starts_with("vmess://")
                    || l.starts_with("trojan://")
                    || l.starts_with("ss://")
                {
                    if let Ok(unified) = parse_uri(l) {
                        return Ok(unified);
                    }
                }
            }
        }
    }

    Err("Could not decode NPV subscription payload".to_string())
}

fn parse_npv_object(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<UnifiedConfig, String> {
    let name = map
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("NapsternetV Config")
        .to_string();

    // Check for V2Ray VPN config
    if let Some(v2ray) = map.get("v2ray_vpn_config") {
        let proto_str = v2ray
            .get("proto")
            .or_else(|| v2ray.get("protocol"))
            .and_then(|v| v.as_str())
            .unwrap_or("vless");

        let protocol = match proto_str.to_lowercase().as_str() {
            "vmess" => Protocol::Vmess,
            "trojan" => Protocol::Trojan,
            "shadowsocks" => Protocol::Shadowsocks,
            _ => Protocol::Vless,
        };

        let server = v2ray
            .get("server")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let port = v2ray.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
        let uuid = v2ray
            .get("user_id")
            .or_else(|| v2ray.get("uuid"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let password = v2ray
            .get("password")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let sec_str = v2ray
            .get("security")
            .or_else(|| v2ray.get("tls"))
            .and_then(|v| v.as_str())
            .unwrap_or("none");
        let security = match sec_str.to_lowercase().as_str() {
            "tls" => SecurityType::Tls,
            "reality" => SecurityType::Reality,
            _ => SecurityType::None,
        };

        let sni = v2ray
            .get("sni")
            .or_else(|| v2ray.get("server_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let net_str = v2ray
            .get("transport")
            .or_else(|| v2ray.get("network"))
            .and_then(|v| v.as_str())
            .unwrap_or("tcp");
        let transport = match net_str.to_lowercase().as_str() {
            "ws" | "websocket" => TransportType::Ws,
            "grpc" => TransportType::Grpc,
            _ => TransportType::Tcp,
        };

        let path = v2ray
            .get("ws_path")
            .or_else(|| v2ray.get("path"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let host = v2ray
            .get("ws_headers")
            .and_then(|h| h.get("Host"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let reality_public_key = v2ray
            .get("reality_public_key")
            .or_else(|| v2ray.get("pbk"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let reality_short_id = v2ray
            .get("reality_short_id")
            .or_else(|| v2ray.get("sid"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let mut headers = HashMap::new();
        if let Some(ref h) = host {
            headers.insert("Host".to_string(), h.clone());
        }

        return Ok(UnifiedConfig {
            id: format!("{}:{}", server, port),
            name,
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
            reality_public_key,
            reality_short_id,
            reality_spider_x: None,
            transport,
            path,
            host,
            grpc_service_name: None,
            headers,
            raw_source: None,
            ..Default::default()
        });
    }

    // Check for WireGuard VPN config
    if let Some(wg) = map.get("wireguard_vpn_config") {
        let endpoint = wg
            .get("endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("127.0.0.1:51820");
        let (server, port) = if let Some((h, p)) = endpoint.split_once(':') {
            (h.to_string(), p.parse().unwrap_or(51820))
        } else {
            (endpoint.to_string(), 51820)
        };

        let private_key = wg.get("private_key").and_then(|v| v.as_str()).map(|s| s.to_string());
        let peer_public_key = wg.get("public_key").and_then(|v| v.as_str()).map(|s| s.to_string());
        let address = wg
            .get("address")
            .and_then(|v| v.as_str())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
        let mtu = wg.get("mtu").and_then(|v| v.as_u64()).map(|m| m as u16);

        return Ok(UnifiedConfig {
            id: format!("npv-wg-{}:{}", server, port),
            name,
            protocol: Protocol::Wireguard,
            server,
            port,
            uuid: None,
            password: None,
            username: None,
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
            payload: None,
            proxy_host: None,
            proxy_port: None,
            stun_decoy_host: None,
            stun_decoy_port: None,
            decoy_domain: None,
            wg_private_key: private_key,
            wg_peer_public_key: peer_public_key,
            wg_preshared_key: None,
            wg_local_address: address,
            wg_dns: vec!["8.8.8.8".to_string()],
            wg_mtu: mtu,
            wg_reserved: None,
            raw_source: None,
        });
    }

    Err("No compatible VPN config block in NPV object".to_string())
}

fn parse_npvs_binary(data: &[u8], password: &str) -> Result<UnifiedConfig, String> {
    if data.len() < 89 || &data[0..4] != b"NPVS" {
        return Err("Invalid NPVS binary magic".to_string());
    }

    let hdr_len = u32::from_be_bytes(data[5..9].try_into().unwrap()) as usize;
    if 9 + hdr_len > data.len() {
        return Err("NPVS header length out of bounds".to_string());
    }

    let header_raw = &data[9..9 + hdr_len];
    let header_json: serde_json::Value =
        serde_json::from_slice(header_raw).map_err(|e| format!("Bad NPVS header JSON: {}", e))?;

    let off = 9 + hdr_len;
    if off + 16 > data.len() {
        return Err("NPVS truncated nonce/length".to_string());
    }

    let nonce = &data[off..off + 12];
    let body_len = u32::from_be_bytes(data[off + 12..off + 16].try_into().unwrap()) as usize;
    let body_start = off + 16;
    if body_start + body_len > data.len() {
        return Err("NPVS invalid body length".to_string());
    }

    let body_and_tag = &data[body_start..body_start + body_len];

    // Check passphrase unwrap
    if let Some(passphrase) = header_json.get("passphrase") {
        let iters = passphrase
            .get("iters")
            .and_then(|v| v.as_u64())
            .unwrap_or(10000) as u32;
        let salt_b64 = passphrase
            .get("salt")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing salt in passphrase wrap".to_string())?;
        let wrap_b64 = passphrase
            .get("wrap")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing wrap in passphrase wrap".to_string())?;

        let salt = base64_decode_safe(salt_b64)?;
        let wrap = base64_decode_safe(wrap_b64)?;

        if wrap.len() != 60 {
            return Err(format!("Passphrase wrap size {} != 60", wrap.len()));
        }

        let derived_key = pbkdf2_hmac_array::<Sha256, 32>(password.as_bytes(), &salt, iters);

        let wrap_cipher = ChaCha20Poly1305::new((&derived_key).into());
        let wrap_nonce = &wrap[0..12];
        let wrap_ct = &wrap[12..];

        let dek = wrap_cipher
            .decrypt(wrap_nonce.into(), Payload { msg: wrap_ct, aad: &salt })
            .map_err(|_| "Incorrect passphrase for NPVS config".to_string())?;

        let body_cipher = ChaCha20Poly1305::new(dek.as_slice().into());
        let decrypted_body = body_cipher
            .decrypt(nonce.into(), Payload { msg: body_and_tag, aad: header_raw })
            .map_err(|e| format!("Body decryption failed: {:?}", e))?;

        let body_str = String::from_utf8_lossy(&decrypted_body);
        for line in body_str.lines() {
            let l = line.trim();
            if l.starts_with("vless://")
                || l.starts_with("vmess://")
                || l.starts_with("trojan://")
                || l.starts_with("ss://")
            {
                if let Ok(unified) = parse_uri(l) {
                    return Ok(unified);
                }
            }
        }

        if let Ok(unified) = parse_npv_open(&body_str) {
            return Ok(unified);
        }
    }

    Err("NPVS config requires a valid passphrase or custodian key".to_string())
}
