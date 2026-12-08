use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use super::uri::{base64_decode_safe, parse_uri};
use aes::cipher::{BlockDecryptMut, KeyInit};
use aes::Aes128;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::{ChaCha20, XChaCha20};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

type HmacSha256 = Hmac<Sha256>;

const HC_OUTER_XOR_KEY: [u8; 11] = [
    0xe3, 0x82, 0xe4, 0xb8, 0xad, 0xc3, 0x86, 0xf0, 0x9f, 0x92, 0x93,
];
const HC_STATIC_KEY: [u8; 32] = [
    0x88, 0x70, 0x2d, 0xf6, 0xae, 0x8c, 0x08, 0x9c, 0x94, 0x78, 0xb8, 0xcd, 0x2b, 0xd3, 0xf3,
    0x09, 0x61, 0xb3, 0x57, 0x4a, 0x58, 0x06, 0x3d, 0x02, 0x4b, 0xdc, 0x50, 0xf6, 0xb7, 0x79,
    0xe2, 0x6f,
];
const HC_SEAL_KEY: [u8; 32] = [
    0x9b, 0xa7, 0xff, 0x3b, 0xaf, 0x33, 0xdb, 0x7a, 0xad, 0x80, 0x7a, 0x86, 0x57, 0x4b, 0x7c,
    0xa5, 0x5b, 0xef, 0x2f, 0x04, 0x8e, 0xad, 0x51, 0xf3, 0xa1, 0xfe, 0x0c, 0xff, 0x38, 0x9d,
    0xb3, 0xb3,
];
const HC_SEAL_INFO: [u8; 64] = [
    0x95, 0xdd, 0x43, 0x3d, 0x7e, 0x4a, 0x0b, 0xe0, 0x2d, 0x55, 0xcc, 0x62, 0x55, 0x3e, 0xdc,
    0xfc, 0x8f, 0x07, 0x7f, 0xe7, 0x80, 0xbe, 0x5a, 0x7d, 0xa7, 0xf8, 0x61, 0xc2, 0x55, 0x8d,
    0xc1, 0x81, 0x38, 0xca, 0xbb, 0x40, 0xb2, 0xf8, 0x1a, 0x5a, 0x30, 0xb1, 0x1a, 0x97, 0xcb,
    0xcf, 0x0f, 0xed, 0x75, 0x5a, 0xa8, 0xc2, 0xb5, 0x49, 0x5e, 0x9b, 0xc0, 0xc1, 0x90, 0x20,
    0x77, 0xa4, 0xcd, 0x92,
];
const HC_CHACHA_KEY1: [u8; 32] = [
    0x33, 0x80, 0xaa, 0x27, 0x8b, 0x74, 0x4b, 0xa5, 0xb5, 0x29, 0xa7, 0xf3, 0x2f, 0xa8, 0x03,
    0xe4, 0x87, 0x49, 0x28, 0x0d, 0xae, 0x37, 0x83, 0x45, 0xd9, 0xb5, 0x26, 0xcf, 0x1d, 0xbc,
    0xe3, 0x72,
];
const HC_CHACHA_KEY5: [u8; 32] = [
    0x81, 0x34, 0x2f, 0x55, 0x8a, 0x62, 0x73, 0xba, 0xc4, 0x54, 0x8d, 0x47, 0x3f, 0x54, 0xc4,
    0xff, 0xc7, 0xc4, 0x17, 0x47, 0xde, 0xe8, 0x13, 0x69, 0xac, 0xab, 0x9c, 0x78, 0x7d, 0x41,
    0xab, 0x9c,
];
const HC_CHACHA_KEY7: [u8; 32] = [
    0x3d, 0x63, 0x2a, 0x25, 0x1c, 0x98, 0x20, 0xf2, 0xba, 0xf8, 0x3e, 0x15, 0x49, 0x8d, 0x27,
    0x54, 0x8f, 0xc6, 0x79, 0x21, 0xcb, 0x43, 0x7f, 0x8c, 0xe4, 0x85, 0x05, 0x98, 0x93, 0x78,
    0xad, 0xea,
];
const HC_FIELD_MARKER: &str = "88a05e8772eac3e5703e0cd26c6e6f23de72fb09f7ee5a43283d1681f19d";

const HC_CONFIG_FIELDS: &[&str] = &[
    "payload",
    "proxy",
    "lockAllConfig",
    "blockedByRoot",
    "expiryTime",
    "noteEnabled",
    "notes",
    "sshField",
    "mobileDataAndLockProvider",
    "unlockUserAndPass",
    "ovpnConfig",
    "ovpnUserAndPass",
    "sni",
    "unlockUserAndPass2",
    "unknown14",
    "blockedByHwid",
    "cloudconfig",
    "psiphon",
    "name",
    "blockArea",
    "connectionMode",
    "blockedByPassword",
    "unknown22",
    "extraSniffer",
    "psiphon2",
    "v2rayEnabled",
    "v2rayConfig",
    "version",
    "slowdnsEnabled",
    "slowdnsServer",
    "slowdnsPublickey",
    "dnsResolver",
];

const HC_LEGACY_XOR: &[char] = &[
    '。', '〃', '〄', '々', '〆', '〇', '〈', '〉', '《', '》', '「', '」', '『', '』', '【', '】',
    '〒', '〓', '〔', '〕',
];

const HC_LEGACY_KEYS: &[&str] = &[
    "hc_reborn___7",
    "hc_reborn_tester",
    "hc_reborn_tester_5",
    "hc_reborn_7",
    "hc_reborn_6",
    "hc_reborn_5",
    "hc_reborn_4",
    "hc_reborn_3",
    "hc_reborn_2",
    "hc_reborn_1",
    "hc_reborn10",
    "hc_reborn9",
    "hc_reborn8",
    "hc_reborn7",
    "keY_secReaT_hc",
    "keY_secReaT_hc1",
    "keY_secReaT_hc2",
    "keY_secReaT_hc_reborn",
    "keY_secReaT_hc_reborn1",
    "keY_secReaT_hc_2",
    "keY_secReaT_hc_reborn3",
    "keY_secReaT_hc_reborn4",
    "keY_secReaT_hc_reborn5",
    "keY_secReaT_hc_reborn6",
    "keY_secReaT_te4Z9",
    "keY_secReaT_te4Z10",
    "keY_secReaT_te4Z11",
    "keY_secReaT_e",
];

const HC_LEGACY_FIELDS: &[&str] = &[
    "payload",
    "payloadProxyURL",
    "shouldNotWorkWithRoot",
    "lockPayloadAndServers",
    "expiryDate",
    "hasNotes",
    "noteField2",
    "sshAddress",
    "onlyAllowOnMobileData",
    "unlockRemoteProxy",
    "unknown",
    "vpnAddress",
    "sslSni",
    "shouldConnectUsingSSH",
    "udpgwPort",
    "lockPayload",
    "hasHWID",
    "hwid",
    "noteField1",
    "unlockUserAndPassword",
    "sslAndPayloadMode",
    "enablePassword",
    "password",
];

pub fn parse_http_custom(data: &[u8]) -> Result<UnifiedConfig, String> {
    // 1. Try Ordinary format (.hc with XOR + ChaCha8)
    if let Ok(config) = decode_ordinary(data) {
        return Ok(config);
    }

    // 2. Try Modern HCCFG format
    if let Ok(config) = decode_hccfg(data) {
        return Ok(config);
    }

    // 3. Try Legacy format
    if let Ok(config) = decode_legacy(data) {
        return Ok(config);
    }

    Err("Unsupported or invalid HTTP Custom (.hc) configuration".to_string())
}

fn chacha8_decrypt(key: &[u8; 32], nonce8: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(nonce8);

    let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
    cipher.seek(64); // Counter = 1
    let mut buf = data.to_vec();
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

fn xchacha_decrypt(key: &[u8; 32], nonce24: &[u8; 24], data: &[u8]) -> Result<Vec<u8>, String> {
    let mut cipher = XChaCha20::new(key.into(), nonce24.into());
    cipher.seek(64); // Counter = 1
    let mut buf = data.to_vec();
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

fn to_latin1(data: &[u8]) -> Vec<u8> {
    if let Ok(s) = std::str::from_utf8(data) {
        s.chars()
            .map(|c| {
                let code = c as u32;
                if code <= 0xff {
                    code as u8
                } else {
                    b'?'
                }
            })
            .collect()
    } else {
        data.to_vec()
    }
}

fn decode_ordinary(data: &[u8]) -> Result<UnifiedConfig, String> {
    let latin = to_latin1(data);
    let xor_bytes: Vec<u8> = latin
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ HC_OUTER_XOR_KEY[i % HC_OUTER_XOR_KEY.len()])
        .collect();

    let hex_chars: String = xor_bytes
        .iter()
        .map(|&b| b as char)
        .filter(|c| c.is_ascii_hexdigit())
        .collect();

    if hex_chars.len() <= 32 {
        return Err("Too short after XOR".to_string());
    }

    let enc = hex::decode(&hex_chars).map_err(|e| format!("Hex decode error: {}", e))?;
    if enc.len() <= 16 {
        return Err("Encrypted data too short".to_string());
    }

    let nonce_db = [0xdbu8; 8];
    let pt = chacha8_decrypt(&HC_CHACHA_KEY5, &nonce_db, &enc[..enc.len() - 16])?;

    let root: serde_json::Value =
        serde_json::from_slice(&pt).map_err(|e| format!("Invalid Ordinary JSON: {}", e))?;

    let (xy_opt, uv_opt) = if let Some(a) = root.get("a") {
        (
            a.get("xy").and_then(|v| v.as_str()),
            a.get("uv").and_then(|v| v.as_str()),
        )
    } else if let Some(cfg) = root.get("cfg") {
        (
            cfg.get("xy").and_then(|v| v.as_str()),
            cfg.get("uv").and_then(|v| v.as_str()),
        )
    } else {
        (
            root.get("xy").and_then(|v| v.as_str()),
            root.get("uv").and_then(|v| v.as_str()),
        )
    };

    let xy = xy_opt.ok_or_else(|| "Missing xy in Ordinary config".to_string())?;
    let uv = uv_opt.ok_or_else(|| "Missing uv in Ordinary config".to_string())?;

    let xy_hex: String = xy.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let xy_raw = hex::decode(&xy_hex).map_err(|e| format!("xy hex decode error: {}", e))?;
    if xy_raw.len() <= 16 {
        return Err("xy payload too short".to_string());
    }

    let plain_bytes = chacha8_decrypt(&HC_CHACHA_KEY1, &nonce_db, &xy_raw[..xy_raw.len() - 16])?;
    let plain_str = String::from_utf8_lossy(&plain_bytes);
    let parts: Vec<&str> = plain_str.split(uv).collect();

    let mut fields_map: HashMap<String, String> = HashMap::new();
    for (i, &part) in parts.iter().enumerate() {
        if i < HC_CONFIG_FIELDS.len() {
            let val = part.replace(HC_FIELD_MARKER, "").trim().to_string();
            if !val.is_empty() {
                fields_map.insert(HC_CONFIG_FIELDS[i].to_string(), val);
            }
        }
    }

    // Check v2rayConfig (field index 26)
    if let Some(v2_raw) = fields_map.get("v2rayConfig") {
        let v2_clean: String = v2_raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if let Ok(v2_enc) = hex::decode(&v2_clean) {
            if v2_enc.len() > 16 {
                if let Ok(v2_pt) =
                    chacha8_decrypt(&HC_CHACHA_KEY7, &nonce_db, &v2_enc[..v2_enc.len() - 16])
                {
                    let v2_text = String::from_utf8_lossy(&v2_pt).trim().to_string();
                    if v2_text.starts_with("vless://")
                        || v2_text.starts_with("vmess://")
                        || v2_text.starts_with("trojan://")
                        || v2_text.starts_with("ss://")
                    {
                        if let Ok(mut unified) = parse_uri(&v2_text) {
                            attach_hc_fields(&fields_map, &mut unified);
                            return Ok(unified);
                        }
                    }
                }
            }
        }
    }

    // If not V2Ray, check for SSH or HTTP proxy / payload injection
    let payload = fields_map.get("payload").cloned();
    let proxy = fields_map.get("proxy").cloned();
    let sni = fields_map.get("sni").cloned();
    let ssh_field = fields_map.get("sshField").cloned();

    let (proxy_host, proxy_port) = if let Some(ref p) = proxy {
        if let Some((h, prt)) = p.split_once(':') {
            (Some(h.to_string()), prt.parse::<u16>().ok())
        } else {
            (Some(p.clone()), Some(8080))
        }
    } else {
        (None, None)
    };

    let (ssh_user, ssh_pass, ssh_host, ssh_port) = if let Some(ref s) = ssh_field {
        parse_ssh_target(s)
    } else {
        (None, None, proxy_host.clone().unwrap_or_default(), proxy_port.unwrap_or(22))
    };

    Ok(UnifiedConfig {
        id: format!("hc-{}:{}", ssh_host, ssh_port),
        name: fields_map
            .get("name")
            .cloned()
            .unwrap_or_else(|| format!("HTTP Custom {}:{}", ssh_host, ssh_port)),
        protocol: Protocol::Ssh,
        server: ssh_host,
        port: ssh_port,
        uuid: None,
        password: ssh_pass,
        username: ssh_user,
        cipher: None,
        security: if sni.is_some() { SecurityType::Tls } else { SecurityType::None },
        sni,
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
        payload,
        proxy_host,
        proxy_port,
        stun_decoy_host: None,
        stun_decoy_port: None,
        decoy_domain: None,
        wg_private_key: None,
        wg_peer_public_key: None,
        wg_preshared_key: None,
        wg_local_address: Vec::new(),
        wg_dns: Vec::new(),
        wg_mtu: None,
        wg_reserved: None,
        raw_source: Some(String::from_utf8_lossy(data).to_string()),
    })
}

fn attach_hc_fields(fields: &HashMap<String, String>, unified: &mut UnifiedConfig) {
    if let Some(payload) = fields.get("payload") {
        if !payload.is_empty() {
            unified.payload = Some(payload.clone());
        }
    }
    if let Some(proxy) = fields.get("proxy") {
        if let Some((h, p)) = proxy.split_once(':') {
            unified.proxy_host = Some(h.to_string());
            if let Ok(port) = p.parse::<u16>() {
                unified.proxy_port = Some(port);
            }
        }
    }
    if let Some(sni) = fields.get("sni") {
        if !sni.is_empty() && unified.sni.is_none() {
            unified.sni = Some(sni.clone());
            if unified.security == SecurityType::None {
                unified.security = SecurityType::Tls;
            }
        }
    }
}

fn parse_ssh_target(s: &str) -> (Option<String>, Option<String>, String, u16) {
    // format user:pass@host:port or host:port
    if let Some((cred, hostport)) = s.split_once('@') {
        let (user, pass) = cred
            .split_once(':')
            .map(|(u, p)| (Some(u.to_string()), Some(p.to_string())))
            .unwrap_or((Some(cred.to_string()), None));
        let (host, port) = hostport
            .split_once(':')
            .map(|(h, p)| (h.to_string(), p.parse().unwrap_or(22)))
            .unwrap_or((hostport.to_string(), 22));
        (user, pass, host, port)
    } else if let Some((h, p)) = s.split_once(':') {
        (None, None, h.to_string(), p.parse().unwrap_or(22))
    } else {
        (None, None, s.to_string(), 22)
    }
}

fn decode_hccfg(data: &[u8]) -> Result<UnifiedConfig, String> {
    if data.len() < 40 {
        return Err("Data too short for HCCFG".to_string());
    }

    let mut candidates = vec![data.to_vec()];
    let latin = to_latin1(data);
    if latin != data {
        candidates.push(latin);
    }

    for b in candidates {
        if b.len() < 40 {
            continue;
        }
        let nonce: [u8; 24] = match b[..24].try_into() {
            Ok(n) => n,
            Err(_) => continue,
        };

        let ct = &b[24..b.len() - 16];
        if let Ok(pt) = xchacha_decrypt(&HC_STATIC_KEY, &nonce, ct) {
            if let Ok(root) = serde_json::from_slice::<serde_json::Value>(&pt) {
                if root.get("a").and_then(|v| v.as_str()) == Some("HCCFG") {
                    return parse_hccfg_envelope(&root);
                }
            }
        }
    }

    // Direct JSON check
    if let Ok(root) = serde_json::from_slice::<serde_json::Value>(data) {
        if root.get("a").and_then(|v| v.as_str()) == Some("HCCFG") {
            return parse_hccfg_envelope(&root);
        }
    }

    Err("No matching HCCFG envelope found".to_string())
}

fn parse_hccfg_envelope(env: &serde_json::Value) -> Result<UnifiedConfig, String> {
    let key_hex = env
        .get("g")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing key g in HCCFG".to_string())?;
    let gkey = hex::decode(key_hex).map_err(|e| format!("Bad key g: {}", e))?;
    if gkey.len() != 32 {
        return Err("Key g must be 32 bytes".to_string());
    }

    let schedule = env
        .get("e")
        .and_then(|v| v.as_str())
        .unwrap_or("n7")
        .to_string();

    let fields = env
        .get("f")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default();

    let version = env.get("n").and_then(|v| v.as_str()).unwrap_or("");

    let mut header = Vec::new();
    header.extend_from_slice(b"HCCFG\0xyz.easypro.httpcustom\01\0");
    header.extend_from_slice(fields.as_bytes());
    header.push(0);
    header.extend_from_slice(version.as_bytes());
    header.push(0);
    header.extend_from_slice(&gkey);

    let mut hmac_data = vec![0xd3];
    hmac_data.extend_from_slice(&HC_SEAL_INFO[..32]);
    hmac_data.extend_from_slice(&header);

    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&HC_SEAL_KEY).map_err(|e| e.to_string())?;
    mac.update(&hmac_data);
    let header_key = mac.finalize().into_bytes();

    let mut app_cfg = format!("app-config|{}|xyz.easypro.httpcustom|1|{}", schedule, fields);
    if !version.is_empty() {
        app_cfg.push('|');
        app_cfg.push_str(version);
    }

    // HKDF-SHA256
    let hk = hkdf::Hkdf::<Sha256>::new(Some(&header_key), &gkey);
    let mut derived_key = [0u8; 32];
    hk.expand(app_cfg.as_bytes(), &mut derived_key)
        .map_err(|e| format!("HKDF expand failed: {:?}", e))?;

    // Open main item
    if let Some(main_item) = env.get("i") {
        if let Ok(plain) = open_hccfg_item(main_item, &derived_key) {
            if let Ok(unified) = parse_hpc1(&plain) {
                return Ok(unified);
            }
        }
    }

    // Try sections
    if let Some(sections) = env.get("j").and_then(|v| v.as_array()) {
        for sec in sections {
            if let Ok(plain) = open_hccfg_item(sec, &derived_key) {
                if let Ok(unified) = parse_hpc1(&plain) {
                    return Ok(unified);
                }
            }
        }
    }

    Err("Could not extract runnable config from HCCFG sections".to_string())
}

fn open_hccfg_item(item: &serde_json::Value, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let salt_hex = item
        .get("b")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing salt b".to_string())?;
    let salt = hex::decode(salt_hex).map_err(|e| format!("Salt hex error: {}", e))?;
    if salt.len() != 24 {
        return Err("Salt must be 24 bytes".to_string());
    }

    let ct_hex = item
        .get("c")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing ct c".to_string())?;
    let ct = hex::decode(ct_hex).map_err(|e| format!("ct hex error: {}", e))?;
    if ct.len() < 16 {
        return Err("ct too short".to_string());
    }

    let nonce24: [u8; 24] = salt.as_slice().try_into().map_err(|_| "Invalid salt")?;
    let plain = xchacha_decrypt(key, &nonce24, &ct[..ct.len() - 16])?;

    if plain.starts_with(b"HPR1") && plain.len() >= 44 {
        let rest = &plain[4..];
        let inner_nonce: [u8; 24] = rest[..24].try_into().map_err(|_| "Bad inner nonce")?;
        return xchacha_decrypt(key, &inner_nonce, &rest[24..rest.len() - 16]);
    }

    Ok(plain)
}

fn parse_hpc1(data: &[u8]) -> Result<UnifiedConfig, String> {
    if !data.starts_with(b"HPC1") {
        return Err("Not HPC1 data".to_string());
    }
    let rest = &data[4..];
    let mut cursor = 0;

    let read_u32 = |c: &mut usize| -> Option<u32> {
        if *c + 4 > rest.len() {
            return None;
        }
        let val = u32::from_be_bytes(rest[*c..*c + 4].try_into().unwrap());
        *c += 4;
        Some(val)
    };

    let read_str = |c: &mut usize| -> Option<String> {
        let len = read_u32(c)? as usize;
        if *c + len > rest.len() {
            return None;
        }
        let s = String::from_utf8_lossy(&rest[*c..*c + len]).to_string();
        *c += len;
        Some(s)
    };

    let _unknown = read_u32(&mut cursor);
    let name = read_str(&mut cursor).unwrap_or_else(|| "HTTP Custom Profile".to_string());
    let protocol_str = read_str(&mut cursor).unwrap_or_default();
    let host = read_str(&mut cursor).unwrap_or_default();
    let port = read_u32(&mut cursor).unwrap_or(443) as u16;
    let username = read_str(&mut cursor);
    let password = read_str(&mut cursor);
    let payload = read_str(&mut cursor);
    let _options = read_str(&mut cursor);

    let protocol = match protocol_str.to_lowercase().as_str() {
        "vless" => Protocol::Vless,
        "vmess" => Protocol::Vmess,
        "trojan" => Protocol::Trojan,
        "shadowsocks" => Protocol::Shadowsocks,
        _ => Protocol::Ssh,
    };

    Ok(UnifiedConfig {
        id: format!("{}:{}", host, port),
        name,
        protocol,
        server: host,
        port,
        uuid: username.clone(),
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
        payload,
        proxy_host: None,
        proxy_port: None,
        stun_decoy_host: None,
        stun_decoy_port: None,
        decoy_domain: None,
        wg_private_key: None,
        wg_peer_public_key: None,
        wg_preshared_key: None,
        wg_local_address: Vec::new(),
        wg_dns: Vec::new(),
        wg_mtu: None,
        wg_reserved: None,
        raw_source: None,
    })
}

fn decode_legacy(data: &[u8]) -> Result<UnifiedConfig, String> {
    let s = std::str::from_utf8(data).map_err(|e| format!("Not UTF-8: {}", e))?;
    let runes: Vec<char> = s.chars().collect();
    if runes.len() < 16 {
        return Err("Legacy payload too short".to_string());
    }

    let raw: Vec<u8> = runes
        .iter()
        .enumerate()
        .map(|(i, &r)| ((r as u32) ^ (HC_LEGACY_XOR[i % HC_LEGACY_XOR.len()] as u32)) as u8)
        .collect();

    let raw_str = String::from_utf8_lossy(&raw);
    let blob = base64_decode_safe(raw_str.trim())?;

    for key_name in HC_LEGACY_KEYS {
        let mut hasher = Sha1::new();
        hasher.update(key_name.as_bytes());
        let digest = hasher.finalize();
        let key_16: [u8; 16] = digest[..16].try_into().unwrap();

        if let Ok(decrypted) = aes128_ecb_decrypt(&key_16, &blob) {
            let unpadded = pkcs7_unpad(&decrypted);
            let text = String::from_utf8_lossy(&unpadded);
            if text.contains("[splitConfig]") {
                let parts: Vec<&str> = text.split("[splitConfig]").collect();
                let mut map = HashMap::new();
                for (i, &p) in parts.iter().enumerate() {
                    if i < HC_LEGACY_FIELDS.len() {
                        let trimmed = p.trim();
                        if !trimmed.is_empty() {
                            map.insert(HC_LEGACY_FIELDS[i].to_string(), trimmed.to_string());
                        }
                    }
                }

                let ssh_addr = map.get("sshAddress").cloned().unwrap_or_default();
                let (user, pass, host, port) = parse_ssh_target(&ssh_addr);
                let payload = map.get("payload").cloned();
                let sni = map.get("sslSni").cloned();

                return Ok(UnifiedConfig {
                    id: format!("hc-legacy-{}:{}", host, port),
                    name: format!("HTTP Custom Legacy {}:{}", host, port),
                    protocol: Protocol::Ssh,
                    server: host,
                    port,
                    uuid: None,
                    password: pass,
                    username: user,
                    cipher: None,
                    security: if sni.is_some() { SecurityType::Tls } else { SecurityType::None },
                    sni,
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
                    payload,
                    proxy_host: map.get("payloadProxyURL").cloned(),
                    proxy_port: None,
                    stun_decoy_host: None,
                    stun_decoy_port: None,
                    decoy_domain: None,
                    wg_private_key: None,
                    wg_peer_public_key: None,
                    wg_preshared_key: None,
                    wg_local_address: Vec::new(),
                    wg_dns: Vec::new(),
                    wg_mtu: None,
                    wg_reserved: None,
                    raw_source: Some(s.to_string()),
                });
            }
        }
    }

    Err("Legacy .hc decryption failed".to_string())
}

fn aes128_ecb_decrypt(key: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() % 16 != 0 {
        return Err("Length not multiple of 16".to_string());
    }
    let mut out = data.to_vec();
    let mut cipher = Aes128::new(key.into());
    for chunk in out.chunks_exact_mut(16) {
        let block: &mut aes::Block = chunk.into();
        cipher.decrypt_block_mut(block);
    }
    Ok(out)
}

fn pkcs7_unpad(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > 16 || pad_len > data.len() {
        return data.to_vec();
    }
    for &b in &data[data.len() - pad_len..] {
        if b as usize != pad_len {
            return data.to_vec();
        }
    }
    data[..data.len() - pad_len].to_vec()
}
