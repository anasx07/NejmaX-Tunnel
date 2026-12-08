pub mod converter;
pub mod darktunnel;
pub mod falcon;
pub mod http_custom;
pub mod npv;
pub mod unified;
pub mod uri;
pub mod wireguard;

pub use converter::{to_sing_box_config, to_xray_config};
pub use darktunnel::parse_darktunnel;
pub use falcon::parse_falcon;
pub use http_custom::parse_http_custom;
pub use npv::parse_npv;
pub use unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
pub use uri::{parse_shadowsocks, parse_trojan, parse_uri, parse_vless, parse_vmess};
pub use wireguard::parse_wireguard;

/// Universal auto-detecting parser for any VPN / tunnel configuration string or file content.
pub fn parse_config(input: &str) -> Result<UnifiedConfig, String> {
    parse_config_with_password(input, None)
}

/// Universal parser with optional password / passphrase support (for protected .npv/.hc/.dark).
pub fn parse_config_with_password(
    input: &str,
    password: Option<&str>,
) -> Result<UnifiedConfig, String> {
    let trimmed = input.trim();

    // 1. Direct URI schemes
    if trimmed.starts_with("vless://")
        || trimmed.starts_with("vmess://")
        || trimmed.starts_with("trojan://")
        || trimmed.starts_with("ss://")
    {
        return parse_uri(trimmed);
    }

    if trimmed.starts_with("falcontunnel://") {
        return parse_falcon(trimmed);
    }

    if trimmed.starts_with("darktunnel://") {
        return parse_darktunnel(trimmed);
    }

    // 2. WireGuard .conf
    if (trimmed.contains("[Interface]") || trimmed.contains("[interface]"))
        && (trimmed.contains("[Peer]") || trimmed.contains("[peer]"))
    {
        return parse_wireguard(trimmed, None);
    }

    // 3. DarkTunnel JSON or container
    if trimmed.contains("encryptedLockedConfig") {
        return parse_darktunnel(trimmed);
    }

    // 4. Falcon Tunnel JSON
    if trimmed.starts_with('{')
        && (trimmed.contains("\"decoy\"")
            || (trimmed.contains("\"server\"") && trimmed.contains("\"tunnel\"")))
    {
        return parse_falcon(trimmed);
    }

    // 5. NapsternetV / NPV formats
    if trimmed.starts_with("NPVO1")
        || trimmed.starts_with("NPVT1")
        || trimmed.starts_with("NPVTSUB1")
        || (trimmed.starts_with('{') && trimmed.contains("\"configs\""))
    {
        return parse_npv(trimmed.as_bytes(), password);
    }

    // 6. Check binary / byte-level parsers (NPVS, HTTP Custom .hc)
    if let Ok(cfg) = parse_npv(input.as_bytes(), password) {
        return Ok(cfg);
    }

    if let Ok(cfg) = parse_http_custom(input.as_bytes()) {
        return Ok(cfg);
    }

    // 7. Base64 decoded fallback
    if let Ok(decoded_bytes) = uri::base64_decode_safe(trimmed) {
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes.clone()) {
            if let Ok(cfg) = parse_config_with_password(&decoded_str, password) {
                return Ok(cfg);
            }
        }
        if let Ok(cfg) = parse_npv(&decoded_bytes, password) {
            return Ok(cfg);
        }
        if let Ok(cfg) = parse_http_custom(&decoded_bytes) {
            return Ok(cfg);
        }
    }

    Err(format!(
        "Unable to recognize or parse configuration payload (length: {} bytes)",
        input.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vless_reality_parsing() {
        let uri = "vless://00000000-0000-0000-0000-000000000001@203.0.113.10:443?type=tcp&security=reality&pbk=EXAMPLE_REALITY_PUBLIC_KEY_1234567890&sid=1a2b3c4d&fp=chrome&sni=instagram.com#Orange6-Reality";
        let config = parse_config(uri).expect("Should parse VLESS Reality URI");
        assert_eq!(config.protocol, Protocol::Vless);
        assert_eq!(config.server, "203.0.113.10");
        assert_eq!(config.port, 443);
        assert_eq!(config.security, SecurityType::Reality);
        assert_eq!(config.sni.as_deref(), Some("instagram.com"));
        assert_eq!(
            config.reality_public_key.as_deref(),
            Some("EXAMPLE_REALITY_PUBLIC_KEY_1234567890")
        );
        assert_eq!(config.reality_short_id.as_deref(), Some("1a2b3c4d"));
        assert_eq!(config.fingerprint.as_deref(), Some("chrome"));
        assert_eq!(config.name, "Orange6-Reality");
    }

    #[test]
    fn test_vless_ws_tls_parsing() {
        let uri = "vless://00000000-0000-0000-0000-000000000002@vpn.example.com:443?type=ws&security=tls&path=%2Fvless&sni=vpn.example.com&host=vpn.example.com#Nejma-WS";
        let config = parse_config(uri).expect("Should parse VLESS WS TLS");
        assert_eq!(config.protocol, Protocol::Vless);
        assert_eq!(config.transport, TransportType::Ws);
        assert_eq!(config.security, SecurityType::Tls);
        assert_eq!(config.path.as_deref(), Some("/vless"));
        assert_eq!(config.sni.as_deref(), Some("vpn.example.com"));
        assert_eq!(config.host.as_deref(), Some("vpn.example.com"));
    }

    #[test]
    fn test_vmess_parsing() {
        let raw_json = r#"{"v":"2","ps":"Inwi-VMess","add":"104.18.2.1","port":"443","id":"a6c86720-639a-410a-8bf8-d621588c9f56","aid":"0","net":"ws","type":"none","host":"inwi.ma","path":"/vmess-path","tls":"tls","sni":"inwi.ma"}"#;
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let b64 = BASE64.encode(raw_json);
        let uri = format!("vmess://{}", b64);
        let config = parse_config(&uri).expect("Should parse VMess URI");
        assert_eq!(config.protocol, Protocol::Vmess);
        assert_eq!(config.server, "104.18.2.1");
        assert_eq!(config.port, 443);
        assert_eq!(config.transport, TransportType::Ws);
        assert_eq!(config.security, SecurityType::Tls);
        assert_eq!(config.path.as_deref(), Some("/vmess-path"));
        assert_eq!(config.name, "Inwi-VMess");
    }

    #[test]
    fn test_trojan_parsing() {
        let uri = "trojan://secretpassword123@140.238.100.10:443?security=tls&sni=cloud.orange.ma#Orange-Trojan";
        let config = parse_config(uri).expect("Should parse Trojan URI");
        assert_eq!(config.protocol, Protocol::Trojan);
        assert_eq!(config.server, "140.238.100.10");
        assert_eq!(config.password.as_deref(), Some("secretpassword123"));
        assert_eq!(config.sni.as_deref(), Some("cloud.orange.ma"));
        assert_eq!(config.name, "Orange-Trojan");
    }

    #[test]
    fn test_shadowsocks_sip002_parsing() {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let userinfo = BASE64.encode("chacha20-ietf-poly1305:mypassword");
        let uri = format!("ss://{}@1.2.3.4:8388#My-SS", userinfo);
        let config = parse_config(&uri).expect("Should parse Shadowsocks URI");
        assert_eq!(config.protocol, Protocol::Shadowsocks);
        assert_eq!(config.server, "1.2.3.4");
        assert_eq!(config.port, 8388);
        assert_eq!(config.cipher.as_deref(), Some("chacha20-ietf-poly1305"));
        assert_eq!(config.password.as_deref(), Some("mypassword"));
    }

    #[test]
    fn test_wireguard_conf_parsing() {
        let conf = r#"
[Interface]
PrivateKey = cBbrUsEkIk5UH6qhsBC7nWwriDMlTsvJqy0+wiBfZUA=
Address = 10.66.66.2/24
DNS = 8.8.8.8, 1.1.1.1
MTU = 1400

[Peer]
PublicKey = n6P7Y+RQdGSi43GwxnuFTO8kASTmgqCAlEF6JmCWNH4=
Endpoint = 203.0.113.10:1194
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;
        let config = parse_config(conf).expect("Should parse WireGuard .conf");
        assert_eq!(config.protocol, Protocol::Wireguard);
        assert_eq!(config.server, "203.0.113.10");
        assert_eq!(config.port, 1194);
        assert_eq!(
            config.wg_private_key.as_deref(),
            Some("cBbrUsEkIk5UH6qhsBC7nWwriDMlTsvJqy0+wiBfZUA=")
        );
        assert_eq!(
            config.wg_peer_public_key.as_deref(),
            Some("n6P7Y+RQdGSi43GwxnuFTO8kASTmgqCAlEF6JmCWNH4=")
        );
        assert_eq!(config.wg_mtu, Some(1400));
        assert_eq!(config.wg_dns, vec!["8.8.8.8", "1.1.1.1"]);
    }

    #[test]
    fn test_falcon_tunnel_parsing() {
        let json_data = r#"{
  "server": {
    "name": "Oracle VPS Orange6",
    "host": "203.0.113.10",
    "port": 1194,
    "public_key": "n6P7Y+RQdGSi43GwxnuFTO8kASTmgqCAlEF6JmCWNH4="
  },
  "client": {
    "private_key": "cBbrUsEkIk5UH6qhsBC7nWwriDMlTsvJqy0+wiBfZUA=",
    "public_key": "2/QV6ESgSc5bCakHwZIQrKWWHwTwuIZ8a1vSyEvSEVM="
  },
  "tunnel": {
    "mtu": 1400,
    "dns": ["8.8.8.8", "8.8.4.4"]
  },
  "decoy": {
    "modes": ["webrtc", "dns-webrtc"],
    "default": "webrtc",
    "dns_domain": "bing.com"
  }
}"#;
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let b64 = BASE64.encode(json_data);
        let uri = format!("falcontunnel://import/{}", b64);
        let config = parse_config(&uri).expect("Should parse Falcon Tunnel URI");
        assert_eq!(config.protocol, Protocol::FalconTunnel);
        assert_eq!(config.server, "203.0.113.10");
        assert_eq!(config.port, 1194);
        assert_eq!(config.decoy_domain.as_deref(), Some("bing.com"));
        assert_eq!(config.wg_mtu, Some(1400));
    }

    #[test]
    fn test_sing_box_conversion() {
        let uri = "vless://00000000-0000-0000-0000-000000000001@203.0.113.10:443?type=tcp&security=reality&pbk=EXAMPLE_REALITY_PUBLIC_KEY_1234567890&sid=1a2b3c4d&fp=chrome&sni=instagram.com#Orange6";
        let config = parse_config(uri).unwrap();
        let sb_json = to_sing_box_config(&config, true, 2080);

        let inbounds = sb_json.get("inbounds").and_then(|v| v.as_array()).unwrap();
        assert_eq!(inbounds.len(), 2); // mixed + tun
        let outbounds = sb_json.get("outbounds").and_then(|v| v.as_array()).unwrap();
        assert_eq!(outbounds[0]["type"], "vless");
        assert_eq!(outbounds[0]["tls"]["enabled"], true);
        assert_eq!(outbounds[0]["tls"]["reality"]["enabled"], true);
    }

    #[test]
    fn test_xray_conversion() {
        let uri = "vless://00000000-0000-0000-0000-000000000001@203.0.113.10:443?type=tcp&security=reality&pbk=EXAMPLE_REALITY_PUBLIC_KEY_1234567890&sid=1a2b3c4d&fp=chrome&sni=instagram.com#Orange6";
        let config = parse_config(uri).unwrap();
        let xray_json = to_xray_config(&config, 10808, 10809);

        let inbounds = xray_json.get("inbounds").and_then(|v| v.as_array()).unwrap();
        assert_eq!(inbounds.len(), 2); // socks + http
        let outbounds = xray_json.get("outbounds").and_then(|v| v.as_array()).unwrap();
        assert_eq!(outbounds[0]["protocol"], "vless");
        assert_eq!(
            outbounds[0]["streamSettings"]["security"],
            "reality"
        );
    }
}
