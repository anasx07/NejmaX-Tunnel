use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use std::collections::HashMap;

pub fn parse_wireguard(input: &str, default_name: Option<&str>) -> Result<UnifiedConfig, String> {
    let mut current_section = "";
    let mut interface_map = HashMap::new();
    let mut peer_map = HashMap::new();

    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec_name = &trimmed[1..trimmed.len() - 1].trim();
            if sec_name.eq_ignore_ascii_case("interface") {
                current_section = "interface";
            } else if sec_name.eq_ignore_ascii_case("peer") {
                current_section = "peer";
            } else {
                current_section = "";
            }
            continue;
        }

        if let Some((key, val)) = trimmed.split_once('=') {
            let k = key.trim().to_lowercase();
            let v = val.trim().to_string();
            match current_section {
                "interface" => {
                    interface_map.insert(k, v);
                }
                "peer" => {
                    peer_map.insert(k, v);
                }
                _ => {}
            }
        }
    }

    let endpoint = peer_map
        .get("endpoint")
        .ok_or_else(|| "Missing Endpoint in WireGuard [Peer] section".to_string())?;

    let (server, port) = if let Some(pos) = endpoint.rfind(':') {
        let s = endpoint[..pos].trim_matches(|c| c == '[' || c == ']').to_string();
        let p: u16 = endpoint[pos + 1..]
            .parse()
            .map_err(|_| format!("Invalid port in WireGuard Endpoint: {}", endpoint))?;
        (s, p)
    } else {
        return Err(format!("Invalid Endpoint format: {}", endpoint));
    };

    let private_key = interface_map.get("privatekey").cloned();
    let peer_public_key = peer_map.get("publickey").cloned();
    let preshared_key = peer_map.get("presharedkey").cloned();

    let local_address: Vec<String> = interface_map
        .get("address")
        .map(|a| a.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    let dns: Vec<String> = interface_map
        .get("dns")
        .map(|d| d.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default();

    let mtu: Option<u16> = interface_map.get("mtu").and_then(|m| m.parse().ok());

    let reserved: Option<[u8; 3]> = peer_map
        .get("reserved")
        .or_else(|| interface_map.get("reserved"))
        .and_then(|r| {
            let clean = r.trim_matches(|c| c == '[' || c == ']');
            let parts: Vec<u8> = clean
                .split(',')
                .filter_map(|s| s.trim().parse::<u8>().ok())
                .collect();
            if parts.len() == 3 {
                Some([parts[0], parts[1], parts[2]])
            } else {
                None
            }
        });

    let name = default_name
        .map(|n| n.to_string())
        .unwrap_or_else(|| format!("WireGuard {}:{}", server, port));

    Ok(UnifiedConfig {
        id: format!("wg-{}:{}", server, port),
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
        wg_preshared_key: preshared_key,
        wg_local_address: local_address,
        wg_dns: dns,
        wg_mtu: mtu,
        wg_reserved: reserved,
        raw_source: Some(input.to_string()),
    })
}
