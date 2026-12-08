use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use super::uri::base64_decode_safe;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Deserialize)]
pub struct FalconConfigJson {
    pub server: FalconServer,
    pub client: Option<FalconClient>,
    pub tunnel: Option<FalconTunnelSection>,
    pub decoy: Option<FalconDecoy>,
}

#[derive(Debug, Deserialize)]
pub struct FalconServer {
    pub name: Option<String>,
    pub host: String,
    pub port: u16,
    pub public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FalconClient {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FalconTunnelSection {
    pub mtu: Option<u16>,
    pub dns: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct FalconDecoy {
    pub modes: Option<Vec<String>>,
    pub default: Option<String>,
    pub dns_domain: Option<String>,
}

pub fn parse_falcon(input: &str) -> Result<UnifiedConfig, String> {
    let trimmed = input.trim();
    let json_str = if trimmed.starts_with("falcontunnel://") {
        let after_scheme = trimmed.strip_prefix("falcontunnel://").unwrap();
        let payload = if let Some(after_import) = after_scheme.strip_prefix("import/") {
            after_import
        } else {
            after_scheme
        };
        let decoded_bytes = base64_decode_safe(payload)?;
        String::from_utf8(decoded_bytes)
            .map_err(|e| format!("Falcon JSON is not valid UTF-8: {}", e))?
    } else {
        trimmed.to_string()
    };

    let cfg: FalconConfigJson = serde_json::from_str(&json_str)
        .map_err(|e| format!("Invalid FalconTunnel JSON: {}", e))?;

    let name = cfg
        .server
        .name
        .clone()
        .unwrap_or_else(|| format!("FalconTunnel {}:{}", cfg.server.host, cfg.server.port));

    let dns = cfg.tunnel.as_ref().and_then(|t| t.dns.clone()).unwrap_or_default();
    let mtu = cfg.tunnel.as_ref().and_then(|t| t.mtu);

    let decoy_domain = cfg.decoy.as_ref().and_then(|d| d.dns_domain.clone());

    Ok(UnifiedConfig {
        id: format!("falcon-{}:{}", cfg.server.host, cfg.server.port),
        name,
        protocol: Protocol::FalconTunnel,
        server: cfg.server.host.clone(),
        port: cfg.server.port,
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
        stun_decoy_host: Some(cfg.server.host.clone()),
        stun_decoy_port: Some(cfg.server.port),
        decoy_domain,
        wg_private_key: cfg.client.as_ref().and_then(|c| c.private_key.clone()),
        wg_peer_public_key: cfg.server.public_key.clone(),
        wg_preshared_key: None,
        wg_local_address: vec!["10.66.66.2/24".to_string()],
        wg_dns: dns,
        wg_mtu: mtu,
        wg_reserved: None,
        raw_source: Some(input.to_string()),
    })
}
