use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Wireguard,
    Ssh,
    FalconTunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityType {
    None,
    Tls,
    Reality,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportType {
    Tcp,
    Ws,
    Grpc,
    HttpUpgrade,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedConfig {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,

    // Credentials / Secrets
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub username: Option<String>,
    pub cipher: Option<String>, // for shadowsocks (e.g. aes-128-gcm, chacha20-ietf-poly1305)

    // Security & TLS
    pub security: SecurityType,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub fingerprint: Option<String>,
    pub allow_insecure: bool,

    // Reality specific
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub reality_spider_x: Option<String>,

    // Transport (WebSocket, gRPC, etc.)
    pub transport: TransportType,
    pub path: Option<String>,
    pub host: Option<String>,
    pub grpc_service_name: Option<String>,
    pub headers: HashMap<String, String>,

    // Injector / Payload / Decoy
    pub payload: Option<String>,
    pub proxy_host: Option<String>,
    pub proxy_port: Option<u16>,
    pub stun_decoy_host: Option<String>,
    pub stun_decoy_port: Option<u16>,
    pub decoy_domain: Option<String>,

    // WireGuard specific
    pub wg_private_key: Option<String>,
    pub wg_peer_public_key: Option<String>,
    pub wg_preshared_key: Option<String>,
    pub wg_local_address: Vec<String>,
    pub wg_dns: Vec<String>,
    pub wg_mtu: Option<u16>,
    pub wg_reserved: Option<[u8; 3]>,

    // Raw or additional metadata
    pub raw_source: Option<String>,
}

impl Default for UnifiedConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "Default Config".to_string(),
            protocol: Protocol::Vless,
            server: String::new(),
            port: 443,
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
            wg_private_key: None,
            wg_peer_public_key: None,
            wg_preshared_key: None,
            wg_local_address: Vec::new(),
            wg_dns: Vec::new(),
            wg_mtu: None,
            wg_reserved: None,
            raw_source: None,
        }
    }
}
