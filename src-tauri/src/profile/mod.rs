//! Tunnel Profile & Config Management
//! Supports presets for Morocco *6, custom imports, and converts profiles into Sing-box/Xray runtime JSON.

use std::fs;
use std::path::PathBuf;
use serde_json::{json, Value};
use crate::tunnel::TunnelMode;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub security: String,
    pub sni: Option<String>,
    pub path: Option<String>,
    pub host_header: Option<String>,
    pub pbk: Option<String>,
    pub sid: Option<String>,
    pub fp: Option<String>,
    pub raw_payload: Option<String>,
    pub mode: String,
    pub latency: Option<u32>,
    pub created_at: String,
}

pub struct ProfileManager {
    storage_path: PathBuf,
}

impl ProfileManager {
    pub fn new() -> Self {
        let storage_path = dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("pc_tunnel_app")
            .join("profiles.json");

        if let Some(parent) = storage_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let mgr = Self { storage_path };
        mgr.ensure_default_profiles();
        mgr
    }

    /// Read profiles from disk or return empty list
    pub fn get_all(&self) -> Vec<Profile> {
        if let Ok(content) = fs::read_to_string(&self.storage_path) {
            if let Ok(profiles) = serde_json::from_str::<Vec<Profile>>(&content) {
                return profiles;
            }
        }
        Vec::new()
    }

    /// Find a profile by id
    pub fn find_by_id(&self, id: &str) -> Option<Profile> {
        self.get_all().into_iter().find(|p| p.id == id)
    }

    /// Save or update a profile
    pub fn save(&self, profile: Profile) -> Result<(), String> {
        let mut profiles = self.get_all();
        if let Some(idx) = profiles.iter().position(|p| p.id == profile.id) {
            profiles[idx] = profile;
        } else {
            profiles.push(profile);
        }
        self.write_profiles(&profiles)
    }

    /// Delete a profile by id
    pub fn delete(&self, id: &str) -> Result<(), String> {
        let mut profiles = self.get_all();
        profiles.retain(|p| p.id != id);
        self.write_profiles(&profiles)
    }

    fn write_profiles(&self, profiles: &[Profile]) -> Result<(), String> {
        let json_str = serde_json::to_string_pretty(profiles)
            .map_err(|e| format!("Failed to serialize profiles: {}", e))?;
        fs::write(&self.storage_path, json_str)
            .map_err(|e| format!("Failed to write profiles to disk: {}", e))?;
        Ok(())
    }

    fn ensure_default_profiles(&self) {
        if !self.storage_path.exists() {
            let _ = self.write_profiles(&[]);
        }
    }

    /// Built-in Morocco *6 & Cloudflare template presets (replace UUID/domain with your own)
    pub fn default_presets(&self) -> Vec<Profile> {
        vec![
            Profile {
                id: "iam-clean-ip-443".to_string(),
                name: "🚀 IAM *6 Golden Clean IP (104.18.37.127:443)".to_string(),
                protocol: "vless".to_string(),
                server: "104.18.37.127".to_string(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                security: "tls".to_string(),
                sni: Some("vpn.example.com".to_string()),
                path: Some("/vless".to_string()),
                host_header: Some("vpn.example.com".to_string()),
                pbk: None,
                sid: None,
                fp: Some("chrome".to_string()),
                raw_payload: None,
                mode: "proxy".to_string(),
                latency: Some(48),
                created_at: "2026-11-15 00:00:00".to_string(),
            },
            Profile {
                id: "orange-reality-443".to_string(),
                name: "🍊 Orange *6 Reality (203.0.113.10:443)".to_string(),
                protocol: "vless".to_string(),
                server: "203.0.113.10".to_string(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                security: "reality".to_string(),
                sni: Some("www.instagram.com".to_string()),
                path: None,
                host_header: None,
                pbk: Some("EXAMPLE_REALITY_PUBLIC_KEY".to_string()),
                sid: Some("1a2b3c4d".to_string()),
                fp: Some("chrome".to_string()),
                raw_payload: None,
                mode: "proxy".to_string(),
                latency: Some(52),
                created_at: "2026-11-15 00:00:00".to_string(),
            },
            Profile {
                id: "cf-domain-vless".to_string(),
                name: "☁️ Cloudflare CDN (vpn.example.com:443)".to_string(),
                protocol: "vless".to_string(),
                server: "vpn.example.com".to_string(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                security: "tls".to_string(),
                sni: Some("vpn.example.com".to_string()),
                path: Some("/vless".to_string()),
                host_header: Some("vpn.example.com".to_string()),
                pbk: None,
                sid: None,
                fp: Some("chrome".to_string()),
                raw_payload: None,
                mode: "tun".to_string(),
                latency: Some(65),
                created_at: "2026-11-15 00:00:00".to_string(),
            },
            Profile {
                id: "oracle-vps-port80".to_string(),
                name: "⚡ VPS Port 80 (SSH-WS HTTP)".to_string(),
                protocol: "vless".to_string(),
                server: "203.0.113.10".to_string(),
                port: 80,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                security: "none".to_string(),
                sni: None,
                path: Some("/vless".to_string()),
                host_header: Some("web.whatsapp.com".to_string()),
                pbk: None,
                sid: None,
                fp: None,
                raw_payload: None,
                mode: "proxy".to_string(),
                latency: Some(55),
                created_at: "2026-11-15 00:00:00".to_string(),
            },
        ]
    }

    /// Converts a unified Profile struct into an executable Sing-box JSON configuration
    pub fn to_singbox_runtime_config(profile: &Profile, mode: TunnelMode) -> Value {
        let mut inbounds = Vec::new();

        match mode {
            TunnelMode::Tun => {
                inbounds.push(json!({
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "wintun-npv",
                    "address": ["172.19.0.1/30"],
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "gvisor",
                    "mtu": 1500
                }));
                inbounds.push(json!({
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10809
                }));
                inbounds.push(json!({
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10808
                }));
            }
            TunnelMode::Proxy => {
                inbounds.push(json!({
                    "type": "mixed",
                    "tag": "mixed-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10809
                }));
                inbounds.push(json!({
                    "type": "socks",
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "listen_port": 10808
                }));
            }
        }

        // Outbound definition by protocol
        let proto = profile.protocol.to_lowercase();
        let mut proxy_outbound = match proto.as_str() {
            "vmess" => json!({
                "type": "vmess",
                "tag": "proxy-out",
                "server": profile.server,
                "server_port": profile.port,
                "uuid": profile.uuid,
                "security": "auto",
                "packet_encoding": "xudp"
            }),
            "trojan" => json!({
                "type": "trojan",
                "tag": "proxy-out",
                "server": profile.server,
                "server_port": profile.port,
                "password": profile.uuid
            }),
            "shadowsocks" => json!({
                "type": "shadowsocks",
                "tag": "proxy-out",
                "server": profile.server,
                "server_port": profile.port,
                "password": profile.uuid,
                "method": "aes-256-gcm"
            }),
            _ => json!({
                "type": "vless",
                "tag": "proxy-out",
                "server": profile.server,
                "server_port": profile.port,
                "uuid": profile.uuid,
                "packet_encoding": "xudp"
            }),
        };

        // TLS / Reality configuration
        if profile.security == "tls" || profile.security == "reality" {
            let mut tls_obj = json!({
                "enabled": true,
                "server_name": profile.sni.clone().unwrap_or_else(|| profile.server.clone()),
                "utls": {
                    "enabled": true,
                    "fingerprint": profile.fp.clone().unwrap_or_else(|| "chrome".to_string())
                }
            });

            if profile.security == "reality" {
                if let (Some(pbk), Some(sid)) = (&profile.pbk, &profile.sid) {
                    tls_obj["reality"] = json!({
                        "enabled": true,
                        "public_key": pbk,
                        "short_id": sid
                    });
                }
            }

            proxy_outbound["tls"] = tls_obj;
        }

        // Transport (WebSocket) configuration
        if let Some(path) = &profile.path {
            let host = profile.host_header.clone().or_else(|| profile.sni.clone()).unwrap_or_default();
            proxy_outbound["transport"] = json!({
                "type": "ws",
                "path": path,
                "headers": {
                    "Host": host
                }
            });
        }

        // Industry-standard mobile/NAT stability: keep TCP sockets alive across *6 spikes
        if let Some(obj) = proxy_outbound.as_object_mut() {
            obj.insert("tcp_keep_alive".to_string(), json!("30s"));
            obj.insert("tcp_keep_alive_interval".to_string(), json!("15s"));
            obj.insert("connect_timeout".to_string(), json!("10s"));
        }

        json!({
            "log": {
                "level": "info",
                "timestamp": true
            },
            "dns": {
                "servers": [
                    {
                        "tag": "remote-dns",
                        "type": "udp",
                        "server": "1.1.1.1",
                        "detour": "proxy-out"
                    },
                    {
                        "tag": "local-dns",
                        "type": "local",
                        "detour": "direct"
                    }
                ]
            },
            "experimental": {
                "clash_api": {
                    "external_controller": "127.0.0.1:9090"
                }
            },
            "inbounds": inbounds,
            "outbounds": [
                proxy_outbound,
                {
                    "type": "direct",
                    "tag": "direct"
                },
                {
                    "type": "block",
                    "tag": "block"
                }
            ],
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "remote-dns",
                "rules": [
                    {
                        "protocol": "dns",
                        "action": "hijack-dns"
                    },
                    {
                        "ip_is_private": true,
                        "outbound": "direct"
                    },
                    {
                        "outbound": "proxy-out"
                    }
                ]
            },
            "experimental": {
                "cache_file": {
                    "enabled": false
                }
            }
        })
    }
    /// Converts a VLESS-WS-TLS Profile into a lightweight nejmax-core JSON configuration.
    pub fn to_nejmax_core_config(profile: &Profile, mode: TunnelMode) -> Value {
        let sni = profile
            .sni
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| profile.server.clone());
        let host = profile
            .host_header
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sni.clone());
        let path = profile
            .path
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/vless".to_string());

        json!({
            "server": profile.server,
            "port": profile.port,
            "uuid": profile.uuid,
            "sni": sni,
            "host": host,
            "path": path,
            "http_port": 10809,
            "socks_port": 10808,
            "tun": mode == TunnelMode::Tun,
            "bypass_domains": Self::load_bypass_domains(),
            "bypass_apps": Self::load_bypass_apps(),
            "split_mode": Self::load_split_mode(),
            "security": profile.security,
            "pbk": profile.pbk.clone().unwrap_or_default(),
            "sid": profile.sid.clone().unwrap_or_default()
        })
    }

    fn split_tunnel_path() -> std::path::PathBuf {
        let mut dir = dirs::data_local_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
        dir.push("NejmaX");
        let _ = std::fs::create_dir_all(&dir);
        dir.push("split_tunnel.json");
        dir
    }

    pub fn load_bypass_domains() -> Vec<String> {
        let path = Self::split_tunnel_path();
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_bypass_domains(domains: &[String]) -> Result<(), String> {
        let cleaned: Vec<String> = domains
            .iter()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty())
            .collect();
        let json = serde_json::to_string_pretty(&cleaned).map_err(|e| e.to_string())?;
        std::fs::write(Self::split_tunnel_path(), json).map_err(|e| e.to_string())
    }

    fn split_tunnel_apps_path() -> std::path::PathBuf {
        let mut dir = dirs::data_local_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
        dir.push("NejmaX");
        let _ = std::fs::create_dir_all(&dir);
        dir.push("split_tunnel_apps.json");
        dir
    }

    pub fn load_bypass_apps() -> Vec<String> {
        let path = Self::split_tunnel_apps_path();
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_bypass_apps(apps: &[String]) -> Result<(), String> {
        let cleaned: Vec<String> = apps
            .iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        let json = serde_json::to_string_pretty(&cleaned).map_err(|e| e.to_string())?;
        std::fs::write(Self::split_tunnel_apps_path(), json).map_err(|e| e.to_string())
    }

    fn split_tunnel_mode_path() -> std::path::PathBuf {
        let mut dir = dirs::data_local_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
        dir.push("NejmaX");
        let _ = std::fs::create_dir_all(&dir);
        dir.push("split_tunnel_mode.txt");
        dir
    }

    pub fn load_split_mode() -> String {
        let s = std::fs::read_to_string(Self::split_tunnel_mode_path())
            .unwrap_or_else(|_| "exclude".to_string());
        if s.trim().eq_ignore_ascii_case("include") {
            "include".to_string()
        } else {
            "exclude".to_string()
        }
    }

    pub fn save_split_mode(mode: &str) -> Result<(), String> {
        let normalized = if mode.trim().eq_ignore_ascii_case("include") {
            "include"
        } else {
            "exclude"
        };
        std::fs::write(Self::split_tunnel_mode_path(), normalized).map_err(|e| e.to_string())
    }

    /// Converts a Reality/VLESS Profile into an executable Xray-core JSON configuration.
    /// Xray-core is used automatically for VLESS Reality profiles because sing-box 1.14
    /// fails Reality verification against Xray servers.
    pub fn to_xray_runtime_config(profile: &Profile) -> Value {
        let sni = profile
            .sni
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "www.instagram.com".to_string());
        let fp = profile
            .fp
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "chrome".to_string());
        let pbk = profile.pbk.clone().unwrap_or_default();
        let sid = profile.sid.clone().unwrap_or_default();
        let flow = "xtls-rprx-vision".to_string();

        json!({
            "log": { "loglevel": "warning" },
            "inbounds": [
                {
                    "tag": "socks-in",
                    "port": 10808,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": { "udp": true }
                },
                {
                    "tag": "http-in",
                    "port": 10809,
                    "listen": "127.0.0.1",
                    "protocol": "http"
                }
            ],
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": profile.server,
                            "port": profile.port,
                            "users": [{
                                "id": profile.uuid,
                                "encryption": "none",
                                "flow": flow
                            }]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "reality",
                        "realitySettings": {
                            "show": false,
                            "fingerprint": fp,
                            "serverName": sni,
                            "publicKey": pbk,
                            "shortId": sid,
                            "spiderX": ""
                        }
                    }
                },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {
                        "type": "field",
                        "ip": ["geoip:private"],
                        "outboundTag": "direct"
                    }
                ]
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_presets_loaded() {
        let mgr = ProfileManager::new();
        let presets = mgr.default_presets();
        assert!(presets.iter().any(|p| p.id.contains("iam-clean-ip")));
        assert!(presets.iter().any(|p| p.id.contains("orange-reality")));
    }

    #[test]
    fn test_tun_runtime_config_generation() {
        let mgr = ProfileManager::new();
        let preset = &mgr.default_presets()[0];
        let config = ProfileManager::to_singbox_runtime_config(preset, TunnelMode::Tun);

        let inbounds = config["inbounds"].as_array().expect("inbounds should be array");
        assert_eq!(inbounds[0]["type"], "tun");
        assert_eq!(inbounds[0]["interface_name"], "wintun-npv");

        let outbounds = config["outbounds"].as_array().expect("outbounds array");
        assert_eq!(outbounds[0]["type"], "vless");
        assert_eq!(outbounds[0]["server"], preset.server);
    }

    #[test]
    fn test_proxy_runtime_config_generation() {
        let mgr = ProfileManager::new();
        let preset = &mgr.default_presets()[1]; // Orange Reality
        let config = ProfileManager::to_singbox_runtime_config(preset, TunnelMode::Proxy);

        let inbounds = config["inbounds"].as_array().expect("inbounds array");
        assert_eq!(inbounds[0]["type"], "mixed");
        assert_eq!(inbounds[0]["listen_port"], 10809);
        assert_eq!(inbounds[1]["type"], "socks");
        assert_eq!(inbounds[1]["listen_port"], 10808);

        // Check reality block
        let outbounds = config["outbounds"].as_array().unwrap();
        assert_eq!(outbounds[0]["tls"]["reality"]["enabled"], true);
    }
}
