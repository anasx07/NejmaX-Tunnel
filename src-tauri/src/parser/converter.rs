use super::unified::{Protocol, SecurityType, TransportType, UnifiedConfig};
use serde_json::json;

pub fn to_sing_box_config(
    cfg: &UnifiedConfig,
    is_tun: bool,
    mixed_port: u16,
) -> serde_json::Value {
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": "127.0.0.1",
        "listen_port": mixed_port,
    })];

    if is_tun {
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "wintun-npv",
            "address": ["172.19.0.1/30"],
            "auto_route": true,
            "strict_route": true,
            "stack": "gvisor",
        }));
    }

    let proxy_outbound = build_sing_box_outbound(cfg);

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
                    "detour": "proxy"
                },
                {
                    "tag": "local-dns",
                    "type": "local",
                    "detour": "direct"
                }
            ]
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
                    "outbound": "proxy"
                }
            ]
        }
    })
}

fn build_sing_box_outbound(cfg: &UnifiedConfig) -> serde_json::Value {
    match cfg.protocol {
        Protocol::Vless => {
            let mut outbound = json!({
                "type": "vless",
                "tag": "proxy",
                "server": cfg.server,
                "server_port": cfg.port,
                "uuid": cfg.uuid.clone().unwrap_or_default(),
                "packet_encoding": "xudp",
            });

            if cfg.security == SecurityType::Tls || cfg.security == SecurityType::Reality {
                let mut tls_obj = json!({
                    "enabled": true,
                    "server_name": cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
                    "insecure": cfg.allow_insecure
                });

                if !cfg.alpn.is_empty() {
                    tls_obj["alpn"] = json!(cfg.alpn);
                }

                if cfg.security == SecurityType::Reality {
                    let mut reality_obj = json!({
                        "enabled": true,
                        "public_key": cfg.reality_public_key.clone().unwrap_or_default()
                    });
                    if let Some(ref sid) = cfg.reality_short_id {
                        reality_obj["short_id"] = json!(sid);
                    }
                    tls_obj["reality"] = reality_obj;
                    outbound["flow"] = json!("xtls-rprx-vision");
                }

                outbound["tls"] = tls_obj;
            }

            if cfg.transport == TransportType::Ws {
                outbound["transport"] = json!({
                    "type": "ws",
                    "path": cfg.path.clone().unwrap_or_else(|| "/".to_string()),
                    "headers": cfg.headers
                });
            } else if cfg.transport == TransportType::Grpc {
                outbound["transport"] = json!({
                    "type": "grpc",
                    "service_name": cfg.grpc_service_name.clone().unwrap_or_default()
                });
            }

            outbound
        }

        Protocol::Vmess => {
            let mut outbound = json!({
                "type": "vmess",
                "tag": "proxy",
                "server": cfg.server,
                "server_port": cfg.port,
                "uuid": cfg.uuid.clone().unwrap_or_default(),
                "security": cfg.cipher.clone().unwrap_or_else(|| "auto".to_string()),
                "packet_encoding": "xudp",
            });

            if cfg.security == SecurityType::Tls {
                outbound["tls"] = json!({
                    "enabled": true,
                    "server_name": cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
                    "insecure": cfg.allow_insecure
                });
            }

            if cfg.transport == TransportType::Ws {
                outbound["transport"] = json!({
                    "type": "ws",
                    "path": cfg.path.clone().unwrap_or_else(|| "/".to_string()),
                    "headers": cfg.headers
                });
            }

            outbound
        }

        Protocol::Trojan => {
            let mut outbound = json!({
                "type": "trojan",
                "tag": "proxy",
                "server": cfg.server,
                "server_port": cfg.port,
                "password": cfg.password.clone().unwrap_or_default(),
                "tls": {
                    "enabled": true,
                    "server_name": cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
                    "insecure": cfg.allow_insecure
                }
            });

            if cfg.transport == TransportType::Ws {
                outbound["transport"] = json!({
                    "type": "ws",
                    "path": cfg.path.clone().unwrap_or_else(|| "/".to_string()),
                    "headers": cfg.headers
                });
            }

            outbound
        }

        Protocol::Shadowsocks => json!({
            "type": "shadowsocks",
            "tag": "proxy",
            "server": cfg.server,
            "server_port": cfg.port,
            "method": cfg.cipher.clone().unwrap_or_else(|| "aes-256-gcm".to_string()),
            "password": cfg.password.clone().unwrap_or_default()
        }),

        Protocol::Wireguard | Protocol::FalconTunnel => {
            let mut outbound = json!({
                "type": "wireguard",
                "tag": "proxy",
                "server": cfg.server,
                "server_port": cfg.port,
                "local_address": if cfg.wg_local_address.is_empty() {
                    vec!["10.66.66.2/24".to_string()]
                } else {
                    cfg.wg_local_address.clone()
                },
                "private_key": cfg.wg_private_key.clone().unwrap_or_default(),
                "peer_public_key": cfg.wg_peer_public_key.clone().unwrap_or_default(),
            });

            if let Some(ref psk) = cfg.wg_preshared_key {
                outbound["pre_shared_key"] = json!(psk);
            }
            if let Some(mtu) = cfg.wg_mtu {
                outbound["mtu"] = json!(mtu);
            }
            if let Some(reserved) = cfg.wg_reserved {
                outbound["reserved"] = json!(reserved);
            }

            outbound
        }

        Protocol::Ssh => json!({
            "type": "direct",
            "tag": "proxy"
        }),
    }
}

pub fn to_xray_config(
    cfg: &UnifiedConfig,
    socks_port: u16,
    http_port: u16,
) -> serde_json::Value {
    let outbound = build_xray_outbound(cfg);

    json!({
        "log": {
            "loglevel": "warning"
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "port": socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": true
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls"]
                }
            },
            {
                "tag": "http-in",
                "port": http_port,
                "listen": "127.0.0.1",
                "protocol": "http",
                "settings": {
                    "timeout": 300
                }
            }
        ],
        "outbounds": [
            outbound,
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {}
            },
            {
                "tag": "block",
                "protocol": "blackhole",
                "settings": {}
            }
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "ip": ["geoip:private"],
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "proxy"
                }
            ]
        }
    })
}

fn build_xray_outbound(cfg: &UnifiedConfig) -> serde_json::Value {
    let mut stream_settings = json!({});

    if cfg.security == SecurityType::Tls {
        stream_settings["security"] = json!("tls");
        let mut tls = json!({
            "serverName": cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
            "allowInsecure": cfg.allow_insecure
        });
        if !cfg.alpn.is_empty() {
            tls["alpn"] = json!(cfg.alpn);
        }
        if let Some(ref fp) = cfg.fingerprint {
            tls["fingerprint"] = json!(fp);
        }
        stream_settings["tlsSettings"] = tls;
    } else if cfg.security == SecurityType::Reality {
        stream_settings["security"] = json!("reality");
        let mut reality = json!({
            "serverName": cfg.sni.clone().unwrap_or_else(|| cfg.server.clone()),
            "publicKey": cfg.reality_public_key.clone().unwrap_or_default(),
            "shortId": cfg.reality_short_id.clone().unwrap_or_default()
        });
        if let Some(ref spx) = cfg.reality_spider_x {
            reality["spiderX"] = json!(spx);
        }
        if let Some(ref fp) = cfg.fingerprint {
            reality["fingerprint"] = json!(fp);
        }
        stream_settings["realitySettings"] = reality;
    }

    match cfg.transport {
        TransportType::Ws => {
            stream_settings["network"] = json!("ws");
            let mut ws = json!({
                "path": cfg.path.clone().unwrap_or_else(|| "/".to_string())
            });
            if !cfg.headers.is_empty() {
                ws["headers"] = json!(cfg.headers);
            }
            stream_settings["wsSettings"] = ws;
        }
        TransportType::Grpc => {
            stream_settings["network"] = json!("grpc");
            stream_settings["grpcSettings"] = json!({
                "serviceName": cfg.grpc_service_name.clone().unwrap_or_default(),
                "multiMode": false
            });
        }
        _ => {
            stream_settings["network"] = json!("tcp");
        }
    }

    match cfg.protocol {
        Protocol::Vless => {
            let mut user_obj = json!({
                "id": cfg.uuid.clone().unwrap_or_default(),
                "encryption": "none"
            });
            if cfg.security == SecurityType::Reality {
                user_obj["flow"] = json!("xtls-rprx-vision");
            }

            json!({
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": cfg.server,
                            "port": cfg.port,
                            "users": [user_obj]
                        }
                    ]
                },
                "streamSettings": stream_settings
            })
        }

        Protocol::Vmess => json!({
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": cfg.server,
                        "port": cfg.port,
                        "users": [
                            {
                                "id": cfg.uuid.clone().unwrap_or_default(),
                                "alterId": 0,
                                "security": cfg.cipher.clone().unwrap_or_else(|| "auto".to_string())
                            }
                        ]
                    }
                ]
            },
            "streamSettings": stream_settings
        }),

        Protocol::Trojan => json!({
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": cfg.server,
                        "port": cfg.port,
                        "password": cfg.password.clone().unwrap_or_default()
                    }
                ]
            },
            "streamSettings": stream_settings
        }),

        Protocol::Shadowsocks => json!({
            "tag": "proxy",
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": cfg.server,
                        "port": cfg.port,
                        "method": cfg.cipher.clone().unwrap_or_else(|| "aes-256-gcm".to_string()),
                        "password": cfg.password.clone().unwrap_or_default()
                    }
                ]
            }
        }),

        Protocol::Wireguard | Protocol::FalconTunnel => json!({
            "tag": "proxy",
            "protocol": "wireguard",
            "settings": {
                "secretKey": cfg.wg_private_key.clone().unwrap_or_default(),
                "address": cfg.wg_local_address.clone(),
                "peers": [
                    {
                        "publicKey": cfg.wg_peer_public_key.clone().unwrap_or_default(),
                        "endpoint": format!("{}:{}", cfg.server, cfg.port)
                    }
                ]
            }
        }),

        Protocol::Ssh => json!({
            "tag": "proxy",
            "protocol": "freedom"
        }),
    }
}
