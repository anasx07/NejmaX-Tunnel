use pc_tunnel_app_lib::parser::{parse_config, to_sing_box_config, Protocol};

#[test]
fn test_wireguard_sample_conf() {
    let content = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 203.0.113.10:1194
AllowedIPs = 0.0.0.0/0
"#;
    let cfg = parse_config(content).expect("Failed to parse sample WireGuard config");

    assert_eq!(cfg.protocol, Protocol::Wireguard);
    assert_eq!(cfg.server, "203.0.113.10");
    assert_eq!(cfg.port, 1194);
    assert!(cfg.wg_private_key.is_some());
    assert!(cfg.wg_peer_public_key.is_some());

    let sing_box_tun = to_sing_box_config(&cfg, true, 2080);
    assert!(sing_box_tun["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["type"] == "tun"));
    assert_eq!(sing_box_tun["outbounds"][0]["type"], "wireguard");
    assert_eq!(sing_box_tun["outbounds"][0]["server"], "203.0.113.10");

    let sing_box_proxy = to_sing_box_config(&cfg, false, 2080);
    assert!(!sing_box_proxy["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["type"] == "tun"));
}
