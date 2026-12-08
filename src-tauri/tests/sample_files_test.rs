use pc_tunnel_app_lib::parser::{
    parse_config, parse_http_custom, to_sing_box_config, to_xray_config, Protocol,
};
use std::fs;

#[test]
fn test_orange_wireguard_conf() {
    let path = r"d:\DEV\Internet\Npv Tunnel\Orange6_Wireguard.conf";
    let content = fs::read_to_string(path).expect("Failed to read Orange6_Wireguard.conf");
    let cfg = parse_config(&content).expect("Failed to parse Orange6_Wireguard.conf");

    println!("\n=== Orange6_Wireguard.conf ===");
    println!("Protocol: {:?}", cfg.protocol);
    println!("Server: {}:{}", cfg.server, cfg.port);
    println!("Local Address: {:?}", cfg.wg_local_address);
    println!("Public Key: {:?}", cfg.wg_peer_public_key);
    println!("MTU: {:?}", cfg.wg_mtu);

    assert_eq!(cfg.protocol, Protocol::Wireguard);
    assert_eq!(cfg.server, "129.151.239.97");
    assert_eq!(cfg.port, 1194);
    assert!(cfg.wg_private_key.is_some());
    assert!(cfg.wg_peer_public_key.is_some());

    // Verify runtime translation
    let sing_box_tun = to_sing_box_config(&cfg, true, 2080);
    assert!(sing_box_tun["inbounds"].as_array().unwrap().iter().any(|i| i["type"] == "tun"));
    assert_eq!(sing_box_tun["outbounds"][0]["type"], "wireguard");
    assert_eq!(sing_box_tun["outbounds"][0]["server"], "129.151.239.97");

    let sing_box_proxy = to_sing_box_config(&cfg, false, 2080);
    assert!(!sing_box_proxy["inbounds"].as_array().unwrap().iter().any(|i| i["type"] == "tun"));
    println!("Wireguard Sing-box config generation: PASSED");
}

#[test]
fn test_darktunnel_input() {
    let path = r"C:\Users\anasr\.gemini\antigravity\brain\ff6b5c6f-cde3-4393-a4a5-aa9830163776\scratch\dark_input.txt";
    let content = fs::read_to_string(path).expect("Failed to read dark_input.txt");
    let cfg = parse_config(&content).expect("Failed to parse dark_input.txt");

    println!("\n=== dark_input.txt ===");
    println!("Name: {}", cfg.name);
    println!("Protocol: {:?}", cfg.protocol);
    println!("Server: {}:{}", cfg.server, cfg.port);
    println!("Security: {:?}", cfg.security);
    println!("Transport: {:?}", cfg.transport);
    println!("SNI: {:?}", cfg.sni);

    assert_eq!(cfg.protocol, Protocol::Vless);
    assert!(!cfg.server.is_empty());
    assert!(cfg.port > 0);
    assert!(cfg.uuid.is_some());

    // Verify runtime translation
    let sing_box_tun = to_sing_box_config(&cfg, true, 2080);
    assert!(sing_box_tun["inbounds"].as_array().unwrap().iter().any(|i| i["type"] == "tun"));
    assert_eq!(sing_box_tun["outbounds"][0]["type"], "vless");

    let xray_cfg = to_xray_config(&cfg, 10808, 10809);
    assert_eq!(xray_cfg["outbounds"][0]["protocol"], "vless");
    println!("DarkTunnel runtime config generation: PASSED");
}

#[test]
fn test_orange_hc() {
    let path = r"c:\Users\anasr\Downloads\Telegram Desktop\orange.hc";
    let bytes = fs::read(path).expect("Failed to read orange.hc");

    let res = parse_http_custom(&bytes);
    match res {
        Ok(cfg) => {
            println!("\n=== orange.hc ===");
            println!("Protocol: {:?}", cfg.protocol);
            println!("Server: {}:{}", cfg.server, cfg.port);
            println!("Payload: {:?}", cfg.payload);
            let sb = to_sing_box_config(&cfg, true, 2080);
            assert!(sb["outbounds"].as_array().unwrap().len() > 0);
            println!("orange.hc parse: PASSED");
        }
        Err(e) => {
            println!("orange.hc parse error: {}", e);
            panic!("orange.hc failed to parse: {}", e);
        }
    }
}

#[test]
fn test_inwiorangeiam_hc() {
    let path = r"c:\Users\anasr\Downloads\Telegram Desktop\inwiorangeiam.hc";
    let bytes = fs::read(path).expect("Failed to read inwiorangeiam.hc");

    let res = parse_http_custom(&bytes);
    match res {
        Ok(cfg) => {
            println!("\n=== inwiorangeiam.hc ===");
            println!("Protocol: {:?}", cfg.protocol);
            println!("Server: {}:{}", cfg.server, cfg.port);
            println!("Payload: {:?}", cfg.payload);
            let sb = to_sing_box_config(&cfg, true, 2080);
            assert!(sb["outbounds"].as_array().unwrap().len() > 0);
            println!("inwiorangeiam.hc parse: PASSED");
        }
        Err(e) => {
            println!("inwiorangeiam.hc parse error: {}", e);
            panic!("inwiorangeiam.hc failed to parse: {}", e);
        }
    }
}
