//! Tauri IPC Command Handlers
//! Bridges UI frontend actions with the Rust TunnelController, ProfileManager, and Scanner.

use std::sync::Arc;
use serde_json::Value;
use tauri::{AppHandle, State};

use crate::profile::{Profile, ProfileManager};
use crate::scanner::{IpScanner, ScanResult};
use crate::tunnel::{TelemetryCollector, TunnelController, TunnelMode, TunnelState};

pub struct AppTunnelState {
    pub controller: Arc<TunnelController>,
    pub profiles: Arc<ProfileManager>,
}

#[tauri::command]
pub async fn connect(
    state: State<'_, AppTunnelState>,
    app: AppHandle,
    profile_id: Option<String>,
    config_json: Option<String>,
    mode: Option<String>,
) -> Result<(), String> {
    log::info!("IPC: connect requested with profile_id: {:?}, mode: {:?}", profile_id, mode);

    if let Some(ref m) = mode {
        let m_enum = match m.to_lowercase().as_str() {
            "tun" => TunnelMode::Tun,
            "proxy" => TunnelMode::Proxy,
            _ => state.controller.get_mode(),
        };
        state.controller.set_mode(m_enum);
    }

    let (server_ip, server_port, runtime_json, use_xray) = if let Some(custom_json) = config_json {
        let v: Value = serde_json::from_str(&custom_json)
            .map_err(|e| format!("Invalid custom config JSON: {}", e))?;

        if v.get("outbounds").is_some() && v.get("inbounds").is_some() {
            let ip = v["outbounds"][0]["server"].as_str().map(|s| s.to_string());
            let port = v["outbounds"][0]["server_port"].as_u64().map(|p| p as u16);
            (ip, port, custom_json, false)
        } else if let Ok(profile) = serde_json::from_value::<Profile>(v.clone()) {
            let mode = state.controller.get_mode();
            let use_nejmax_core = profile.protocol.eq_ignore_ascii_case("vless");
            let runtime_val = if use_nejmax_core {
                ProfileManager::to_nejmax_core_config(&profile, mode)
            } else {
                ProfileManager::to_singbox_runtime_config(&profile, mode)
            };
            let runtime_str = serde_json::to_string(&runtime_val)
                .map_err(|e| format!("Serialization error: {}", e))?;
            (Some(profile.server), Some(profile.port), runtime_str, false)
        } else {
            return Err("Config JSON is neither a valid runtime config nor a Profile object".to_string());
        }
    } else {
        let all_profiles = state.profiles.get_all();
        let target_profile = if let Some(id) = profile_id {
            all_profiles.into_iter().find(|p| p.id == id)
                .ok_or_else(|| format!("Profile ID not found: {}", id))?
        } else {
            all_profiles.into_iter().next()
                .ok_or_else(|| "No profiles available to connect".to_string())?
        };

        let mode = state.controller.get_mode();
        let use_nejmax_core = target_profile.protocol.eq_ignore_ascii_case("vless");
        let runtime_val = if use_nejmax_core {
            ProfileManager::to_nejmax_core_config(&target_profile, mode)
        } else {
            ProfileManager::to_singbox_runtime_config(&target_profile, mode)
        };
        let runtime_str = serde_json::to_string(&runtime_val)
            .map_err(|e| format!("Serialization error: {}", e))?;

        (Some(target_profile.server), Some(target_profile.port), runtime_str, false)
    };

    state.controller.connect(
        app,
        server_ip.as_deref(),
        server_port,
        &runtime_json,
        use_xray,
    )
}

#[tauri::command]
pub async fn disconnect(
    state: State<'_, AppTunnelState>,
    app: AppHandle,
) -> Result<(), String> {
    log::info!("IPC: disconnect requested");
    state.controller.disconnect(app)
}

#[tauri::command]
pub async fn toggle_mode(
    state: State<'_, AppTunnelState>,
    mode: String,
) -> Result<String, String> {
    log::info!("IPC: toggle_mode requested to {}", mode);
    let new_mode = match mode.to_lowercase().as_str() {
        "tun" => TunnelMode::Tun,
        "proxy" => TunnelMode::Proxy,
        _ => return Err(format!("Invalid mode '{}'. Must be 'tun' or 'proxy'", mode)),
    };
    state.controller.set_mode(new_mode);
    Ok(mode.to_lowercase())
}

#[tauri::command]
pub async fn switch_mode(
    state: State<'_, AppTunnelState>,
    mode: String,
) -> Result<String, String> {
    toggle_mode(state, mode).await
}

#[tauri::command]
pub async fn set_kill_switch(
    state: State<'_, AppTunnelState>,
    enabled: bool,
) -> Result<bool, String> {
    log::info!("IPC: set_kill_switch requested -> {}", enabled);
    state.controller.set_kill_switch(enabled)
}

#[tauri::command]
pub async fn is_service_running() -> bool {
    crate::tunnel::service_client::is_service_available()
}

#[tauri::command]
pub async fn install_background_service() -> Result<(), String> {
    crate::tunnel::service_client::install_service_elevated()
}

#[tauri::command]
pub async fn get_auto_start() -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(run) = hkcu.open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Run") {
        let val: Result<String, _> = run.get_value("NejmaX Tunnel");
        return val.is_ok();
    }
    false
}

#[tauri::command]
pub async fn set_auto_start(enabled: bool) -> Result<bool, String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let run = hkcu
        .open_subkey_with_flags("Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WRITE)
        .map_err(|e| format!("Failed to open Run registry key: {}", e))?;

    if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let val = format!("\"{}\" --minimized", exe.to_string_lossy());
        run.set_value("NejmaX Tunnel", &val)
            .map_err(|e| format!("Failed to enable auto-start: {}", e))?;
        Ok(true)
    } else {
        let _ = run.delete_value("NejmaX Tunnel");
        Ok(false)
    }
}

#[tauri::command]
pub async fn download_update(url: String, version: String) -> Result<String, String> {
    let client = reqwest::Client::builder()
        .user_agent("NejmaX-Desktop")
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Failed to download update: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("Download failed with HTTP {}", resp.status()));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed to read update bytes: {}", e))?;

    let safe_ver: String = version.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.').collect();
    let dest = std::env::temp_dir().join(format!("NejmaX_Update_{}.exe", safe_ver));
    std::fs::write(&dest, &bytes).map_err(|e| format!("Failed to save update installer: {}", e))?;

    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn install_update_and_restart(
    app: AppHandle,
    installer_path: String,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let escaped = installer_path.replace('\'', "''");
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("Start-Process -FilePath '{}' -Verb RunAs", escaped),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to launch elevated updater: {}", e))?;
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new(&installer_path)
            .spawn()
            .map_err(|e| format!("Failed to launch updater: {}", e))?;
    }
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub async fn check_for_updates(repo: String) -> Result<Value, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo.trim());
    let client = reqwest::Client::builder()
        .user_agent("NejmaX-Desktop")
        .timeout(std::time::Duration::from_secs(6))
        .build()
        .map_err(|e| format!("HTTP client error: {}", e))?;

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Update check failed: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub API returned HTTP {}", resp.status()));
    }

    let json: Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid GitHub JSON: {}", e))?;

    let tag = json["tag_name"].as_str().unwrap_or("").trim_start_matches('v').to_string();
    let release_url = json["html_url"].as_str().unwrap_or("").to_string();
    let download_url = json["assets"]
        .as_array()
        .and_then(|arr| {
            arr.iter().find_map(|a| {
                let name = a["name"].as_str()?;
                if name.ends_with("-setup.exe") || name.ends_with(".exe") {
                    a["browser_download_url"].as_str().map(|s| s.to_string())
                } else {
                    None
                }
            })
        })
        .unwrap_or_else(|| release_url.clone());

    let has_update = !tag.is_empty() && tag != current;
    Ok(serde_json::json!({
        "current_version": current,
        "latest_version": if tag.is_empty() { current.clone() } else { tag },
        "has_update": has_update,
        "download_url": download_url,
        "release_url": release_url
    }))
}

#[tauri::command]
pub async fn sync_subscription(
    state: State<'_, AppTunnelState>,
    url: String,
) -> Result<Vec<Profile>, String> {
    use base64::{engine::general_purpose, Engine as _};

    let resp = reqwest::get(&url)
        .await
        .map_err(|e| format!("Failed to fetch subscription: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Subscription server returned HTTP {}", resp.status()));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read subscription body: {}", e))?;

    let decoded_text = if body.contains("://") {
        body
    } else {
        let cleaned = body.trim();
        let bytes = general_purpose::STANDARD
            .decode(cleaned)
            .or_else(|_| general_purpose::URL_SAFE.decode(cleaned))
            .map_err(|e| format!("Failed to decode base64 subscription: {}", e))?;
        String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in subscription: {}", e))?
    };

    let mut imported = Vec::new();
    for line in decoded_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(profile) = import_config(state.clone(), trimmed.to_string()).await {
            imported.push(profile);
        }
    }

    if imported.is_empty() {
        return Err("No valid configs found in subscription.".to_string());
    }
    Ok(imported)
}

#[tauri::command]
pub async fn get_exit_ip() -> Result<String, String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let addr: SocketAddr = "127.0.0.1:10809".parse().map_err(|e| format!("{}", e))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(1500))
        .map_err(|e| format!("Proxy unreachable: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(3500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));

    let req = b"GET http://api.ipify.org HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n";
    stream.write_all(req).map_err(|e| format!("Write failed: {}", e))?;

    let mut buf = String::new();
    let _ = stream.read_to_string(&mut buf);
    if let Some(pos) = buf.find("\r\n\r\n") {
        let body = buf[pos + 4..].trim().to_string();
        if !body.is_empty() && body.len() <= 45 {
            return Ok(body);
        }
    }
    Err("Could not determine exit IP".to_string())
}

#[tauri::command]
pub async fn test_ping(
    state: State<'_, AppTunnelState>,
    target: Option<String>,
) -> Result<u32, String> {
    if state.controller.get_state() == crate::tunnel::TunnelState::Connected {
        return TelemetryCollector::measure_tunnel_ping()
            .ok_or_else(|| "Tunnel ping failed (no response through tunnel)".to_string());
    }
    let host = target.unwrap_or_else(|| "1.1.1.1:443".to_string());
    TelemetryCollector::measure_ping(&host)
}

#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    targets: Vec<String>,
    port: Option<u16>,
    probes: Option<u8>,
    sni: Option<String>,
) -> Result<Vec<ScanResult>, String> {
    let p = probes.unwrap_or(1).clamp(1, 20);
    log::info!(
        "IPC: start_scan requested for {} targets (probes={}, sni={:?})",
        targets.len(),
        p,
        sni
    );
    let results =
        IpScanner::scan_targets_with_options(app, targets, port.unwrap_or(443), p, sni).await;
    Ok(results)
}

#[tauri::command]
pub async fn scan_ips(
    app: AppHandle,
    targets: Vec<String>,
    port: Option<u16>,
) -> Result<Vec<ScanResult>, String> {
    start_scan(app, targets, port, Some(1), None).await
}

#[tauri::command]
pub async fn get_logs(state: State<'_, AppTunnelState>) -> Result<Vec<String>, String> {
    Ok(state.controller.get_logs())
}

#[tauri::command]
pub async fn get_configs(state: State<'_, AppTunnelState>) -> Result<Vec<Profile>, String> {
    Ok(state.profiles.get_all())
}

#[tauri::command]
pub async fn save_config(
    state: State<'_, AppTunnelState>,
    profile: Profile,
) -> Result<(), String> {
    state.profiles.save(profile)
}

#[tauri::command]
pub async fn delete_config(
    state: State<'_, AppTunnelState>,
    id: String,
) -> Result<(), String> {
    state.profiles.delete(&id)
}

#[tauri::command]
pub async fn get_status(state: State<'_, AppTunnelState>) -> Result<Value, String> {
    let mode_str = match state.controller.get_mode() {
        TunnelMode::Proxy => "proxy",
        TunnelMode::Tun => "tun",
    };
    let state_str = match state.controller.get_state() {
        TunnelState::Disconnected => "disconnected",
        TunnelState::Connecting => "connecting",
        TunnelState::Connected => "connected",
        TunnelState::Error(_) => "error",
    };

    Ok(serde_json::json!({
        "state": state_str,
        "mode": mode_str,
        "kill_switch": state.controller.is_kill_switch_enabled(),
    }))
}

#[tauri::command]
pub async fn import_config(
    state: State<'_, AppTunnelState>,
    input: String,
) -> Result<Profile, String> {
    log::info!("IPC: import_config with payload of len {}", input.len());
    let trimmed = input.trim();

    // 1. Try unified parser first
    if let Ok(unified) = crate::parser::parse_config(trimmed) {
        let prof = Profile {
            id: if unified.id.is_empty() { format!("prof-{}", uuid::Uuid::new_v4()) } else { unified.id },
            name: if unified.name.is_empty() { "Imported Config".to_string() } else { unified.name },
            protocol: format!("{:?}", unified.protocol).to_lowercase(),
            server: unified.server,
            port: unified.port,
            uuid: unified.uuid.unwrap_or_default(),
            security: format!("{:?}", unified.security).to_lowercase(),
            sni: unified.sni,
            path: unified.path,
            host_header: unified.host,
            pbk: unified.reality_public_key,
            sid: unified.reality_short_id,
            fp: unified.fingerprint.or_else(|| Some("chrome".to_string())),
            raw_payload: unified.payload.or(unified.raw_source),
            mode: "proxy".to_string(),
            latency: None,
            created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };
        state.profiles.save(prof.clone())?;
        return Ok(prof);
    }

    // 2. If it is a file path on disk, read bytes and parse
    let path = std::path::Path::new(trimmed);
    if path.exists() {
        if let Ok(file_content) = std::fs::read_to_string(path) {
            if let Ok(unified) = crate::parser::parse_config(&file_content) {
                let prof = Profile {
                    id: format!("prof-{}", uuid::Uuid::new_v4()),
                    name: path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or(unified.name),
                    protocol: format!("{:?}", unified.protocol).to_lowercase(),
                    server: unified.server,
                    port: unified.port,
                    uuid: unified.uuid.unwrap_or_default(),
                    security: format!("{:?}", unified.security).to_lowercase(),
                    sni: unified.sni,
                    path: unified.path,
                    host_header: unified.host,
                    pbk: unified.reality_public_key,
                    sid: unified.reality_short_id,
                    fp: unified.fingerprint.or_else(|| Some("chrome".to_string())),
                    raw_payload: unified.payload.or(unified.raw_source),
                    mode: "proxy".to_string(),
                    latency: None,
                    created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                };
                state.profiles.save(prof.clone())?;
                return Ok(prof);
            }
        }
    }

    // 3. Try JSON profile import directly
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(profile) = serde_json::from_str::<Profile>(trimmed) {
            state.profiles.save(profile.clone())?;
            return Ok(profile);
        }
    }

    // 4. Fallback: Parse via legacy URI parser
    if trimmed.starts_with("vless://")
        || trimmed.starts_with("vmess://")
        || trimmed.starts_with("trojan://")
        || trimmed.starts_with("ss://")
    {
        let profile = parse_uri_to_profile(trimmed)?;
        state.profiles.save(profile.clone())?;
        return Ok(profile);
    }

    // Fallback: create custom profile from text
    let new_profile = Profile {
        id: format!("custom-{}", uuid::Uuid::new_v4()),
        name: "Imported Config".to_string(),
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
        raw_payload: Some(input),
        mode: "proxy".to_string(),
        latency: None,
        created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    };

    state.profiles.save(new_profile.clone())?;
    Ok(new_profile)
}

#[tauri::command]
pub fn get_bypass_domains() -> Vec<String> {
    crate::profile::ProfileManager::load_bypass_domains()
}

#[tauri::command]
pub fn set_bypass_domains(domains: Vec<String>) -> Result<(), String> {
    crate::profile::ProfileManager::save_bypass_domains(&domains)
}

#[tauri::command]
pub fn get_bypass_apps() -> Vec<String> {
    crate::profile::ProfileManager::load_bypass_apps()
}

#[tauri::command]
pub fn set_bypass_apps(apps: Vec<String>) -> Result<(), String> {
    crate::profile::ProfileManager::save_bypass_apps(&apps)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RunningApp {
    pub exe: String,
    pub title: String,
}

/// Lists currently open desktop applications (processes that own a visible window), de-duplicated by .exe name.
#[tauri::command]
pub async fn list_running_apps() -> Result<Vec<RunningApp>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let script = "Get-Process | Where-Object { $_.MainWindowTitle -ne '' } | Select-Object ProcessName,MainWindowTitle | ConvertTo-Json -Compress";
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to list running apps: {}", e))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let val: Value = serde_json::from_str(&text).map_err(|e| format!("Invalid process list: {}", e))?;
        let items: Vec<Value> = match val {
            Value::Array(a) => a,
            other => vec![other],
        };
        let mut seen = std::collections::HashSet::new();
        let mut apps = Vec::new();
        for item in items {
            let name = item.get("ProcessName").and_then(|v| v.as_str()).unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            let exe = format!("{}.exe", name);
            if !seen.insert(exe.to_ascii_lowercase()) {
                continue;
            }
            let title = item
                .get("MainWindowTitle")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            apps.push(RunningApp { exe, title });
        }
        apps.sort_by(|a, b| a.exe.to_ascii_lowercase().cmp(&b.exe.to_ascii_lowercase()));
        Ok(apps)
    })
    .await
    .map_err(|e| format!("Task error: {}", e))?
}

/// Opens a native Windows file picker for an executable and returns its file name (e.g. `efootball.exe`).
#[tauri::command]
pub async fn browse_executable() -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'Applications (*.exe)|*.exe'; $d.Title = 'Select application'; if ($d.ShowDialog() -eq 'OK') { Split-Path $d.FileName -Leaf }";
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to open file picker: {}", e))?;
        let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(if name.is_empty() { None } else { Some(name) })
    })
    .await
    .map_err(|e| format!("Task error: {}", e))?
}

#[tauri::command]
pub fn get_split_mode() -> String {
    crate::profile::ProfileManager::load_split_mode()
}

#[tauri::command]
pub fn set_split_mode(mode: String) -> Result<(), String> {
    crate::profile::ProfileManager::save_split_mode(&mode)
}

fn parse_uri_to_profile(raw: &str) -> Result<Profile, String> {
    use url::Url;
    let url = Url::parse(raw).map_err(|e| format!("Invalid URL: {}", e))?;

    let host = url.host_str().unwrap_or("127.0.0.1").to_string();
    let port = url.port().unwrap_or(443);
    let uuid = url.username().to_string();
    let name = url.fragment().unwrap_or("Imported URI").to_string();

    let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    let security = query.get("security").cloned().unwrap_or_else(|| "tls".to_string());
    let sni = query.get("sni").cloned().or_else(|| query.get("host").cloned());
    let path = query.get("path").cloned();
    let pbk = query.get("pbk").cloned();
    let sid = query.get("sid").cloned();
    let fp = query.get("fp").cloned().or_else(|| Some("chrome".to_string()));

    Ok(Profile {
        id: format!("uri-{}", uuid::Uuid::new_v4()),
        name,
        protocol: url.scheme().to_string(),
        server: host,
        port,
        uuid,
        security,
        sni,
        path,
        host_header: query.get("host").cloned(),
        pbk,
        sid,
        fp,
        raw_payload: None,
        mode: "proxy".to_string(),
        latency: None,
        created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    })
}
