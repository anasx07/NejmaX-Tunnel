use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

const SERVICE_ADDR: &str = "127.0.0.1:47891";
const IPC_TOKEN_PATH: &str = r"C:\ProgramData\NejmaX\ipc.token";
const CREATE_NO_WINDOW: u32 = 0x08000000;

fn load_ipc_token() -> Result<String, String> {
    std::fs::read_to_string(IPC_TOKEN_PATH)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("Failed to read service IPC token: {}", e))
}

#[derive(Deserialize)]
struct ServiceResponse {
    ok: bool,
    running: bool,
    error: Option<String>,
    #[serde(default)]
    logs: Option<Vec<String>>,
}

fn send_request(mut payload: serde_json::Value, timeout_ms: u64) -> Result<ServiceResponse, String> {
    let token = load_ipc_token()?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("token".to_string(), json!(token));
    }
    let addr: SocketAddr = SERVICE_ADDR.parse().map_err(|e| format!("{}", e))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms))
        .map_err(|e| format!("Service unreachable: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(5000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));

    let line = format!("{}\n", payload);
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("Failed to write to service: {}", e))?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .map_err(|e| format!("Failed to read from service: {}", e))?;

    serde_json::from_str::<ServiceResponse>(&resp_line)
        .map_err(|e| format!("Invalid service response: {}", e))
}

pub fn is_service_available() -> bool {
    send_request(json!({ "cmd": "status" }), 250)
        .map(|r| r.ok)
        .unwrap_or(false)
}

pub fn service_is_running() -> bool {
    send_request(json!({ "cmd": "status" }), 250)
        .map(|r| r.ok && r.running)
        .unwrap_or(false)
}

pub fn service_drain_logs() -> Vec<String> {
    send_request(json!({ "cmd": "logs" }), 250)
        .ok()
        .and_then(|r| r.logs)
        .unwrap_or_default()
}

pub fn service_start(config_json: &str, use_xray: bool) -> Result<(), String> {
    let resp = send_request(
        json!({
            "cmd": "start",
            "config_json": config_json,
            "use_xray": use_xray
        }),
        500,
    )?;
    if resp.ok {
        Ok(())
    } else {
        Err(resp.error.unwrap_or_else(|| "Service start failed".to_string()))
    }
}

pub fn service_stop() -> Result<(), String> {
    let resp = send_request(json!({ "cmd": "stop" }), 500)?;
    if resp.ok {
        Ok(())
    } else {
        Err(resp.error.unwrap_or_else(|| "Service stop failed".to_string()))
    }
}

pub fn service_kill_switch(
    enable: bool,
    server_ip: Option<&str>,
    server_port: Option<u16>,
) -> Result<(), String> {
    let resp = send_request(
        json!({
            "cmd": "kill_switch",
            "enable": enable,
            "server_ip": server_ip,
            "server_port": server_port
        }),
        500,
    )?;
    if resp.ok {
        Ok(())
    } else {
        Err(resp.error.unwrap_or_else(|| "Service kill_switch failed".to_string()))
    }
}

pub fn find_service_exe() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            for p in [
                parent.join("nejmax-service.exe"),
                parent.join("bin").join("nejmax-service.exe"),
            ] {
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub fn install_service_elevated() -> Result<(), String> {
    let svc_exe = find_service_exe()
        .ok_or_else(|| "nejmax-service.exe not found next to app executable".to_string())?;
    let svc_str = svc_exe.to_string_lossy().to_string();

    let status = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "Start-Process '{}' -ArgumentList '--install' -Verb RunAs -Wait",
                svc_str.replace('\'', "''")
            ),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("Failed to launch UAC prompt: {}", e))?;

    if !status.success() {
        return Err("Service installation was cancelled or failed.".to_string());
    }
    std::thread::sleep(Duration::from_millis(500));
    if is_service_available() {
        Ok(())
    } else {
        Err("Service installed but did not respond on 127.0.0.1:47891".to_string())
    }
}
