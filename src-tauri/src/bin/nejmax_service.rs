use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

const SERVICE_NAME: &str = "NejmaXService";
const SERVICE_ADDR: &str = "127.0.0.1:47891";
const IPC_TOKEN_PATH: &str = r"C:\ProgramData\NejmaX\ipc.token";
const CREATE_NO_WINDOW: u32 = 0x08000000;
const RULE_PREFIX: &str = "NEJMAX_KILLSWITCH_";

static KILL_SWITCH_ACTIVE: AtomicBool = AtomicBool::new(false);

fn init_ipc_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);
    let path = PathBuf::from(IPC_TOKEN_PATH);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&path, &token);
    token
}

#[derive(Deserialize)]
struct ServiceEnvelope {
    token: String,
    #[serde(flatten)]
    req: ServiceRequest,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ServiceRequest {
    Status,
    Logs,
    Start {
        config_json: String,
        use_xray: bool,
    },
    Stop,
    KillSwitch {
        enable: bool,
        server_ip: Option<String>,
        server_port: Option<u16>,
    },
}

#[derive(Serialize)]
struct ServiceResponse {
    ok: bool,
    running: bool,
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logs: Option<Vec<String>>,
}

struct ServiceStateInner {
    child: Option<Child>,
    temp_config: Option<PathBuf>,
    logs: Arc<Mutex<Vec<String>>>,
}

define_windows_service!(ffi_service_main, service_main);

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--install") {
        if let Err(e) = install_service() {
            eprintln!("Failed to install service: {}", e);
            std::process::exit(1);
        }
        println!("NejmaXService installed and started successfully.");
        return;
    }
    if args.iter().any(|a| a == "--uninstall") {
        if let Err(e) = uninstall_service() {
            eprintln!("Failed to uninstall service: {}", e);
            std::process::exit(1);
        }
        println!("NejmaXService uninstalled successfully.");
        return;
    }

    if let Err(e) = service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        eprintln!("Service dispatcher error: {:?}", e);
    }
}

fn install_service() -> Result<(), String> {
    let exe_path = env::current_exe().map_err(|e| e.to_string())?;
    let bin_path = format!("\"{}\"", exe_path.to_string_lossy());

    let _ = Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(Duration::from_millis(400));
    let _ = Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(Duration::from_millis(400));

    let out = Command::new("sc.exe")
        .args([
            "create",
            SERVICE_NAME,
            "binPath=",
            &bin_path,
            "start=",
            "auto",
            "DisplayName=",
            "NejmaX Tunnel Service",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("sc create failed: {}", e))?;

    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stdout).to_string());
    }

    let start_out = Command::new("sc.exe")
        .args(["start", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("sc start failed: {}", e))?;

    if !start_out.status.success() {
        return Err(String::from_utf8_lossy(&start_out.stdout).to_string());
    }
    Ok(())
}

fn uninstall_service() -> Result<(), String> {
    let _ = Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(Duration::from_millis(400));
    let out = Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("sc delete failed: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stdout).to_string());
    }
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                let _ = tx.send(false);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Shutdown => {
                let _ = tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
        Ok(h) => h,
        Err(_) => return,
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    let state = Arc::new(Mutex::new(ServiceStateInner {
        child: None,
        temp_config: None,
        logs: Arc::new(Mutex::new(Vec::new())),
    }));

    let ipc_token = Arc::new(init_ipc_token());
    let listener_state = state.clone();
    let listener_token = ipc_token.clone();
    std::thread::spawn(move || {
        if let Ok(listener) = TcpListener::bind(SERVICE_ADDR) {
            for stream in listener.incoming().flatten() {
                let s = listener_state.clone();
                let t = listener_token.clone();
                std::thread::spawn(move || handle_client(stream, s, t));
            }
        }
    });

    let is_shutdown = rx.recv().unwrap_or(false);

    // Cleanup on service stop. Skip spawning netsh.exe during Windows Shutdown/Restart
    // (or when Kill Switch was never enabled) to prevent the `netsh.exe - Application Error` popup.
    stop_child(&state);
    if !is_shutdown && KILL_SWITCH_ACTIVE.load(Ordering::Relaxed) {
        let _ = disable_kill_switch();
    }

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

fn is_child_running(state: &Arc<Mutex<ServiceStateInner>>) -> bool {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut child) = guard.child {
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                guard.child = None;
                false
            }
        }
    } else {
        false
    }
}

fn stop_child(state: &Arc<Mutex<ServiceStateInner>>) {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut child) = guard.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Some(path) = guard.temp_config.take() {
        let _ = fs::remove_file(path);
    }
    // Always clean up TUN split-default routes on disconnect/stop
    for gw in ["198.18.0.2", "172.19.0.2"] {
        let _ = Command::new("route")
            .args(["delete", "0.0.0.0", "mask", "128.0.0.0", gw])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("route")
            .args(["delete", "128.0.0.0", "mask", "128.0.0.0", gw])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

fn find_core_bin(use_xray: bool, is_nejmax_core: bool) -> Option<PathBuf> {
    let name = if is_nejmax_core {
        "nejmax-core.exe"
    } else if use_xray {
        "xray.exe"
    } else {
        "sing-box.exe"
    };
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            let p1 = parent.join("bin").join(name);
            if p1.exists() {
                return Some(p1);
            }
            let p2 = parent.join(name);
            if p2.exists() {
                return Some(p2);
            }
        }
    }
    None
}

fn disable_kill_switch() -> Result<(), String> {
    KILL_SWITCH_ACTIVE.store(false, Ordering::Relaxed);
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "set",
            "allprofiles",
            "firewallpolicy",
            "blockinbound,allowoutbound",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    for suffix in ["BLOCK_ALL", "ALLOW_VPN", "ALLOW_LOCAL", "ALLOW_TUN"] {
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={}{}", RULE_PREFIX, suffix),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    Ok(())
}

fn enable_kill_switch(server_ip: Option<&str>, server_port: Option<u16>) -> Result<(), String> {
    let _ = disable_kill_switch();
    KILL_SWITCH_ACTIVE.store(true, Ordering::Relaxed);
    if let Some(ip) = server_ip {
        let port_str = server_port.unwrap_or(443).to_string();
        let _ = Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}ALLOW_VPN", RULE_PREFIX),
                "dir=out",
                "action=allow",
                &format!("remoteip={}", ip),
                "protocol=TCP",
                &format!("remoteport={}", port_str),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={}ALLOW_LOCAL", RULE_PREFIX),
            "dir=out",
            "action=allow",
            "remoteip=127.0.0.0/8,192.168.0.0/16,172.16.0.0/12,10.0.0.0/8",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={}ALLOW_TUN", RULE_PREFIX),
            "dir=out",
            "action=allow",
            "localip=198.18.0.1",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "set",
            "allprofiles",
            "firewallpolicy",
            "blockinbound,blockoutbound",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    Ok(())
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<ServiceStateInner>>, ipc_token: Arc<String>) {
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }

    let parsed = match serde_json::from_str::<ServiceEnvelope>(&line) {
        Ok(env) if env.token == *ipc_token => Ok(env.req),
        Ok(_) => Err("Unauthorized IPC token".to_string()),
        Err(e) => Err(format!("Invalid request: {}", e)),
    };

    let resp = match parsed {
        Ok(ServiceRequest::Status) => ServiceResponse {
            ok: true,
            running: is_child_running(&state),
            error: None,
            logs: None,
        },
        Ok(ServiceRequest::Logs) => {
            let drained = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                let mut l = guard.logs.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *l)
            };
            ServiceResponse {
                ok: true,
                running: is_child_running(&state),
                error: None,
                logs: Some(drained),
            }
        }
        Ok(ServiceRequest::Stop) => {
            stop_child(&state);
            ServiceResponse {
                ok: true,
                running: false,
                error: None,
                logs: None,
            }
        }
        Ok(ServiceRequest::KillSwitch {
            enable,
            server_ip,
            server_port,
        }) => {
            let res = if enable {
                enable_kill_switch(server_ip.as_deref(), server_port)
            } else {
                disable_kill_switch()
            };
            ServiceResponse {
                ok: res.is_ok(),
                running: is_child_running(&state),
                error: res.err(),
                logs: None,
            }
        }
        Ok(ServiceRequest::Start {
            config_json,
            use_xray,
        }) => {
            stop_child(&state);
            let cfg_path = env::temp_dir().join("nejmax_service_config.json");
            let is_nejmax_core = config_json.contains("\"http_port\"") && config_json.contains("\"socks_port\"");
            if let Err(e) = fs::write(&cfg_path, &config_json) {
                ServiceResponse {
                    ok: false,
                    running: false,
                    error: Some(format!("Failed to write config: {}", e)),
                    logs: None,
                }
            } else if let Some(bin) = find_core_bin(use_xray, is_nejmax_core) {
                let mut cmd = Command::new(&bin);
                if let Some(p) = bin.parent() {
                    cmd.current_dir(p);
                }
                cmd.args(["run", "-c", &cfg_path.to_string_lossy()]);
                cmd.creation_flags(CREATE_NO_WINDOW);
                cmd.stdout(Stdio::piped());
                cmd.stderr(Stdio::piped());
                match cmd.spawn() {
                    Ok(mut child) => {
                        let logs_arc = state.lock().unwrap_or_else(|e| e.into_inner()).logs.clone();
                        if let Some(stdout) = child.stdout.take() {
                            let l = logs_arc.clone();
                            std::thread::spawn(move || {
                                for line in BufReader::new(stdout).lines().flatten() {
                                    let mut guard = l.lock().unwrap_or_else(|e| e.into_inner());
                                    if guard.len() >= 200 { guard.remove(0); }
                                    guard.push(line);
                                }
                            });
                        }
                        if let Some(stderr) = child.stderr.take() {
                            let l = logs_arc.clone();
                            std::thread::spawn(move || {
                                for line in BufReader::new(stderr).lines().flatten() {
                                    let mut guard = l.lock().unwrap_or_else(|e| e.into_inner());
                                    if guard.len() >= 200 { guard.remove(0); }
                                    guard.push(line);
                                }
                            });
                        }
                        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                        guard.child = Some(child);
                        guard.temp_config = Some(cfg_path);
                        ServiceResponse {
                            ok: true,
                            running: true,
                            error: None,
                            logs: None,
                        }
                    }
                    Err(e) => ServiceResponse {
                        ok: false,
                        running: false,
                        error: Some(format!("Failed to spawn core: {}", e)),
                        logs: None,
                    },
                }
            } else {
                ServiceResponse {
                    ok: false,
                    running: false,
                    error: Some("Core binary (nejmax-core.exe / sing-box.exe) not found".to_string()),
                    logs: None,
                }
            }
        }
        Err(e) => ServiceResponse {
            ok: false,
            running: is_child_running(&state),
            error: Some(format!("Invalid request: {}", e)),
            logs: None,
        },
    };

    if let Ok(json) = serde_json::to_string(&resp) {
        let _ = stream.write_all(json.as_bytes());
        let _ = stream.write_all(b"\n");
    }
}
