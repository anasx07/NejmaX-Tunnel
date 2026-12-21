pub mod commands;
pub mod parser;
pub mod profile;
pub mod scanner;
pub mod tunnel;

use std::sync::Arc;
use commands::AppTunnelState;
use profile::ProfileManager;
use tunnel::TunnelController;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .try_init();

    log::info!("Starting Universal PC Tunnel client backend...");

    let controller = Arc::new(TunnelController::new());
    let profiles = Arc::new(ProfileManager::new());
    let app_state = AppTunnelState {
        controller: controller.clone(),
        profiles,
    };

    let controller_cleanup = controller.clone();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(app_state)
        .setup(|app| {
            use tauri::menu::{Menu, MenuItem};
            use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
            use tauri::Manager;

            let show_i = MenuItem::with_id(app, "show", "Show NejmaX Tunnel", true, None::<&str>)?;
            let disc_i = MenuItem::with_id(app, "disconnect", "Disconnect", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &disc_i, &quit_i])?;

            let mut builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("NejmaX Tunnel")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                    "disconnect" => {
                        let state = app.state::<AppTunnelState>();
                        let _ = state.controller.disconnect(app.clone());
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                builder = builder.icon(icon.clone());
            }
            let _ = builder.build(app)?;
            if std::env::args().any(|a| a == "--minimized") {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::connect,
            commands::disconnect,
            commands::toggle_mode,
            commands::switch_mode,
            commands::set_kill_switch,
            commands::is_service_running,
            commands::install_background_service,
            commands::get_exit_ip,
            commands::sync_subscription,
            commands::check_for_updates,
            commands::download_update,
            commands::install_update_and_restart,
            commands::get_auto_start,
            commands::set_auto_start,
            commands::get_bypass_domains,
            commands::set_bypass_domains,
            commands::get_bypass_apps,
            commands::set_bypass_apps,
            commands::list_running_apps,
            commands::browse_executable,
            commands::get_split_mode,
            commands::set_split_mode,
            commands::test_ping,
            commands::start_scan,
            commands::scan_ips,
            commands::get_logs,
            commands::get_configs,
            commands::save_config,
            commands::delete_config,
            commands::get_status,
            commands::import_config,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(move |app_handle, event| {
            use tauri::Manager;
            match event {
                tauri::RunEvent::WindowEvent {
                    label,
                    event: tauri::WindowEvent::CloseRequested { api, .. },
                    ..
                } if label == "main" => {
                    if let Some(win) = app_handle.get_webview_window("main") {
                        let _ = win.hide();
                    }
                    api.prevent_close();
                }
                tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit => {
                    log::info!("Application exiting: restoring all network settings and proxy...");
                    controller_cleanup.cleanup();
                }
                _ => {}
            }
        });
}
