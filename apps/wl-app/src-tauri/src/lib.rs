pub mod commands;
pub mod desktop_integration;
pub mod single_instance;
pub mod state;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(debug_assertions)]
use specta_typescript::Typescript;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager};
use tauri_specta::{collect_commands, Builder};

use wl_core::BusEvent;

use crate::state::AppState;

/// Build the `tauri-specta` v2 builder registering every command across
/// `net_*`, `traffic_*`, `ssh_*`, `ai_*`, and `sys_*`.
pub fn specta_builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new().commands(collect_commands![
        commands::net::net_get_snapshot,
        commands::net::net_set_connected,
        commands::net::net_set_system_proxy,
        commands::net::net_set_tun_enabled,
        commands::net::net_select_route,
        commands::net::net_set_routing_mode,
        commands::net::net_benchmark_routes,
        commands::net::net_import_subscription,
        commands::net::net_refresh_subscription,
        commands::net::net_delete_subscription,
        commands::traffic::traffic_subscribe,
        commands::traffic::traffic_set_ui_visibility,
        commands::traffic::traffic_override_policy,
        commands::traffic::traffic_list_rules,
        commands::traffic::traffic_toggle_rule,
        commands::traffic::traffic_add_rule,
        commands::traffic::traffic_delete_rule,
        commands::traffic::traffic_run_diagnostics,
        commands::ssh::ssh_list_servers,
        commands::ssh::ssh_verify_host_key,
        commands::ssh::ssh_update_server,
        commands::ssh::ssh_remove_server,
        commands::ssh::ssh_refresh_telemetry,
        commands::ssh::ssh_reload_service,
        commands::ssh::ssh_pty_open,
        commands::ssh::ssh_pty_write,
        commands::ssh::ssh_pty_resize,
        commands::ssh::ssh_pty_close,
        commands::ssh::ssh_pty_capture_context,
        commands::ai::ai_list_sessions,
        commands::ai::ai_create_session,
        commands::ai::ai_send_prompt,
        commands::ai::ai_approve_plan,
        commands::ai::ai_cancel_plan,
        commands::ai::ai_abort_running_plan,
        commands::ai::ai_deploy_dual_path_node,
        commands::ai::ai_upsert_provider,
        commands::ai::ai_delete_provider,
        commands::ai::ai_test_provider,
        commands::sys::sys_get_settings,
        commands::sys::sys_list_configured_secrets,
        commands::sys::sys_update_settings,
        commands::sys::sys_get_tun_status,
        commands::sys::sys_enable_tun_with_elevation,
        commands::sys::sys_set_secret,
        commands::sys::sys_trigger_sync,
        commands::sys::sys_get_audit_logs,
        commands::sys::sys_export_audit_logs,
        commands::sys::sys_get_daemon_status,
        commands::sys::sys_install_daemon,
        commands::sys::sys_reset_demo,
    ])
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let enable_tun_flag = std::env::args().any(|a| a == "--enable-tun");
    let mut instance_guard_opt = None;
    let max_attempts = if enable_tun_flag { 30 } else { 1 };
    for attempt in 0..max_attempts {
        match single_instance::acquire_or_notify_existing() {
            single_instance::SingleInstanceOutcome::Primary(guard) => {
                instance_guard_opt = Some(guard);
                break;
            }
            single_instance::SingleInstanceOutcome::NotifiedExisting => {
                if enable_tun_flag && attempt + 1 < max_attempts {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                tracing::info!("检测到已运行的 Wayline 实例，已唤醒现有窗口");
                return;
            }
        }
    }
    if enable_tun_flag {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let Some(instance_guard) = instance_guard_opt else {
        return;
    };
    let instance_guard_slot = std::sync::Mutex::new(Some(instance_guard));

    let builder = specta_builder();

    #[cfg(debug_assertions)]
    {
        let bindings_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../ui/src/bindings.ts");
        if let Err(err) = builder.export(Typescript::default(), bindings_path) {
            tracing::warn!("tauri-specta TypeScript export skipped: {err}");
        }
    }

    let quit_requested = Arc::new(AtomicBool::new(false));
    let cleanup_done = Arc::new(AtomicBool::new(false));
    let quit_setup = quit_requested.clone();
    let quit_window = quit_requested.clone();
    let quit_exit = quit_requested;
    let cleanup_setup = cleanup_done.clone();
    let cleanup_window = cleanup_done.clone();
    let cleanup_exit = cleanup_done;

    let specta_invoke = builder.invoke_handler();
    let ssh_add_invoke: fn(tauri::ipc::Invoke<tauri::Wry>) -> bool =
        tauri::generate_handler![commands::ssh::ssh_add_server];

    tauri::Builder::default()
        .invoke_handler(move |invoke| {
            if invoke.message.command() == "ssh_add_server" {
                ssh_add_invoke(invoke)
            } else {
                specta_invoke(invoke)
            }
        })
        .setup(move |app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("."));
            let db_path = data_dir.join("wayline.db");

            let app_state = AppState::initialize(db_path)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;

            let mut settings = app_state
                .db
                .get_settings()
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;
            if enable_tun_flag && state::has_direct_tun_privilege() {
                if let Ok(updated) = app_state.db.update_settings(wl_core::models::SettingsPatch {
                    tun_mode: Some(true),
                    ..Default::default()
                }) {
                    settings = updated;
                }
            }
            app_state
                .heartbeat_ctrl
                .set_keepalive_on_exit(settings.keepalive_on_exit);
            let _ = app_state.db.expire_stale_pending_plans(i64::MAX);

            // Start 2000ms daemon heartbeat inside Tauri's async runtime.
            let hb_daemon = app_state.daemon.clone();
            let hb_ctrl = app_state.heartbeat_ctrl.clone();
            tauri::async_runtime::spawn(async move {
                let _ = hb_daemon.spawn_heartbeat_loop(hb_ctrl);
            });

            // Forward EventBus domain events to Tauri frontend listeners.
            let mut rx = app_state.event_bus.subscribe();
            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    match ev {
                        BusEvent::NetworkSnapshotChanged(snap) => {
                            let _ = app_handle.emit("net:snapshot-changed", snap);
                        }
                        BusEvent::TrafficPolicyChanged {
                            target_host,
                            policy,
                        } => {
                            let _ = app_handle.emit(
                                "traffic:policy-changed",
                                serde_json::json!({ "target_host": target_host, "policy": policy }),
                            );
                        }
                        BusEvent::ServerUpdated(srv) => {
                            let _ = app_handle.emit("ssh:server-updated", srv);
                        }
                        BusEvent::SettingsChanged(mut settings) => {
                            if settings.ai_providers.is_empty() {
                                if let Some(state) = app_handle.try_state::<AppState>() {
                                    commands::sys::hydrate_ai_providers(&state, &mut settings);
                                }
                            }
                            let _ = app_handle.emit("sys:settings-changed", settings);
                        }
                        BusEvent::DaemonCoreExited {
                            exit_code,
                            restarting,
                            attempt,
                        } => {
                            let _ = app_handle.emit(
                                "daemon:core-exited",
                                serde_json::json!({
                                    "exit_code": exit_code,
                                    "restarting": restarting,
                                    "attempt": attempt
                                }),
                            );
                        }
                        BusEvent::DaemonFailover { group, from, to } => {
                            let _ = app_handle.emit(
                                "daemon:failover",
                                serde_json::json!({ "group": group, "from": from, "to": to }),
                            );
                        }
                        BusEvent::AuditLogged(log) => {
                            let _ = app_handle.emit("sys:audit-logged", log);
                        }
                    }
                }
            });

            setup_system_tray(app, quit_setup, cleanup_setup)?;
            desktop_integration::ensure_linux_desktop_integration();
            let auto_connect = (settings.auto_launch || enable_tun_flag)
                && !app_state
                    .db
                    .list_routes()
                    .unwrap_or_default()
                    .is_empty();
            app.manage(app_state);

            if auto_connect {
                let auto_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    if let Err(err) = commands::net::net_set_connected(
                        auto_handle.state::<AppState>(),
                        true,
                    )
                    .await
                    {
                        tracing::warn!("启动自动连接代理失败: {err}");
                    }
                });
            }

            if let Some(guard) = instance_guard_slot.lock().ok().and_then(|mut s| s.take()) {
                let wake_handle = app.handle().clone();
                single_instance::start_activation_listener(guard, move |activation_token| {
                    bring_main_window_to_front(&wake_handle, activation_token);
                });
            }

            if let Some(win) = app.get_webview_window("main") {
                if let Some(icon) = app.default_window_icon().cloned() {
                    let _ = win.set_icon(icon);
                }
            }
            let initial_token = std::env::var("XDG_ACTIVATION_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty());
            bring_main_window_to_front(app.handle(), initial_token);
            Ok(())
        })
        .on_window_event(move |win, event| match event {
            tauri::WindowEvent::CloseRequested { api, .. } => {
                let is_quitting = quit_window.load(Ordering::SeqCst);
                if !is_quitting {
                    let _ = win.hide();
                    api.prevent_close();
                }
            }
            tauri::WindowEvent::Destroyed => {
                if let Some(state) = win.app_handle().try_state::<AppState>() {
                    let is_quitting = quit_window.load(Ordering::SeqCst);
                    let keepalive = state.heartbeat_ctrl.keepalive_on_exit();
                    if is_quitting || !keepalive {
                        run_exit_cleanup(win.app_handle(), &cleanup_window);
                    }
                }
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("error while building Wayline Tauri application")
        .run(move |app, event| {
            if let tauri::RunEvent::Exit = event {
                if let Some(state) = app.try_state::<AppState>() {
                    let is_quitting = quit_exit.load(Ordering::SeqCst);
                    let keepalive = state.heartbeat_ctrl.keepalive_on_exit();
                    if is_quitting || !keepalive {
                        run_exit_cleanup(app, &cleanup_exit);
                    }
                }
            }
        });
}

fn apply_window_raise(
    handle: &tauri::AppHandle,
    activation_token: Option<String>,
) {
    let Some(win) = handle.get_webview_window("main") else {
        return;
    };

    let _ = win.unminimize();
    let _ = win.show();
    let _ = win.set_always_on_top(true);

    #[cfg(target_os = "linux")]
    if let Ok(gtk_win) = win.gtk_window() {
        use gtk::prelude::GtkWindowExt;
        if let Some(ref tok) = activation_token {
            gtk_win.set_startup_id(tok);
        }
        gtk_win.deiconify();
        gtk_win.present();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = activation_token;

    let _ = win.set_focus();

    let settle_handle = handle.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(140)).await;
        let main_handle = settle_handle.clone();
        let _ = settle_handle.run_on_main_thread(move || {
            if let Some(win) = main_handle.get_webview_window("main") {
                let _ = win.set_focus();
                #[cfg(target_os = "linux")]
                if let Ok(gtk_win) = win.gtk_window() {
                    use gtk::prelude::GtkWindowExt;
                    gtk_win.present();
                }
                let _ = win.set_always_on_top(false);
            }
        });
    });
}

/// Raises the main application window to the top layer on initial startup,
/// tray clicks, and single-instance reactivation across Wayland, X11, Windows, and macOS.
fn bring_main_window_to_front(app: &tauri::AppHandle, activation_token: Option<String>) {
    let handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        let Some(win) = handle.get_webview_window("main") else {
            return;
        };

        #[cfg(target_os = "linux")]
        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && activation_token.is_none()
            && win.is_visible().unwrap_or(false)
            && !win.is_minimized().unwrap_or(false)
            && !win.is_focused().unwrap_or(false)
        {
            // Remapping an already-visible buried Wayland surface lets KWin stack it
            // cleanly on top when no XDG_ACTIVATION_TOKEN is available.
            let _ = win.hide();
            let remap_handle = handle.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                let inner_handle = remap_handle.clone();
                let _ = remap_handle.run_on_main_thread(move || {
                    apply_window_raise(&inner_handle, None);
                });
            });
            return;
        }

        apply_window_raise(&handle, activation_token);
    });
}

fn run_exit_cleanup(app: &tauri::AppHandle, cleanup_done: &AtomicBool) {
    if cleanup_done.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(state) = app.try_state::<AppState>() {
        state.heartbeat_ctrl.stop();
        let st = state.inner().clone();
        tauri::async_runtime::block_on(async move {
            st.stop_local_mihomo().await;
            let _ = st.daemon.core_stop(true).await;
        });
    }
}

fn setup_system_tray(
    app: &tauri::App,
    quit_requested: Arc<AtomicBool>,
    cleanup_done: Arc<AtomicBool>,
) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray_show", "打开 Wayline 主窗口", true, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, "tray_toggle_tun", "切换保护连接", true, None::<&str>)?;
    let restore_item = MenuItem::with_id(app, "tray_restore_net", "应急恢复系统网络", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "退出 Wayline", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&show_item, &toggle_item, &restore_item, &quit_item])?;

    let mut tray_builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("Wayline Client");
    if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }
    let _tray = tray_builder
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "tray_show" => {
                bring_main_window_to_front(app, None);
            }
            "tray_toggle_tun" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let currently_connected = state.connected.load(Ordering::SeqCst);
                    let app_handle = app.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(err) = commands::net::net_set_connected(
                            app_handle.state::<AppState>(),
                            !currently_connected,
                        )
                        .await
                        {
                            tracing::warn!("托盘切换保护连接失败: {err}");
                        }
                    });
                }
            }
            "tray_restore_net" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let st = state.inner().clone();
                    tauri::async_runtime::spawn(async move {
                        let owned_port = st.current_or_last_mixed_port();
                        st.stop_local_mihomo().await;
                        crate::state::force_disable_system_proxy(owned_port);
                        let _ = st.daemon.system_restore_network().await;
                        if let Ok(snap) = st.build_network_snapshot() {
                            st.event_bus
                                .publish(BusEvent::NetworkSnapshotChanged(snap));
                        }
                    });
                }
            }
            "tray_quit" => {
                quit_requested.store(true, Ordering::SeqCst);
                run_exit_cleanup(app, &cleanup_done);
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
                bring_main_window_to_front(app, None);
            }
        })
        .build(app)?;

    Ok(())
}
