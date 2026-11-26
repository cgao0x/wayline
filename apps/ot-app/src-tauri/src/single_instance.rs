use std::io::{Read, Write};
use std::path::PathBuf;

/// Guard holding the primary instance's OS-local activation listener.
pub struct SingleInstanceGuard {
    #[cfg(unix)]
    listener: std::os::unix::net::UnixListener,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(windows)]
    listener: std::net::TcpListener,
    #[cfg(windows)]
    port_file: PathBuf,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        #[cfg(windows)]
        {
            let _ = std::fs::remove_file(&self.port_file);
        }
    }
}

pub enum SingleInstanceOutcome {
    Primary(SingleInstanceGuard),
    NotifiedExisting,
}

#[cfg(unix)]
fn default_socket_path() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let uid = unsafe_or_env_uid();
    base.join(format!("opentruth-client-{uid}.sock"))
}

#[cfg(unix)]
fn unsafe_or_env_uid() -> String {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid().to_string()
        })
        .or_else(|_| std::env::var("UID"))
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "user".to_string())
}

const MAX_ACTIVATION_TOKEN_LEN: usize = 384;

/// Reads an OS activation/startup token (Wayland `XDG_ACTIVATION_TOKEN` or
/// `DESKTOP_STARTUP_ID`) so a secondary launch can authorize raising the
/// primary window to the top layer.
fn capture_activation_token() -> Option<String> {
    for key in ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"] {
        if let Ok(raw) = std::env::var(key) {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains('\n') {
                continue;
            }
            if trimmed.len() <= MAX_ACTIVATION_TOKEN_LEN {
                return Some(trimmed.to_string());
            }
            if let Some((first_line, _)) = trimmed.split_once('\n') {
                let first = first_line.trim();
                if !first.is_empty() && first.len() <= MAX_ACTIVATION_TOKEN_LEN {
                    return Some(first.to_string());
                }
            }
        }
    }
    None
}

fn format_show_message(token: Option<&str>) -> String {
    match token.map(str::trim).filter(|t| !t.is_empty() && !t.contains(['\r', '\n'])) {
        Some(tok) => format!("SHOW {tok}\n"),
        None => "SHOW\n".to_string(),
    }
}

fn parse_show_message(raw: &str) -> Option<Option<String>> {
    let trimmed = raw.trim();
    if trimmed == "SHOW" {
        Some(None)
    } else if let Some(rest) = trimmed.strip_prefix("SHOW ") {
        let tok = rest.trim();
        if tok.is_empty() {
            Some(None)
        } else {
            Some(Some(tok.to_string()))
        }
    } else {
        None
    }
}

#[cfg(unix)]
fn acquire_or_notify_at(socket_path: PathBuf) -> std::io::Result<SingleInstanceOutcome> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    if socket_path.exists() {
        if let Ok(mut stream) = UnixStream::connect(&socket_path) {
            let msg = format_show_message(capture_activation_token().as_deref());
            let _ = stream.write_all(msg.as_bytes());
            let _ = stream.flush();
            return Ok(SingleInstanceOutcome::NotifiedExisting);
        }
        // Stale socket from a previous crashed process — remove safely.
        let _ = std::fs::remove_file(&socket_path);
    }

    if let Some(parent) = socket_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let listener = UnixListener::bind(&socket_path)?;
    let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
    Ok(SingleInstanceOutcome::Primary(SingleInstanceGuard {
        listener,
        socket_path,
    }))
}

#[cfg(windows)]
fn default_port_file() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("io.opentruth.client").join("instance.port")
}

#[cfg(windows)]
fn acquire_or_notify_at(port_file: PathBuf) -> std::io::Result<SingleInstanceOutcome> {
    use std::net::{TcpListener, TcpStream};

    if let Ok(raw) = std::fs::read_to_string(&port_file) {
        if let Ok(port) = raw.trim().parse::<u16>() {
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
                let msg = format_show_message(capture_activation_token().as_deref());
                let _ = stream.write_all(msg.as_bytes());
                let _ = stream.flush();
                return Ok(SingleInstanceOutcome::NotifiedExisting);
            }
        }
        let _ = std::fs::remove_file(&port_file);
    }

    if let Some(parent) = port_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    std::fs::write(&port_file, port.to_string())?;
    Ok(SingleInstanceOutcome::Primary(SingleInstanceGuard {
        listener,
        port_file,
    }))
}

/// Acquire single-instance lock for the current user session, or wake the existing
/// primary instance so it surfaces its dashboard window instead of launching twice.
pub fn acquire_or_notify_existing() -> SingleInstanceOutcome {
    #[cfg(unix)]
    let res = acquire_or_notify_at(default_socket_path());
    #[cfg(windows)]
    let res = acquire_or_notify_at(default_port_file());

    match res {
        Ok(outcome) => outcome,
        Err(err) => {
            tracing::warn!("单实例通信端点初始化失败，降级继续启动: {err}");
            // Bind an isolated fallback listener that never blocks startup if runtime dir is read-only.
            #[cfg(unix)]
            {
                let fallback = std::env::temp_dir().join(format!(
                    "opentruth-client-{}-{}.sock",
                    unsafe_or_env_uid(),
                    std::process::id()
                ));
                let _ = std::fs::remove_file(&fallback);
                let listener = std::os::unix::net::UnixListener::bind(&fallback)
                    .expect("fallback instance socket must bind");
                SingleInstanceOutcome::Primary(SingleInstanceGuard {
                    listener,
                    socket_path: fallback,
                })
            }
            #[cfg(windows)]
            {
                let listener =
                    std::net::TcpListener::bind(("127.0.0.1", 0)).expect("loopback listener");
                SingleInstanceOutcome::Primary(SingleInstanceGuard {
                    listener,
                    port_file: default_port_file(),
                })
            }
        }
    }
}

/// Spawn a detached background thread listening for secondary launch `"SHOW"` signals.
/// When `guard` is kept alive or owned here, it keeps the primary lock until exit.
pub fn start_activation_listener<F>(guard: SingleInstanceGuard, on_activate: F)
where
    F: Fn(Option<String>) + Send + 'static,
{
    std::thread::Builder::new()
        .name("ot-single-instance".to_string())
        .spawn(move || {
            let _keep_alive = guard;
            for conn in _keep_alive.listener.incoming() {
                let Ok(mut stream) = conn else {
                    break;
                };
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf) {
                    let msg = String::from_utf8_lossy(&buf[..n]);
                    if let Some(token) = parse_show_message(&msg) {
                        on_activate(token);
                    }
                }
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[test]
    fn show_message_roundtrips_with_and_without_token() {
        assert_eq!(format_show_message(None), "SHOW\n");
        assert_eq!(parse_show_message("SHOW\n"), Some(None));
        assert_eq!(
            format_show_message(Some("xdg-tok-123")),
            "SHOW xdg-tok-123\n"
        );
        assert_eq!(
            parse_show_message("SHOW xdg-tok-123\n"),
            Some(Some("xdg-tok-123".to_string()))
        );
        assert_eq!(parse_show_message("SHOW   "), Some(None));
        assert_eq!(parse_show_message("PING"), None);
    }

    #[test]
    fn secondary_instance_wakes_primary_and_stale_socket_recovers() {
        let dir = std::env::temp_dir().join(format!("ot-si-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let endpoint = dir.join("instance.endpoint");

        // Create a stale socket file before primary starts
        std::fs::write(&endpoint, b"stale").unwrap();
        let primary = match acquire_or_notify_at(endpoint.clone()).unwrap() {
            SingleInstanceOutcome::Primary(g) => g,
            SingleInstanceOutcome::NotifiedExisting => panic!("stale endpoint must be recovered"),
        };

        let activated = Arc::new(AtomicBool::new(false));
        let received_token = Arc::new(Mutex::new(None::<Option<String>>));
        let activated_clone = Arc::clone(&activated);
        let received_clone = Arc::clone(&received_token);
        start_activation_listener(primary, move |tok| {
            *received_clone.lock().unwrap() = Some(tok);
            activated_clone.store(true, Ordering::SeqCst);
        });

        // Second launch notifies existing instance instead of starting a duplicate
        match acquire_or_notify_at(endpoint.clone()).unwrap() {
            SingleInstanceOutcome::NotifiedExisting => {}
            SingleInstanceOutcome::Primary(_) => panic!("second instance must notify primary"),
        }

        for _ in 0..30 {
            if activated.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(activated.load(Ordering::SeqCst), "primary callback must fire");

        // Verify explicit SHOW <token> arrives with token intact
        #[cfg(unix)]
        {
            activated.store(false, Ordering::SeqCst);
            let mut stream = std::os::unix::net::UnixStream::connect(&endpoint).unwrap();
            stream
                .write_all(format_show_message(Some("wayland-token-abc")).as_bytes())
                .unwrap();
            stream.flush().unwrap();
            for _ in 0..30 {
                if activated.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            assert_eq!(
                *received_token.lock().unwrap(),
                Some(Some("wayland-token-abc".to_string()))
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
