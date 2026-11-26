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

#[cfg(unix)]
fn acquire_or_notify_at(socket_path: PathBuf) -> std::io::Result<SingleInstanceOutcome> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    if socket_path.exists() {
        if let Ok(mut stream) = UnixStream::connect(&socket_path) {
            let _ = stream.write_all(b"SHOW\n");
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
                let _ = stream.write_all(b"SHOW\n");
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
    F: Fn() + Send + 'static,
{
    std::thread::Builder::new()
        .name("ot-single-instance".to_string())
        .spawn(move || {
            let _keep_alive = guard;
            for conn in _keep_alive.listener.incoming() {
                let Ok(mut stream) = conn else {
                    break;
                };
                let mut buf = [0u8; 32];
                if let Ok(n) = stream.read(&mut buf) {
                    let msg = String::from_utf8_lossy(&buf[..n]);
                    if msg.trim() == "SHOW" {
                        on_activate();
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
    use std::sync::Arc;
    use std::time::Duration;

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
        let activated_clone = Arc::clone(&activated);
        start_activation_listener(primary, move || {
            activated_clone.store(true, Ordering::SeqCst);
        });

        // Second launch notifies existing instance instead of starting a duplicate
        match acquire_or_notify_at(endpoint).unwrap() {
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
