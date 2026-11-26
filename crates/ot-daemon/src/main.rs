mod snapshot;
mod transport;
mod watchdog;

use std::path::PathBuf;
use std::time::Duration;

use ot_ipc_proto::{read_frame, write_frame, RpcRequest};
use tracing::Level;

use crate::snapshot::default_snapshot_path;
use crate::transport::{default_ipc_endpoint, IpcListener};
use crate::watchdog::WatchdogController;

#[tokio::main]
async fn main() {
    init_minimal_logger();

    let endpoint = std::env::var("OPENTRUTH_DAEMON_IPC").unwrap_or_else(|_| default_ipc_endpoint());
    let snapshot_path = std::env::var("OPENTRUTH_SNAPSHOT_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| default_snapshot_path());
    let runtime_cfg_path = std::env::var("OPENTRUTH_MIHOMO_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            snapshot_path
                .parent()
                .map(|p| p.join("runtime.yaml"))
                .unwrap_or_else(|| PathBuf::from("runtime.yaml"))
        });
    let mihomo_bin = std::env::var("OPENTRUTH_MIHOMO_BIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(resolve_default_mihomo_bin);
    let allowed_uid = std::env::var("OPENTRUTH_ALLOWED_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());

    let watchdog = WatchdogController::new(mihomo_bin, runtime_cfg_path, snapshot_path);
    watchdog.boot_time_stale_check().await;

    let mut listener = match IpcListener::bind(&endpoint, allowed_uid) {
        Ok(l) => l,
        Err(err) => {
            tracing::error!("failed to bind ot-daemon IPC at {endpoint}: {err}");
            std::process::exit(1);
        }
    };

    // Spawn 1s supervisor loop for crash recovery and Mode A/B heartbeat checks.
    let supervisor_wd = watchdog.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            supervisor_wd.run_supervisor_tick().await;
        }
    });

    tracing::info!("ot-daemon ready on {}", listener.endpoint());

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok(mut stream) => {
                        let wd = watchdog.clone();
                        tokio::spawn(async move {
                            if let Ok(req) = read_frame::<_, RpcRequest<serde_json::Value>>(&mut stream).await {
                                let resp = wd.handle_request(req).await;
                                let _ = write_frame(&mut stream, &resp).await;
                            }
                        });
                    }
                    Err(err) => {
                        tracing::error!("IPC accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            _ = shutdown_signal() => {
                tracing::info!("shutdown signal received, running emergency rollback");
                watchdog.emergency_rollback("daemon shutdown signal").await;
                break;
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Minimal zero-dependency `tracing::Subscriber` writing structured stderr lines
/// so `ot-daemon` requires zero extra crates beyond `ot-ipc-proto`, `tokio`,
/// `serde`, `serde_json`, and `tracing`.
fn init_minimal_logger() {
    struct StderrSubscriber;
    impl tracing::Subscriber for StderrSubscriber {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= Level::INFO
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct MsgVisitor(String);
            impl tracing::field::Visit for MsgVisitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut visitor = MsgVisitor(String::new());
            event.record(&mut visitor);
            eprintln!(
                "[ot-daemon][{}] {}: {}",
                event.metadata().level(),
                event.metadata().target(),
                visitor.0
            );
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let _ = tracing::subscriber::set_global_default(StderrSubscriber);
}

fn resolve_default_mihomo_bin() -> PathBuf {
    let names: &[&str] = if cfg!(windows) {
        &["mihomo.exe"]
    } else {
        &["mihomo", "verge-mihomo"]
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    #[cfg(unix)]
    {
        for dir in ["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin"] {
            for name in names {
                let candidate = std::path::Path::new(dir).join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from(names[0])
}
