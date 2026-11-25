//! SSH subsystem for OpenTruth:
//! - `pool`: `russh` async connection pool + TOFU `known_hosts` verification
//! - `pty`: Interactive PTY session manager + 16 KB ANSI-stripped `RingBuffer`
//! - `telemetry`: Single-exec read-only `/proc` + `df` + `systemctl` + `docker` parser
//! - `deploy`: 5-step idempotent dual-path node deployer with rollback

pub mod deploy;
pub mod pool;
pub mod pty;
pub mod telemetry;

pub use deploy::deploy_dual_path_node;
pub use pool::{ExecOutput, SshPool};
pub use pty::{strip_ansi_sequences, PtySessionManager, RingBuffer, RING_BUFFER_CAP_BYTES};
pub use telemetry::{
    parse_telemetry_output, refresh_server_telemetry, reload_service_and_refresh,
};
