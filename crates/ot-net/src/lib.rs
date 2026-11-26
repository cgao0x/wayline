//! Network subsystem for OpenTruth:
//! - Safe whitelist mihomo YAML compiler & subscription parser (`compiler`)
//! - Mihomo REST/WS control client over UDS / Windows Named Pipe (`mihomo`)
//! - `ot-daemon` JSON-RPC 2.0 client & Mode A/B heartbeat loop (`daemon_client`)
//! - 4-step network diagnostics & concurrent RTT benchmark pool (`diagnostics`)

pub mod compiler;
pub mod daemon_client;
pub mod diagnostics;
pub mod mihomo;

pub use compiler::{
    build_dual_path_nodes, compile_runtime_yaml, detect_default_physical_interface,
    detect_external_tun_interface, mask_subscription_url, parse_subscription_payload,
    CompiledRuntimeConfig, DualPathSpec, ProxyNodeIR, RealityOptsIR, WsOptsIR,
};
pub use daemon_client::{default_daemon_endpoint, DaemonClient, HeartbeatController};
pub use diagnostics::{benchmark_routes_concurrent, run_four_step_diagnostics};
pub use mihomo::{
    default_mihomo_controller_addr, MihomoClient, MihomoConnection, MihomoConnectionsSnapshot,
    MihomoTrafficTick,
};
