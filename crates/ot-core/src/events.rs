use tokio::sync::broadcast;

use crate::models::{
    AppSettingsDto, AuditLogDto, NetworkSnapshot, ServerOverview, TrafficPolicy,
};

/// Domain events broadcast across OpenTruth Rust crates and Tauri event emitters.
#[derive(Debug, Clone)]
pub enum BusEvent {
    NetworkSnapshotChanged(NetworkSnapshot),
    TrafficPolicyChanged {
        target_host: String,
        policy: TrafficPolicy,
    },
    ServerUpdated(ServerOverview),
    SettingsChanged(AppSettingsDto),
    DaemonCoreExited {
        exit_code: Option<i32>,
        restarting: bool,
        attempt: u32,
    },
    DaemonFailover {
        group: String,
        from: String,
        to: String,
    },
    AuditLogged(AuditLogDto),
}

/// Non-blocking publish-subscribe event bus backed by `tokio::sync::broadcast`.
#[derive(Clone)]
pub struct EventBus {
    tx: broadcast::Sender<BusEvent>,
}

impl EventBus {
    /// Create a new `EventBus` with the given ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(16));
        Self { tx }
    }

    /// Broadcast an event to all active subscribers. Returns subscriber count.
    pub fn publish(&self, event: BusEvent) -> usize {
        self.tx.send(event).unwrap_or(0)
    }

    /// Subscribe to future domain events.
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(256)
    }
}
