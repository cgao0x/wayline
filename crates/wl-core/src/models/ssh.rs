use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum SshAuthMethod {
    ManagedEd25519 { key_ref_id: String },
    Password { key_ref_id: String },
    SshAgent,
}

impl SshAuthMethod {
    pub fn as_db_str(&self) -> &'static str {
        match self {
            Self::ManagedEd25519 { .. } => "managed_ed25519",
            Self::Password { .. } => "password",
            Self::SshAgent => "ssh_agent",
        }
    }

    pub fn key_ref_id(&self) -> Option<&str> {
        match self {
            Self::ManagedEd25519 { key_ref_id } | Self::Password { key_ref_id } => {
                Some(key_ref_id.as_str())
            }
            Self::SshAgent => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct HostKeyChallenge {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub sha256_fingerprint: String,
    pub is_known: bool,
    pub mismatch: bool,
    pub previous_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type)]
pub struct ServerOverview {
    pub id: String,
    pub name: String,
    pub region: String,
    pub spec: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub os_name: String,
    pub cpu_pct: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_used_gb: u64,
    pub disk_total_gb: u64,
    pub load_1m: f32,
    pub uptime_days: u32,
    pub status: String,
    pub services: Vec<ManagedServiceStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
pub struct ManagedServiceStatus {
    pub name: String,
    pub listen_port: String,
    pub uptime_label: String,
    pub status: String,
    pub status_text: String,
}

/// Internal DB projection containing SSH connection coordinates and Keyring reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCredentialMeta {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth_method: SshAuthMethod,
}

/// TOFU known_hosts entry stored in SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostEntry {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub public_key_b64: String,
    pub sha256_fingerprint: String,
    pub first_seen_at: i64,
    pub last_verified_at: i64,
}

/// Internal DB/sync projection for server metadata without plaintext secrets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerRecord {
    pub overview: ServerOverview,
    pub auth_method: SshAuthMethod,
    pub created_at: i64,
    pub updated_at: i64,
}
