use ot_core::models::{ManagedServiceStatus, ServerOverview};
use ot_core::{AppResult, Database};
use ot_sync::SecretStore;

use crate::pool::SshPool;

/// Single read-only script executed over SSH to gather OS telemetry in one round-trip.
pub const TELEMETRY_READONLY_SCRIPT: &str = concat!(
    "cat /proc/loadavg 2>/dev/null || uptime; ",
    "echo '===MEM==='; ",
    "cat /proc/meminfo 2>/dev/null; ",
    "echo '===DISK==='; ",
    "df -B1 / 2>/dev/null | tail -n 1; ",
    "echo '===UPTIME==='; ",
    "cat /proc/uptime 2>/dev/null; ",
    "echo '===SYSTEMCTL==='; ",
    "for svc in xray cloudflared nginx dockerd api-gateway redis-server postgresql; do ",
    "  st=$(systemctl is-active $svc 2>/dev/null || echo inactive); ",
    "  echo \"$svc:$st\"; ",
    "done; ",
    "echo '===DOCKER==='; ",
    "docker ps --format '{{.Names}}|{{.Status}}' 2>/dev/null || true"
);

/// Collect fresh host telemetry via a single read-only SSH command and update SQLite.
pub async fn refresh_server_telemetry(
    pool: &SshPool,
    db: &Database,
    secrets: &SecretStore,
    server_id: &str,
) -> AppResult<ServerOverview> {
    let existing = db.get_server(server_id)?;
    let out = pool
        .exec_command(db, secrets, server_id, TELEMETRY_READONLY_SCRIPT)
        .await?;
    let updated = parse_telemetry_output(&existing, &out.stdout);
    db.update_server_telemetry(&updated)?;
    Ok(updated)
}

/// Safely reload a managed systemd service (strictly validated name) and refresh telemetry.
pub async fn reload_service_and_refresh(
    pool: &SshPool,
    db: &Database,
    secrets: &SecretStore,
    server_id: &str,
    service_name: &str,
) -> AppResult<ServerOverview> {
    if !is_valid_service_name(service_name) {
        return Err(ot_core::AppError::ValidationError {
            field: "service_name".to_string(),
            reason: "service name contains disallowed characters".to_string(),
        });
    }
    let cmd = format!("systemctl reload-or-restart {service_name}");
    let _ = pool.exec_command(db, secrets, server_id, &cmd).await?;
    refresh_server_telemetry(pool, db, secrets, server_id).await
}

fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Parse `/proc/loadavg`, `/proc/meminfo`, `df -B1 /`, `/proc/uptime`, `systemctl`,
/// and `docker ps` into an updated `ServerOverview`.
pub fn parse_telemetry_output(existing: &ServerOverview, raw_stdout: &str) -> ServerOverview {
    let mut updated = existing.clone();

    let load_section = section_between(raw_stdout, None, Some("===MEM==="));
    let mem_section = section_between(raw_stdout, Some("===MEM==="), Some("===DISK==="));
    let disk_section = section_between(raw_stdout, Some("===DISK==="), Some("===UPTIME==="));
    let uptime_section = section_between(raw_stdout, Some("===UPTIME==="), Some("===SYSTEMCTL==="));
    let sysctl_section = section_between(raw_stdout, Some("===SYSTEMCTL==="), Some("===DOCKER==="));
    let docker_section = section_between(raw_stdout, Some("===DOCKER==="), None);

    // 1. /proc/loadavg -> `0.19 0.22 0.18 1/312 1044`
    if let Some(load_1m) = load_section
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f32>().ok())
    {
        updated.load_1m = load_1m;
        updated.cpu_pct = (load_1m * 100.0).clamp(1.0, 99.0);
    }

    // 2. /proc/meminfo -> MemTotal / MemAvailable (kB)
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    for line in mem_section.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            mem_total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        }
    }
    if let (Some(tot_kb), Some(avail_kb)) = (mem_total_kb, mem_avail_kb) {
        let total_mb = tot_kb / 1024;
        let used_mb = tot_kb.saturating_sub(avail_kb) / 1024;
        updated.mem_total_mb = total_mb.max(1);
        updated.mem_used_mb = used_mb;
    }

    // 3. df -B1 / -> `Filesystem 1B-blocks Used Available Use% Mounted`
    let df_cols: Vec<&str> = disk_section.split_whitespace().collect();
    if df_cols.len() >= 4 {
        if let (Ok(total_b), Ok(used_b)) = (df_cols[1].parse::<u64>(), df_cols[2].parse::<u64>()) {
            const GB: u64 = 1024 * 1024 * 1024;
            updated.disk_total_gb = (total_b / GB).max(1);
            updated.disk_used_gb = used_b / GB;
        }
    }

    // 4. /proc/uptime -> `<seconds> <idle_seconds>`
    if let Some(secs) = uptime_section
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
    {
        updated.uptime_days = (secs / 86_400.0).floor() as u32;
    }

    // 5. systemctl + docker ps -> ManagedServiceStatus list
    let mut services = Vec::new();
    for line in sysctl_section.lines() {
        let trimmed = line.trim();
        if let Some((svc, state)) = trimmed.split_once(':') {
            if state == "active" {
                services.push(ManagedServiceStatus {
                    name: svc.to_string(),
                    listen_port: infer_default_port(svc),
                    uptime_label: format!("{} 天", updated.uptime_days.max(1)),
                    status: "ok".to_string(),
                    status_text: "运行中".to_string(),
                });
            }
        }
    }
    for line in docker_section.lines() {
        let trimmed = line.trim();
        if let Some((cname, cstatus)) = trimmed.split_once('|') {
            let is_up = cstatus.to_ascii_lowercase().starts_with("up");
            services.push(ManagedServiceStatus {
                name: cname.to_string(),
                listen_port: "container".to_string(),
                uptime_label: cstatus.to_string(),
                status: if is_up { "ok" } else { "warn" }.to_string(),
                status_text: if is_up { "运行中" } else { cstatus }.to_string(),
            });
        }
    }
    if !services.is_empty() {
        updated.services = services;
    }

    let mem_ratio = if updated.mem_total_mb > 0 {
        (updated.mem_used_mb as f32 / updated.mem_total_mb as f32) * 100.0
    } else {
        0.0
    };
    updated.status = if updated.cpu_pct > 85.0 || mem_ratio > 88.0 {
        "warn".to_string()
    } else {
        "ok".to_string()
    };

    updated
}

fn section_between<'a>(src: &'a str, start_marker: Option<&str>, end_marker: Option<&str>) -> &'a str {
    let after_start = match start_marker {
        Some(m) => src.split_once(m).map(|(_, r)| r).unwrap_or(""),
        None => src,
    };
    match end_marker {
        Some(m) => after_start.split_once(m).map(|(l, _)| l).unwrap_or(after_start),
        None => after_start,
    }
}

fn infer_default_port(svc: &str) -> String {
    match svc {
        "xray" | "cloudflared" => "443".to_string(),
        "nginx" => "80 / 443".to_string(),
        "api-gateway" => "8080".to_string(),
        "redis-server" => "6379".to_string(),
        "postgresql" => "5432".to_string(),
        "dockerd" => "unix".to_string(),
        _ => "—".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_df_systemctl_and_docker_output() {
        let base = ServerOverview {
            id: "srv-us".to_string(),
            name: "US-West-Oracle".to_string(),
            region: "圣何塞".to_string(),
            spec: "ARM 4 vCPU / 24 GB".to_string(),
            host: "203.0.113.48".to_string(),
            port: 22,
            username: "root".to_string(),
            os_name: "Ubuntu 24.04 LTS".to_string(),
            cpu_pct: 10.0,
            mem_used_mb: 1024,
            mem_total_mb: 24576,
            disk_used_gb: 10,
            disk_total_gb: 120,
            load_1m: 0.1,
            uptime_days: 1,
            status: "ok".to_string(),
            services: vec![],
        };

        let sample = "\
0.24 0.19 0.15 1/240 4211
===MEM===
MemTotal:       25165824 kB
MemFree:         8388608 kB
MemAvailable:   14680064 kB
===DISK===
/dev/sda1 128849018880 45097156608 83751862272 35% /
===UPTIME===
3628800.42 14000000.00
===SYSTEMCTL===
xray:active
cloudflared:active
nginx:inactive
===DOCKER===
edge-relay|Up 12 days
";

        let parsed = parse_telemetry_output(&base, sample);
        assert!((parsed.load_1m - 0.24).abs() < 0.001);
        assert_eq!(parsed.mem_total_mb, 24576);
        assert_eq!(parsed.mem_used_mb, 10240);
        assert_eq!(parsed.disk_total_gb, 120);
        assert_eq!(parsed.disk_used_gb, 42);
        assert_eq!(parsed.uptime_days, 42);
        assert_eq!(parsed.services.len(), 3);
        assert_eq!(parsed.services[0].name, "xray");
        assert_eq!(parsed.services[2].name, "edge-relay");
        assert_eq!(parsed.status, "ok");
    }
}
