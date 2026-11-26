use ot_core::models::{ManagedServiceStatus, ServerOverview};
use ot_core::{AppResult, Database};
use ot_sync::SecretStore;

use crate::pool::SshPool;

/// Single read-only script executed over SSH to gather OS telemetry in one round-trip.
pub const TELEMETRY_READONLY_SCRIPT: &str = concat!(
    "cat /proc/loadavg 2>/dev/null || uptime; ",
    "echo '===CPU==='; ",
    "head -n 1 /proc/stat 2>/dev/null; sleep 0.25; head -n 1 /proc/stat 2>/dev/null; ",
    "echo '===MEM==='; ",
    "cat /proc/meminfo 2>/dev/null; ",
    "echo '===DISK==='; ",
    "(df -PB1 / 2>/dev/null || df -B1 / 2>/dev/null) | tail -n 1; ",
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

/// Safely reload a managed service (probing systemd/OpenRC/SysVinit/Docker) and refresh telemetry.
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
    let existing = db.get_server(server_id)?;
    let is_container = existing
        .services
        .iter()
        .any(|s| s.name == service_name && s.listen_port == "container");
    let cmd = build_reload_service_command(service_name, is_container);
    let out = pool.exec_command(db, secrets, server_id, &cmd).await?;
    if out.exit_code != 0 {
        let detail = if !out.stderr.trim().is_empty() {
            out.stderr.trim().to_string()
        } else if !out.stdout.trim().is_empty() {
            out.stdout.trim().to_string()
        } else {
            "remote service reload command returned non-zero exit status".to_string()
        };
        return Err(ot_core::AppError::SshError {
            message: format!(
                "重载服务 {service_name} 失败 (exit {}): {detail}",
                out.exit_code
            ),
        });
    }
    refresh_server_telemetry(pool, db, secrets, server_id).await
}

/// Build a safe service reload command probing `systemctl`, `rc-service`, `service`, and `docker`,
/// falling back to non-interactive `sudo -n` when running as a non-root user.
pub fn build_reload_service_command(service_name: &str, is_container: bool) -> String {
    let run_helper = "ot_run() { \
        if [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then \
            \"$@\" 2>/dev/null || sudo -n \"$@\"; \
        else \
            \"$@\"; \
        fi; \
    }; ";
    if is_container {
        return format!("{run_helper}ot_run docker restart {service_name}");
    }
    format!(
        "{run_helper}\
         if command -v systemctl >/dev/null 2>&1 && systemctl cat {svc} >/dev/null 2>&1; then \
            ot_run systemctl reload-or-restart {svc}; \
         elif command -v rc-service >/dev/null 2>&1; then \
            ot_run rc-service {svc} reload || ot_run rc-service {svc} restart; \
         elif command -v service >/dev/null 2>&1 && [ -e /etc/init.d/{svc} ]; then \
            ot_run service {svc} reload || ot_run service {svc} restart; \
         elif command -v docker >/dev/null 2>&1 && (docker inspect {svc} >/dev/null 2>&1 || ([ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n docker inspect {svc} >/dev/null 2>&1)); then \
            ot_run docker restart {svc}; \
         elif command -v systemctl >/dev/null 2>&1; then \
            ot_run systemctl reload-or-restart {svc}; \
         elif command -v service >/dev/null 2>&1; then \
            ot_run service {svc} reload || ot_run service {svc} restart; \
         else \
            echo \"no supported service manager (systemctl/rc-service/service/docker) found for {svc}\" >&2; \
            exit 127; \
         fi",
        svc = service_name
    )
}

fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Parse `/proc/loadavg`, two `/proc/stat` samples, `/proc/meminfo`, `df -PB1 /`,
/// `/proc/uptime`, `systemctl`, and `docker ps` into an updated `ServerOverview`.
pub fn parse_telemetry_output(existing: &ServerOverview, raw_stdout: &str) -> ServerOverview {
    let mut updated = existing.clone();

    let has_cpu_marker = raw_stdout.contains("===CPU===");
    let load_section = section_between(
        raw_stdout,
        None,
        Some(if has_cpu_marker { "===CPU===" } else { "===MEM===" }),
    );
    let cpu_section = if has_cpu_marker {
        section_between(raw_stdout, Some("===CPU==="), Some("===MEM==="))
    } else {
        ""
    };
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
    }

    // 2. Two /proc/stat `cpu ...` samples -> real CPU utilization (%)
    if let Some(cpu_pct) = compute_proc_stat_cpu_pct(cpu_section) {
        updated.cpu_pct = cpu_pct;
    }

    // 3. /proc/meminfo -> MemTotal / MemAvailable (kB)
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

    // 4. df -PB1 / -> `Filesystem 1B-blocks Used Available Capacity Mounted`
    let df_cols: Vec<&str> = disk_section.split_whitespace().collect();
    if df_cols.len() >= 4 {
        if let (Ok(total_b), Ok(used_b)) = (df_cols[1].parse::<u64>(), df_cols[2].parse::<u64>()) {
            const GB: u64 = 1024 * 1024 * 1024;
            updated.disk_total_gb = (total_b / GB).max(1);
            updated.disk_used_gb = used_b / GB;
        }
    }

    // 5. /proc/uptime -> `<seconds> <idle_seconds>`
    if let Some(secs) = uptime_section
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
    {
        updated.uptime_days = (secs / 86_400.0).floor() as u32;
    }

    // 6. systemctl + docker ps -> ManagedServiceStatus list (always replace so 0 services clears stale cache)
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
    updated.services = services;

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

/// Parse two `/proc/stat` `cpu ...` lines and compute `(busy_delta / total_delta) * 100.0`.
fn compute_proc_stat_cpu_pct(cpu_section: &str) -> Option<f32> {
    let mut samples = cpu_section.lines().filter_map(parse_proc_stat_cpu_sample);
    let (total1, idle1) = samples.next()?;
    let (total2, idle2) = samples.next()?;
    let total_delta = total2.saturating_sub(total1);
    if total_delta == 0 {
        return Some(0.0);
    }
    let idle_delta = idle2.saturating_sub(idle1);
    let busy_delta = total_delta.saturating_sub(idle_delta);
    let pct = (busy_delta as f64 / total_delta as f64) * 100.0;
    let rounded = (pct * 10.0).round() / 10.0;
    Some(rounded.clamp(0.0, 100.0) as f32)
}

fn parse_proc_stat_cpu_sample(line: &str) -> Option<(u64, u64)> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "cpu" {
        return None;
    }
    // Columns: user, nice, system, idle, iowait, irq, softirq, steal
    let cols: Vec<u64> = parts
        .take(8)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if cols.len() < 4 {
        return None;
    }
    let total: u64 = cols.iter().sum();
    let idle = cols[3].saturating_add(cols.get(4).copied().unwrap_or(0));
    Some((total, idle))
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

    fn sample_base() -> ServerOverview {
        ServerOverview {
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
            services: vec![ManagedServiceStatus {
                name: "stale-svc".to_string(),
                listen_port: "80".to_string(),
                uptime_label: "1 天".to_string(),
                status: "ok".to_string(),
                status_text: "运行中".to_string(),
            }],
        }
    }

    #[test]
    fn parses_proc_stat_df_systemctl_and_docker_output() {
        let base = sample_base();
        // High load_1m (9.84) on multi-core host should NOT distort cpu_pct to 99.0%;
        // /proc/stat delta here is (250 busy / 1000 total) = 25.0%.
        let sample = "\
9.84 8.50 7.12 2/240 4211
===CPU===
cpu  1000 0 200 8800 0 0 0 0 0 0
cpu  1200 0 250 9550 0 0 0 0 0 0
===MEM===
MemTotal:       25165824 kB
MemFree:         8388608 kB
MemAvailable:   14680064 kB
===DISK===
/dev/mapper/ubuntu--vg-ubuntu--lv 128849018880 45097156608 83751862272 35% /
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
        assert!((parsed.load_1m - 9.84).abs() < 0.001);
        assert!((parsed.cpu_pct - 25.0).abs() < 0.1);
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

    #[test]
    fn empty_services_clears_stale_cache() {
        let base = sample_base();
        let sample = "\
0.10 0.10 0.10 1/100 123
===CPU===
cpu  100 0 50 850 0 0 0 0
cpu  110 0 55 935 0 0 0 0
===MEM===
MemTotal:       4194304 kB
MemAvailable:   2097152 kB
===DISK===
/dev/vda1 53687091200 10737418240 42949672960 20% /
===UPTIME===
86400.0 86400.0
===SYSTEMCTL===
xray:inactive
===DOCKER===
";
        let parsed = parse_telemetry_output(&base, sample);
        assert!(parsed.services.is_empty());
        assert!((parsed.cpu_pct - 15.0).abs() < 0.1);
    }

    #[test]
    fn builds_multi_init_reload_command() {
        let svc_cmd = build_reload_service_command("nginx", false);
        assert!(svc_cmd.contains("systemctl"));
        assert!(svc_cmd.contains("rc-service"));
        assert!(svc_cmd.contains("service"));
        assert!(svc_cmd.contains("docker restart"));
        assert!(svc_cmd.contains("sudo -n"));
        assert!(svc_cmd.contains("exit 127"));

        let container_cmd = build_reload_service_command("edge-relay", true);
        assert!(container_cmd.contains("docker restart edge-relay"));
        assert!(container_cmd.contains("sudo -n"));
    }
}
