use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Protected directory and file path for `net_snapshot.json` per OS.
pub fn default_snapshot_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/OpenTruth/net_snapshot.json")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\ProgramData\OpenTruth\net_snapshot.json")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        PathBuf::from("/var/lib/opentruth/net_snapshot.json")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacOsServiceSnapshot {
    pub service: String,
    pub web_proxy: String,
    pub secure_web_proxy: String,
    pub socks_proxy: String,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsNetSnapshot {
    pub proxy_enable: u32,
    pub proxy_server: Option<String>,
    pub proxy_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxNetSnapshot {
    pub gnome_proxy_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSnapshotFile {
    pub platform: String,
    pub captured_at: i64,
    pub macos_services: Vec<MacOsServiceSnapshot>,
    pub windows_inet: Option<WindowsNetSnapshot>,
    pub linux_net: Option<LinuxNetSnapshot>,
}

/// Capture the machine's current proxy & DNS state and persist atomically to `path`.
pub fn capture_snapshot(path: &Path) -> std::io::Result<NetworkSnapshotFile> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let snapshot = NetworkSnapshotFile {
        platform: std::env::consts::OS.to_string(),
        captured_at: now,
        macos_services: capture_macos_services(),
        windows_inet: capture_windows_inet(),
        linux_net: capture_linux_net(),
    };

    let tmp_path = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(&tmp_path, json)?;
    std::fs::rename(&tmp_path, path)?;

    Ok(snapshot)
}

/// Apply OS system proxy settings if `set_system_proxy` is enabled.
pub fn apply_system_proxy(port: u16) {
    #[cfg(target_os = "macos")]
    {
        for svc in list_macos_services() {
            let port_str = port.to_string();
            let _ = Command::new("networksetup")
                .args(["-setwebproxy", &svc, "127.0.0.1", &port_str])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxy", &svc, "127.0.0.1", &port_str])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxy", &svc, "127.0.0.1", &port_str])
                .status();
        }
    }

    #[cfg(windows)]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let server = format!("127.0.0.1:{port}");
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
            .status();
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])
            .status();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let port_str = port.to_string();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "manual"])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy.http", "port", &port_str])
            .status();
    }
}

/// Restore OS proxy & DNS configuration from `net_snapshot.json`, clear stale
/// TUN/proxy residues, and delete the snapshot file.
pub fn restore_from_snapshot(path: &Path) -> std::io::Result<bool> {
    if !path.exists() {
        clear_emergency_proxy_defaults();
        return Ok(false);
    }

    let raw = std::fs::read(path)?;
    if let Ok(snap) = serde_json::from_slice::<NetworkSnapshotFile>(&raw) {
        restore_platform_from_struct(&snap);
    } else {
        clear_emergency_proxy_defaults();
    }

    let _ = std::fs::remove_file(path);
    Ok(true)
}

fn restore_platform_from_struct(snap: &NetworkSnapshotFile) {
    #[cfg(target_os = "macos")]
    {
        for svc in &snap.macos_services {
            if !svc.web_proxy.contains("Enabled: Yes") {
                let _ = Command::new("networksetup")
                    .args(["-setwebproxystate", &svc.service, "off"])
                    .status();
            }
            if !svc.secure_web_proxy.contains("Enabled: Yes") {
                let _ = Command::new("networksetup")
                    .args(["-setsecurewebproxystate", &svc.service, "off"])
                    .status();
            }
            if !svc.socks_proxy.contains("Enabled: Yes") {
                let _ = Command::new("networksetup")
                    .args(["-setsocksfirewallproxystate", &svc.service, "off"])
                    .status();
            }
            if svc.dns_servers.is_empty() {
                let _ = Command::new("networksetup")
                    .args(["-setdnsservers", &svc.service, "empty"])
                    .status();
            } else {
                let mut args = vec!["-setdnsservers".to_string(), svc.service.clone()];
                args.extend(svc.dns_servers.clone());
                let _ = Command::new("networksetup").args(&args).status();
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(win) = &snap.windows_inet {
            let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            let enable_str = win.proxy_enable.to_string();
            let _ = Command::new("reg")
                .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", &enable_str, "/f"])
                .status();
            if let Some(server) = &win.proxy_server {
                let _ = Command::new("reg")
                    .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", server, "/f"])
                    .status();
            } else {
                let _ = Command::new("reg")
                    .args(["delete", key, "/v", "ProxyServer", "/f"])
                    .status();
            }
            if let Some(ovr) = &win.proxy_override {
                let _ = Command::new("reg")
                    .args(["add", key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", ovr, "/f"])
                    .status();
            }
        } else {
            clear_emergency_proxy_defaults();
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(linux) = &snap.linux_net {
            let mode = linux
                .gnome_proxy_mode
                .as_deref()
                .unwrap_or("none")
                .trim_matches('\'');
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", mode])
                .status();
        } else {
            clear_emergency_proxy_defaults();
        }
    }
    let _ = snap;
}

/// Hard fallback cleanup if no valid snapshot was readable.
pub fn clear_emergency_proxy_defaults() {
    #[cfg(target_os = "macos")]
    {
        for svc in list_macos_services() {
            let _ = Command::new("networksetup")
                .args(["-setwebproxystate", &svc, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsecurewebproxystate", &svc, "off"])
                .status();
            let _ = Command::new("networksetup")
                .args(["-setsocksfirewallproxystate", &svc, "off"])
                .status();
        }
    }

    #[cfg(windows)]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let _ = Command::new("reg")
            .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
            .status();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "none"])
            .status();
    }
}

#[cfg(target_os = "macos")]
fn list_macos_services() -> Vec<String> {
    let Ok(out) = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*'))
        .map(ToString::to_string)
        .collect()
}

fn capture_macos_services() -> Vec<MacOsServiceSnapshot> {
    #[cfg(target_os = "macos")]
    {
        let mut list = Vec::new();
        for svc in list_macos_services() {
            let web = run_cmd_stdout("networksetup", &["-getwebproxy", &svc]);
            let sec = run_cmd_stdout("networksetup", &["-getsecurewebproxy", &svc]);
            let socks = run_cmd_stdout("networksetup", &["-getsocksfirewallproxy", &svc]);
            let dns_raw = run_cmd_stdout("networksetup", &["-getdnsservers", &svc]);
            let dns_servers = if dns_raw.contains("There aren't any DNS Servers") {
                Vec::new()
            } else {
                dns_raw
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            };
            list.push(MacOsServiceSnapshot {
                service: svc,
                web_proxy: web,
                secure_web_proxy: sec,
                socks_proxy: socks,
                dns_servers,
            });
        }
        list
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

fn capture_windows_inet() -> Option<WindowsNetSnapshot> {
    #[cfg(windows)]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let out = run_cmd_stdout("reg", &["query", key]);
        let mut proxy_enable = 0u32;
        let mut proxy_server = None;
        let mut proxy_override = None;
        for line in out.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                match parts[0] {
                    "ProxyEnable" => {
                        if let Some(hex_val) = parts[2].strip_prefix("0x") {
                            proxy_enable = u32::from_str_radix(hex_val, 16).unwrap_or(0);
                        } else {
                            proxy_enable = parts[2].parse().unwrap_or(0);
                        }
                    }
                    "ProxyServer" => proxy_server = Some(parts[2..].join(" ")),
                    "ProxyOverride" => proxy_override = Some(parts[2..].join(" ")),
                    _ => {}
                }
            }
        }
        Some(WindowsNetSnapshot {
            proxy_enable,
            proxy_server,
            proxy_override,
        })
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn capture_linux_net() -> Option<LinuxNetSnapshot> {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mode = run_cmd_stdout("gsettings", &["get", "org.gnome.system.proxy", "mode"]);
        let trimmed = mode.trim();
        Some(LinuxNetSnapshot {
            gnome_proxy_mode: if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            },
        })
    }
    #[cfg(not(all(unix, not(target_os = "macos"))))]
    {
        None
    }
}

fn run_cmd_stdout(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}
