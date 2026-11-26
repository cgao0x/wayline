#[cfg(all(unix, not(target_os = "macos")))]
use std::path::{Path, PathBuf};

/// Canonical Wayland/XDG Application ID matching `tauri.conf.json`'s `identifier`.
pub const APP_ID: &str = "io.opentruth.client";

#[cfg(all(unix, not(target_os = "macos")))]
const ICON_32_PNG: &[u8] = include_bytes!("../icons/32x32.png");
#[cfg(all(unix, not(target_os = "macos")))]
const ICON_128_PNG: &[u8] = include_bytes!("../icons/128x128.png");
#[cfg(all(unix, not(target_os = "macos")))]
const ICON_256_PNG: &[u8] = include_bytes!("../icons/icon.png");

/// Returns the user-local XDG icon path used in `.desktop` entries so compositors
/// without full theme-index reloads still resolve the OpenTruth application icon.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn installed_icon_path() -> Option<std::path::PathBuf> {
    xdg_data_home().map(|base| icon_path_in(&base, "256x256"))
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
pub fn installed_icon_path() -> Option<std::path::PathBuf> {
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
fn xdg_data_home() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn icon_path_in(data_home: &Path, size_dir: &str) -> PathBuf {
    data_home
        .join("icons")
        .join("hicolor")
        .join(size_dir)
        .join("apps")
        .join(format!("{APP_ID}.png"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn desktop_file_path_in(data_home: &Path) -> PathBuf {
    data_home
        .join("applications")
        .join(format!("{APP_ID}.desktop"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn write_if_changed(path: &Path, expected: &[u8]) -> std::io::Result<bool> {
    if let Ok(existing) = std::fs::read(path) {
        if existing == expected {
            return Ok(false);
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, expected)?;
    Ok(true)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn render_desktop_entry(exe_path: &Path, icon_path: &Path) -> String {
    let exe = exe_path.to_string_lossy().replace('"', "\\\"");
    let icon = icon_path.to_string_lossy();
    format!(
        "[Desktop Entry]\n\
Version=1.0\n\
Type=Application\n\
Name=OpenTruth\n\
GenericName=Network & Server Operations Client\n\
Comment=跨平台网络代理、云主机 SSH 运维与 AI 协同桌面工作台\n\
Exec=\"{exe}\"\n\
Icon={icon}\n\
Terminal=false\n\
Categories=Network;System;Utility;\n\
StartupNotify=true\n\
StartupWMClass={APP_ID}\n"
    )
}

/// Installs hicolor PNG icons and `io.opentruth.client.desktop` into `data_home`
/// when missing or outdated, returning `true` if any file was created or updated.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn sync_desktop_integration_in(data_home: &Path, exe_path: &Path) -> std::io::Result<bool> {
    let mut changed = false;

    for (size_dir, bytes) in [
        ("32x32", ICON_32_PNG),
        ("128x128", ICON_128_PNG),
        ("256x256", ICON_256_PNG),
    ] {
        let icon_dest = icon_path_in(data_home, size_dir);
        if write_if_changed(&icon_dest, bytes)? {
            changed = true;
        }
    }

    let primary_icon = icon_path_in(data_home, "256x256");
    let desktop_dest = desktop_file_path_in(data_home);
    let content = render_desktop_entry(exe_path, &primary_icon);
    if write_if_changed(&desktop_dest, content.as_bytes())? {
        changed = true;
    }

    Ok(changed)
}

/// Ensures Wayland/XDG icon and `.desktop` registration exist for `io.opentruth.client`,
/// refreshing desktop/KDE caches in the background when files change.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn ensure_linux_desktop_integration() {
    let Some(data_home) = xdg_data_home() else {
        return;
    };
    let Ok(exe_path) = std::env::current_exe() else {
        return;
    };

    match sync_desktop_integration_in(&data_home, &exe_path) {
        Ok(true) => {
            let apps_dir = data_home.join("applications");
            let icons_dir = data_home.join("icons").join("hicolor");
            std::thread::Builder::new()
                .name("ot-desktop-cache".to_string())
                .spawn(move || {
                    let _ = std::process::Command::new("update-desktop-database")
                        .arg(&apps_dir)
                        .status();
                    let _ = std::process::Command::new("gtk-update-icon-cache")
                        .args(["-f", "-t"])
                        .arg(&icons_dir)
                        .status();
                    let _ = std::process::Command::new("kbuildsycoca6")
                        .arg("--noincremental")
                        .status();
                })
                .ok();
        }
        Ok(false) => {}
        Err(err) => {
            tracing::warn!("同步 Linux 桌面图标与快捷方式失败: {err}");
        }
    }
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
pub fn ensure_linux_desktop_integration() {}

#[cfg(all(test, unix, not(target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn sync_desktop_integration_writes_icons_and_desktop_entry_idempotently() {
        let tmp = std::env::temp_dir().join(format!("ot-xdg-test-{}", uuid::Uuid::new_v4()));
        let exe = PathBuf::from("/opt/opentruth/ot-app");

        let changed_first = sync_desktop_integration_in(&tmp, &exe).unwrap();
        assert!(changed_first, "first sync must write icons and .desktop");

        for size in ["32x32", "128x128", "256x256"] {
            let p = icon_path_in(&tmp, size);
            assert!(p.exists(), "missing icon {size}");
        }

        let desktop_path = desktop_file_path_in(&tmp);
        let content = std::fs::read_to_string(&desktop_path).unwrap();
        assert!(content.contains("Exec=\"/opt/opentruth/ot-app\""));
        assert!(content.contains("StartupNotify=true"));
        assert!(content.contains("StartupWMClass=io.opentruth.client"));
        let expected_icon = icon_path_in(&tmp, "256x256");
        assert!(content.contains(&format!("Icon={}", expected_icon.display())));

        let changed_second = sync_desktop_integration_in(&tmp, &exe).unwrap();
        assert!(!changed_second, "second sync must be idempotent");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
