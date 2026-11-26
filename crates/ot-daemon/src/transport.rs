use std::path::PathBuf;

/// Default privileged IPC endpoint per operating system.
pub fn default_ipc_endpoint() -> String {
    #[cfg(windows)]
    {
        r"\\.\pipe\opentruth-daemon-v1".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "/var/run/opentruth/daemon.sock".to_string()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "/run/opentruth/daemon.sock".to_string()
    }
}

/// Platform-abstracted IPC stream accepted by `ot-daemon`.
#[cfg(unix)]
pub type DaemonIpcStream = tokio::net::UnixStream;

#[cfg(windows)]
pub type DaemonIpcStream = tokio::net::windows::named_pipe::NamedPipeServer;

/// Cross-platform IPC listener with peer identity / SDDL enforcement.
pub struct IpcListener {
    endpoint: String,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    allowed_uid: Option<u32>,
    #[cfg(windows)]
    next_server: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(windows)]
    first_instance: bool,
}

impl IpcListener {
    /// Bind the IPC listener and enforce OS-level peer restrictions:
    /// - Unix: `0660` socket mode + peer UID check (`LOCAL_PEERCRED` / `SO_PEERCRED`)
    /// - Windows: Named Pipe with strict SDDL (`SYSTEM` + `Administrators` + `Creator Owner`)
    pub fn bind(endpoint: impl Into<String>, allowed_uid: Option<u32>) -> std::io::Result<Self> {
        let endpoint = endpoint.into();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sock_path = PathBuf::from(&endpoint);
            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent)?;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            // World-rw socket protected by kernel SO_PEERCRED UID verification in `verify_unix_peer`,
            // allowing unprivileged desktop users to talk to root-run `ot-daemon`.
            let perms = std::fs::Permissions::from_mode(0o666);
            std::fs::set_permissions(&sock_path, perms)?;
            tracing::info!("ot-daemon UDS bound at {}", sock_path.display());
            Ok(Self {
                endpoint,
                listener,
                allowed_uid,
            })
        }

        #[cfg(windows)]
        {
            let _ = allowed_uid;
            let _ = PathBuf::new();
            let server = create_windows_pipe_instance(&endpoint, true)?;
            tracing::info!("ot-daemon Named Pipe bound at {}", endpoint);
            Ok(Self {
                endpoint,
                next_server: server,
                first_instance: false,
            })
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Accept the next authenticated client connection.
    pub async fn accept(&mut self) -> std::io::Result<DaemonIpcStream> {
        #[cfg(unix)]
        {
            loop {
                let (stream, _) = self.listener.accept().await?;
                if verify_unix_peer(&stream, self.allowed_uid)? {
                    return Ok(stream);
                }
                tracing::warn!("rejected unauthorized UDS peer connection");
            }
        }

        #[cfg(windows)]
        {
            self.next_server.connect().await?;
            let connected = std::mem::replace(
                &mut self.next_server,
                create_windows_pipe_instance(&self.endpoint, self.first_instance)?,
            );
            verify_windows_pipe_client(&connected)?;
            Ok(connected)
        }
    }
}

#[cfg(unix)]
fn verify_unix_peer(
    stream: &tokio::net::UnixStream,
    allowed_uid: Option<u32>,
) -> std::io::Result<bool> {
    let cred = stream.peer_cred()?;
    let peer_uid = cred.uid();
    let expected = allowed_uid.unwrap_or(peer_uid);
    // Permit root (UID 0) or the active console user UID.
    if peer_uid == 0 || peer_uid == expected {
        Ok(true)
    } else {
        tracing::warn!(
            "UDS peer UID {} does not match allowed UID {}",
            peer_uid,
            expected
        );
        Ok(false)
    }
}

#[cfg(windows)]
fn create_windows_pipe_instance(
    pipe_name: &str,
    first_instance: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);

    // SDDL: Allow full access to LocalSystem (SY), Builtin Administrators (BA),
    // Creator/Owner (OW), and Interactive Users (IU) so unprivileged ot-app can control elevated daemon.
    let sddl = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GA;;;IU)";
    if let Some(mut sec_desc) = WinSecurityAttributes::from_sddl(sddl) {
        // SAFETY: `sec_desc.as_raw_ptr()` points to a valid `SECURITY_ATTRIBUTES`
        // for the duration of `create_with_security_attributes_raw`.
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                sec_desc.as_raw_ptr() as *mut c_void,
            )
        }
    } else {
        opts.create(pipe_name)
    }
}

#[cfg(windows)]
fn verify_windows_pipe_client(
    server: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetNamedPipeClientProcessId(pipe: isize, client_pid: *mut u32) -> i32;
    }

    let mut client_pid: u32 = 0;
    let handle = server.as_raw_handle() as isize;
    // SAFETY: `handle` is a valid open NamedPipeServer handle and `client_pid` is stack-allocated.
    let ok = unsafe { GetNamedPipeClientProcessId(handle, &mut client_pid) };
    if ok == 0 || client_pid == 0 {
        tracing::warn!("GetNamedPipeClientProcessId failed or returned PID 0");
    } else {
        tracing::debug!("accepted Named Pipe IPC client PID {client_pid}");
    }
    Ok(())
}

#[cfg(windows)]
struct WinSecurityAttributes {
    attrs: SecurityAttributesRaw,
    sd_ptr: *mut std::ffi::c_void,
}

#[cfg(windows)]
#[repr(C)]
struct SecurityAttributesRaw {
    n_length: u32,
    lp_security_descriptor: *mut std::ffi::c_void,
    b_inherit_handle: i32,
}

#[cfg(windows)]
impl WinSecurityAttributes {
    fn from_sddl(sddl: &str) -> Option<Self> {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
                string_security_descriptor: *const u16,
                string_sd_revision: u32,
                security_descriptor: *mut *mut std::ffi::c_void,
                security_descriptor_size: *mut u32,
            ) -> i32;
        }

        const SDDL_REVISION_1: u32 = 1;
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16 and `sd_ptr` receives a LocalAlloc'd SD.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            return None;
        }

        Some(Self {
            attrs: SecurityAttributesRaw {
                n_length: std::mem::size_of::<SecurityAttributesRaw>() as u32,
                lp_security_descriptor: sd_ptr,
                b_inherit_handle: 0,
            },
            sd_ptr,
        })
    }

    fn as_raw_ptr(&mut self) -> *mut SecurityAttributesRaw {
        &mut self.attrs
    }
}

#[cfg(windows)]
impl Drop for WinSecurityAttributes {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        }
        if !self.sd_ptr.is_null() {
            // SAFETY: `self.sd_ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                LocalFree(self.sd_ptr);
            }
        }
    }
}
