//! Cross-platform sandbox interface.
//!
//! [`SandboxPolicy`] is the fully resolved, canonical description of what the child may touch.
//! Backends translate it into OS primitives. The pure translation halves (`linux::plan`,
//! `macos::generate_profile`) compile on every OS so they can be unit-tested anywhere; only the
//! enforcement halves are `cfg`-gated.

pub mod linux;
pub mod macos;

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exit code used when Airlock itself fails (setup error, unenforceable policy, …).
pub const EXIT_AIRLOCK_ERROR: u8 = 125;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkMode {
    /// TCP only to Airlock's proxy on 127.0.0.1:`port` (plus `local_ports`); no UDP.
    /// `port` is 0 until the proxy is started.
    Proxied { port: u16 },
    /// No network restriction.
    Unrestricted,
    /// No IP sockets at all.
    Blocked,
}

/// Field order matters for TOML serialization (plain values before tables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Domains the proxy allows.
    pub allowed_domains: Vec<String>,
    /// Destination ports the proxy allows (`None` = any).
    pub allowed_ports: Option<Vec<u16>>,
    /// Local TCP ports reachable directly in proxied mode.
    pub local_ports: Vec<u16>,
    pub allow_private: bool,
    pub mode: NetworkMode,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_processes: Option<u64>,
    pub max_memory_bytes: Option<u64>,
    pub max_file_size_bytes: Option<u64>,
}

/// Everything a backend needs to enforce. All paths are absolute; existing ones are canonical.
///
/// Field order matters for TOML serialization (plain values before tables).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Read-write, recursively (minus deny/protect carve-outs).
    pub project_dir: PathBuf,
    /// Private per-session temp dir, exported as `TMPDIR`. Read-write.
    pub temp_dir: PathBuf,
    pub read_only: Vec<PathBuf>,
    pub read_write: Vec<PathBuf>,
    /// Never readable or writable. Wins over every grant.
    pub deny: Vec<PathBuf>,
    /// File-name globs denied anywhere inside `project_dir`.
    pub deny_patterns: Vec<String>,
    /// Readable but never writable. Wins over write grants.
    pub protect: Vec<PathBuf>,
    pub allow_unix_sockets: bool,
    pub allow_keychain: bool,
    pub network: NetworkPolicy,
    pub limits: ResourceLimits,
    /// Linux only: mount an overlay at `project_dir` (in a private user+mount namespace) before
    /// sandboxing. `None` for direct and copy-staged sessions.
    pub overlay: Option<OverlaySpec>,
}

/// Overlay workspace mounted by the Linux trampoline: the real project is the read-only lower
/// layer, the command's writes land in `upper`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlaySpec {
    pub lower: PathBuf,
    pub upper: PathBuf,
    pub work: PathBuf,
    /// Mount point; equals `SandboxPolicy::project_dir`.
    pub merged: PathBuf,
    /// Real top-level directories bind-mounted over `merged/<name>` (passthrough, not reviewed).
    pub binds: Vec<PathBuf>,
    /// Working directory for the command once the overlay is mounted.
    pub cwd: PathBuf,
}

/// What to execute once the sandbox is in place.
#[derive(Debug, Clone)]
pub struct LaunchSpec {
    /// Absolute path of the executable.
    pub program: PathBuf,
    /// `argv[0]` as the user typed it (sandbox-exec cannot forward it, so Linux-only).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub argv0: OsString,
    pub args: Vec<OsString>,
    /// Complete environment of the child (already scrubbed).
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
}

#[derive(Debug, Error)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub enum SandboxError {
    /// The host cannot enforce the policy. Never silently ignored (see `--unsafe-fallback`).
    #[error("this host cannot enforce the sandbox: {0}")]
    Unsupported(String),
    #[error("sandbox setup failed: {0}")]
    Setup(String),
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

impl SandboxError {
    pub fn io(context: impl Into<String>) -> impl FnOnce(io::Error) -> SandboxError {
        let context = context.into();
        move |source| SandboxError::Io { context, source }
    }
}

pub trait SandboxBackend {
    fn name(&self) -> &'static str;

    /// Verify this host can enforce `policy`. Returns capability notes for the banner.
    /// Must fail (not degrade) when a requested restriction is unavailable.
    fn probe(&self, policy: &SandboxPolicy) -> Result<Vec<String>, SandboxError>;

    /// Exact enforcement plan, for `--dry-run`.
    fn describe(&self, policy: &SandboxPolicy) -> Result<String, SandboxError>;

    /// Run the command inside the sandbox, wait for it, and return its exit code.
    fn run(&self, policy: &SandboxPolicy, launch: &LaunchSpec) -> Result<i32, SandboxError>;
}

/// The backend for the current OS, if any.
pub fn host_backend() -> Option<Box<dyn SandboxBackend>> {
    host_backend_impl()
}

#[cfg(target_os = "linux")]
fn host_backend_impl() -> Option<Box<dyn SandboxBackend>> {
    Some(Box::new(linux::LandlockBackend))
}

#[cfg(target_os = "macos")]
fn host_backend_impl() -> Option<Box<dyn SandboxBackend>> {
    Some(Box::new(macos::SeatbeltBackend))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn host_backend_impl() -> Option<Box<dyn SandboxBackend>> {
    None
}

/// Run without any sandbox. Only reachable through `--unsafe-fallback`.
pub fn run_unsandboxed(launch: &LaunchSpec) -> Result<i32, SandboxError> {
    let mut cmd = Command::new(&launch.program);
    cmd.args(&launch.args)
        .env_clear()
        .envs(launch.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&launch.cwd);
    spawn_and_wait(cmd)
}

/// Spawn `cmd` and wait for it. While it runs, the (unsandboxed) parent ignores terminal
/// SIGINT/SIGQUIT so that Ctrl+C reaches only the child and Airlock survives to clean up.
pub(crate) fn spawn_and_wait(mut cmd: Command) -> Result<i32, SandboxError> {
    let mut child = cmd
        .spawn()
        .map_err(SandboxError::io("failed to start the command"))?;
    #[cfg(target_os = "linux")]
    let _guard = linux::InteractiveSignalGuard::ignore();
    #[cfg(target_os = "macos")]
    let _guard = macos::InteractiveSignalGuard::ignore();
    let status = child
        .wait()
        .map_err(SandboxError::io("failed to wait for the command"))?;
    Ok(exit_code(status))
}

/// Shell-style exit code: the child's code, or 128 + signal number.
pub fn exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::path::Path;

    pub fn policy(project: &Path, temp: &Path) -> SandboxPolicy {
        SandboxPolicy {
            project_dir: project.to_path_buf(),
            temp_dir: temp.to_path_buf(),
            read_only: vec![],
            read_write: vec![],
            deny: vec![],
            deny_patterns: vec![".env".into(), ".env.*".into()],
            protect: vec![],
            allow_unix_sockets: false,
            allow_keychain: false,
            network: NetworkPolicy {
                allowed_domains: vec!["crates.io".into()],
                allowed_ports: Some(vec![80, 443]),
                local_ports: vec![],
                allow_private: false,
                mode: NetworkMode::Unrestricted,
            },
            limits: ResourceLimits {
                max_processes: Some(4096),
                max_memory_bytes: None,
                max_file_size_bytes: None,
            },
            overlay: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_roundtrips_through_toml() {
        let mut p = test_support::policy(std::path::Path::new("/p"), std::path::Path::new("/t"));
        for mode in [
            NetworkMode::Unrestricted,
            NetworkMode::Blocked,
            NetworkMode::Proxied { port: 41234 },
        ] {
            p.network.mode = mode;
            p.network.local_ports = vec![3000];
            p.overlay = Some(OverlaySpec {
                lower: "/p".into(),
                upper: "/w/.airlock/upper".into(),
                work: "/w/.airlock/work".into(),
                merged: "/w/p".into(),
                binds: vec!["/p/node_modules".into()],
                cwd: "/w/p/src".into(),
            });
            let text = toml::to_string(&p).unwrap();
            let back: SandboxPolicy = toml::from_str(&text).unwrap();
            assert_eq!(p, back, "{text}");
        }
    }
}
