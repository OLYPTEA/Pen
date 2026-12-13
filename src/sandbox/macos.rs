//! macOS backend: a generated Seatbelt (SBPL) profile run through `/usr/bin/sandbox-exec`.
//!
//! Every policy-derived path enters the profile as a `-D NAME=value` parameter referenced with
//! `(param "NAME")`; only compile-time constants are interpolated into the profile text, so a
//! hostile directory name cannot inject SBPL. Denies are expressed twice — as `require-not`
//! exclusions on every allow, and as trailing `deny` rules — so correctness does not depend on
//! SBPL rule precedence.

#![allow(unsafe_code)]
// The generator is only called at run time on macOS; elsewhere it is compiled for its unit tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::fmt::Write as _;
use std::path::Path;

use super::{NetworkMode, SandboxError, SandboxPolicy};

pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Read-only system locations (constants; safe to inline).
pub const SYSTEM_READ_ONLY: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
    "/Applications",
    "/opt",
    "/nix",
    "/private/etc",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    "/private/var/select",
    "/private/var/db/xcode_select_link",
    "/private/var/run/resolv.conf",
    "/dev",
];

/// Device nodes the child may write.
const DEVICE_WRITE_LITERALS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/dtracehelper",
];

/// Mach services backing the login keychain (`security`, SecItem*).
const KEYCHAIN_SERVICES: &[&str] = &[
    "com.apple.SecurityServer",
    "com.apple.securityd.xpc",
    "com.apple.secd",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltProfile {
    pub text: String,
    /// `(name, value)` pairs passed as `-D name=value`.
    pub params: Vec<(String, String)>,
}

#[derive(Default)]
struct Params {
    list: Vec<(String, String)>,
}

impl Params {
    /// Register `path` and return an SBPL `subpath` filter referencing it.
    fn subpath(&mut self, prefix: &str, path: &Path) -> Result<String, SandboxError> {
        let value = path.to_str().ok_or_else(|| {
            SandboxError::Setup(format!("path is not valid UTF-8: {}", path.display()))
        })?;
        let name = format!("{prefix}{}", self.list.len());
        self.list.push((name.clone(), value.to_string()));
        Ok(format!("(subpath (param \"{name}\"))"))
    }
}

/// Convert a file-name glob into an SBPL regex matching that name (and anything below it) at
/// any depth. Non-alphanumerics are bracket-escaped; quotes/backslashes are rejected upstream.
pub fn glob_to_regex(glob: &str) -> Result<String, SandboxError> {
    let mut re = String::from("/");
    for c in glob.chars() {
        match c {
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c if c.is_ascii_alphanumeric() || c == '_' => re.push(c),
            '"' | '\\' => {
                return Err(SandboxError::Setup(format!(
                    "unsupported character in pattern {glob:?}"
                )))
            }
            '^' => re.push_str("\\^"),
            c if c.is_control() || c == '/' => {
                return Err(SandboxError::Setup(format!(
                    "unsupported character in pattern {glob:?}"
                )))
            }
            c => {
                re.push('[');
                re.push(c);
                re.push(']');
            }
        }
    }
    re.push_str("(/|$)");
    Ok(format!("(regex #\"{re}\")"))
}

fn any_of(filters: &[String]) -> String {
    format!("(require-any {})", filters.join(" "))
}

/// `(allow <ops> (require-all (require-any allow…) (require-not (require-any except…))))`.
fn allow_except(out: &mut String, ops: &str, allow: &[String], except: &[String]) {
    if allow.is_empty() {
        return;
    }
    let _ = if except.is_empty() {
        writeln!(out, "(allow {ops} {})", any_of(allow))
    } else {
        writeln!(
            out,
            "(allow {ops} (require-all {} (require-not {})))",
            any_of(allow),
            any_of(except)
        )
    };
}

pub fn generate_profile(policy: &SandboxPolicy) -> Result<SeatbeltProfile, SandboxError> {
    let mut params = Params::default();
    let const_subpath = |p: &str| format!("(subpath \"{p}\")");

    let mut deny = Vec::new();
    for p in &policy.deny {
        deny.push(params.subpath("DENY", p)?);
    }
    for pat in &policy.deny_patterns {
        deny.push(glob_to_regex(pat)?);
    }
    let mut protect = Vec::new();
    for p in &policy.protect {
        protect.push(params.subpath("PROTECT", p)?);
    }

    let mut writable = vec![
        params.subpath("PROJECT", &policy.project_dir)?,
        params.subpath("TMP", &policy.temp_dir)?,
    ];
    for p in &policy.read_write {
        writable.push(params.subpath("RW", p)?);
    }
    let mut readable: Vec<String> = SYSTEM_READ_ONLY.iter().map(|p| const_subpath(p)).collect();
    readable.push("(literal \"/\")".into());
    for p in &policy.read_only {
        readable.push(params.subpath("RO", p)?);
    }
    readable.extend(writable.iter().cloned());

    let mut devices: Vec<String> = DEVICE_WRITE_LITERALS
        .iter()
        .map(|d| format!("(literal \"{d}\")"))
        .collect();
    devices.push("(regex #\"^/dev/ttys[0-9]+$\")".into());
    devices.push("(subpath \"/dev/fd\")".into());

    let mut write_except = deny.clone();
    write_except.extend(protect.iter().cloned());

    let mut t = String::new();
    t.push_str(";; Generated by airlock. Do not edit.\n(version 1)\n(deny default)\n\n");
    t.push_str(
        ";; processes and basic system services\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow process-info* (target same-sandbox))\n\
         (allow signal (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow pseudo-tty)\n\
         (allow ipc-posix-shm* ipc-posix-sem)\n\
         (allow user-preference-read)\n\
         (allow iokit-open (iokit-user-client-class \"RootDomainUserClient\"))\n\
         (allow system-socket)\n\
         (allow file-read-metadata)\n",
    );
    let ttys = "(literal \"/dev/tty\") (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\")";
    let _ = writeln!(t, "(allow file-ioctl {ttys})");
    let keychain: Vec<String> = KEYCHAIN_SERVICES
        .iter()
        .map(|s| format!("(global-name \"{s}\")"))
        .collect();
    if policy.allow_keychain {
        t.push_str("(allow mach-lookup)\n");
    } else {
        let _ = writeln!(t, "(allow mach-lookup (require-not {}))", any_of(&keychain));
    }

    t.push_str("\n;; filesystem\n");
    allow_except(&mut t, "file-read*", &readable, &deny);
    allow_except(&mut t, "file-write*", &writable, &write_except);
    let _ = writeln!(t, "(allow file-read* file-write* {})", devices.join(" "));

    t.push_str("\n;; network\n");
    t.push_str(
        "(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))\n",
    );
    match policy.network.mode {
        NetworkMode::Unrestricted => t.push_str(
            "(allow network-outbound (remote ip \"*:*\"))\n\
             (allow network-inbound (local ip \"*:*\"))\n\
             (allow network-bind (local ip \"*:*\"))\n",
        ),
        NetworkMode::Proxied { port } => {
            if port == 0 {
                return Err(SandboxError::Setup("proxy port was never assigned".into()));
            }
            // Ports are integers, so interpolating them cannot inject SBPL.
            for p in std::iter::once(port).chain(policy.network.local_ports.iter().copied()) {
                let _ = writeln!(t, "(allow network-outbound (remote ip \"localhost:{p}\"))");
            }
            t.push_str(
                "(allow network-bind (local ip \"localhost:*\"))\n\
                 (allow network-inbound (local ip \"localhost:*\"))\n",
            );
        }
        NetworkMode::Blocked => {}
    }
    if policy.allow_unix_sockets {
        t.push_str(
            "(allow network-outbound (remote unix-socket))\n\
             (allow network-bind network-inbound (local unix-socket))\n",
        );
    }

    t.push_str("\n;; explicit denies (redundant with the exclusions above, by design)\n");
    if !deny.is_empty() {
        let _ = writeln!(t, "(deny file-read* file-write* {})", deny.join(" "));
    }
    if !protect.is_empty() {
        let _ = writeln!(t, "(deny file-write* {})", protect.join(" "));
    }
    if !policy.allow_keychain {
        let _ = writeln!(t, "(deny mach-lookup {})", keychain.join(" "));
    }

    Ok(SeatbeltProfile {
        text: t,
        params: params.list,
    })
}

pub fn render_profile(profile: &SeatbeltProfile) -> String {
    let mut out = String::from("Seatbelt parameters:\n");
    for (k, v) in &profile.params {
        let _ = writeln!(out, "  -D {k}={v}");
    }
    out.push_str("Seatbelt profile:\n");
    out.push_str(&profile.text);
    out
}

#[cfg(target_os = "macos")]
pub use enforce::{InteractiveSignalGuard, SeatbeltBackend};

#[cfg(target_os = "macos")]
mod enforce {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use nix::sys::signal::{signal, SigHandler, Signal};

    use super::*;
    use crate::sandbox::{spawn_and_wait, LaunchSpec, ResourceLimits, SandboxBackend};

    pub struct SeatbeltBackend;

    impl SandboxBackend for SeatbeltBackend {
        fn name(&self) -> &'static str {
            "macos-seatbelt"
        }

        fn probe(&self, _policy: &SandboxPolicy) -> Result<Vec<String>, SandboxError> {
            if !Path::new(SANDBOX_EXEC).is_file() {
                return Err(SandboxError::Unsupported(format!(
                    "{SANDBOX_EXEC} not found"
                )));
            }
            // Seatbelt cannot be nested: fail now, with a clear reason, if we are already sandboxed.
            let ok = Command::new(SANDBOX_EXEC)
                .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err(SandboxError::Unsupported(
                    "sandbox-exec cannot apply a profile here (already running inside a sandbox?)"
                        .into(),
                ));
            }
            Ok(vec!["Seatbelt via sandbox-exec".into()])
        }

        fn describe(&self, policy: &SandboxPolicy) -> Result<String, SandboxError> {
            Ok(render_profile(&generate_profile(policy)?))
        }

        fn run(&self, policy: &SandboxPolicy, launch: &LaunchSpec) -> Result<i32, SandboxError> {
            let profile = generate_profile(policy)?;
            let mut cmd = Command::new(SANDBOX_EXEC);
            cmd.arg("-p").arg(&profile.text);
            for (k, v) in &profile.params {
                cmd.arg("-D").arg(format!("{k}={v}"));
            }
            cmd.arg(&launch.program)
                .args(&launch.args)
                .env_clear()
                .envs(launch.env.iter().map(|(k, v)| (k, v)))
                .current_dir(&launch.cwd);
            let limits = policy.limits;
            // SAFETY: the closure runs between fork and exec; it only calls getrlimit/setrlimit
            // (async-signal-safe) and builds io::Errors from raw errno values (no allocation).
            unsafe {
                cmd.pre_exec(move || apply_rlimits(&limits));
            }
            spawn_and_wait(cmd)
        }
    }

    fn apply_rlimits(limits: &ResourceLimits) -> io::Result<()> {
        lower(libc::RLIMIT_CORE, 0)?;
        if let Some(n) = limits.max_processes {
            lower(libc::RLIMIT_NPROC, n)?;
        }
        if let Some(b) = limits.max_memory_bytes {
            lower(libc::RLIMIT_AS, b)?;
        }
        if let Some(b) = limits.max_file_size_bytes {
            lower(libc::RLIMIT_FSIZE, b)?;
        }
        Ok(())
    }

    /// Set soft = hard = min(value, current hard). Never raises a limit. Allocation-free.
    fn lower(resource: libc::c_int, value: u64) -> io::Result<()> {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `current` is a valid, writable rlimit for the duration of the call.
        if unsafe { libc::getrlimit(resource, &mut current) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let v = value.min(current.rlim_max);
        let new = libc::rlimit {
            rlim_cur: v,
            rlim_max: v,
        };
        // SAFETY: `new` is a valid rlimit that outlives the call.
        if unsafe { libc::setrlimit(resource, &new) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// See the Linux counterpart.
    pub struct InteractiveSignalGuard {
        previous: Vec<(Signal, SigHandler)>,
    }

    impl InteractiveSignalGuard {
        pub fn ignore() -> Self {
            let mut previous = Vec::new();
            for sig in [Signal::SIGINT, Signal::SIGQUIT] {
                // SAFETY: installing SIG_IGN runs no Rust code in signal context.
                if let Ok(old) = unsafe { signal(sig, SigHandler::SigIgn) } {
                    previous.push((sig, old));
                }
            }
            InteractiveSignalGuard { previous }
        }
    }

    impl Drop for InteractiveSignalGuard {
        fn drop(&mut self) {
            for (sig, old) in self.previous.drain(..) {
                // SAFETY: restores the disposition that was installed before `ignore()`.
                let _ = unsafe { signal(sig, old) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::test_support;
    use std::path::PathBuf;

    fn policy() -> SandboxPolicy {
        let mut p = test_support::policy(Path::new("/Users/u/proj"), Path::new("/private/tmp/s"));
        p.deny = vec![PathBuf::from("/Users/u/.ssh")];
        p.protect = vec![PathBuf::from("/Users/u/proj/.git/hooks")];
        p
    }

    #[test]
    fn paths_only_enter_through_params() {
        let mut p = policy();
        p.project_dir = PathBuf::from("/Users/u/evil\")(allow default)(\"");
        let prof = generate_profile(&p).unwrap();
        assert!(!prof.text.contains("evil"));
        assert!(!prof.text.contains("/Users/u"));
        assert!(prof
            .params
            .iter()
            .any(|(k, v)| k.starts_with("PROJECT") && v.contains("evil")));
    }

    #[test]
    fn denies_are_excluded_from_allows_and_repeated_at_the_end() {
        let prof = generate_profile(&policy()).unwrap();
        let deny_param = prof
            .params
            .iter()
            .find(|(_, v)| v == "/Users/u/.ssh")
            .map(|(k, _)| k.clone())
            .unwrap();
        let reads = prof
            .text
            .lines()
            .find(|l| l.starts_with("(allow file-read* (require-all"))
            .unwrap();
        assert!(reads.contains(&format!(
            "(require-not (require-any (subpath (param \"{deny_param}\"))"
        )));
        assert!(reads.contains(r#"(regex #"/[.]env(/|$)")"#));
        assert!(prof
            .text
            .contains("(deny file-read* file-write* (subpath (param \"DENY0\"))"));
        assert!(prof
            .text
            .contains("(deny file-write* (subpath (param \"PROTECT"));
        assert!(prof.text.starts_with(";; Generated by airlock"));
        assert!(prof.text.contains("(deny default)"));
    }

    #[test]
    fn keychain_and_network_follow_policy() {
        let mut p = policy();
        let prof = generate_profile(&p).unwrap();
        assert!(prof
            .text
            .contains("(deny mach-lookup (global-name \"com.apple.SecurityServer\")"));
        assert!(prof.text.contains("(remote ip \"*:*\")"));

        p.allow_keychain = true;
        p.network.mode = NetworkMode::Blocked;
        let prof = generate_profile(&p).unwrap();
        assert!(!prof.text.contains("com.apple.SecurityServer"));
        assert!(!prof.text.contains("(remote ip"));
    }

    #[test]
    fn proxied_mode_only_reaches_the_proxy() {
        let mut p = policy();
        p.network.mode = NetworkMode::Proxied { port: 41234 };
        p.network.local_ports = vec![3000];
        let prof = generate_profile(&p).unwrap();
        assert!(prof.text.contains("(remote ip \"localhost:41234\")"));
        assert!(prof.text.contains("(remote ip \"localhost:3000\")"));
        assert!(!prof.text.contains("(remote ip \"*:*\")"));

        p.network.mode = NetworkMode::Proxied { port: 0 };
        assert!(generate_profile(&p).is_err());
    }

    #[test]
    fn glob_regex_conversion() {
        assert_eq!(glob_to_regex(".env").unwrap(), r#"(regex #"/[.]env(/|$)")"#);
        assert_eq!(
            glob_to_regex(".env.*").unwrap(),
            r#"(regex #"/[.]env[.][^/]*(/|$)")"#
        );
        assert_eq!(
            glob_to_regex("*.pem").unwrap(),
            r#"(regex #"/[^/]*[.]pem(/|$)")"#
        );
        assert!(glob_to_regex("a\"b").is_err());
        assert!(glob_to_regex("a/b").is_err());
    }
}
