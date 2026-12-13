//! Linux backend: Landlock (ABI v1–v10, best effort above v1) + seccomp + rlimits.
//!
//! # Carve-outs
//!
//! Landlock can only *allow*: a right granted on a directory covers its whole subtree. To deny
//! `project/.env` while granting `project/`, every granted directory with a denied (or, for write
//! grants, protected) descendant is **split**: it gets `READ_DIR` only, and each existing child
//! is visited recursively with the original access. Symlinks are never granted while splitting —
//! access through them resolves to the target, which needs its own rule.
//!
//! # Process model
//!
//! The parent re-executes itself as a trampoline (`argv[1] == TRAMPOLINE_ARG`) with the policy
//! in [`POLICY_ENV`]. The single-threaded trampoline applies rlimits → Landlock → seccomp and
//! then `execve`s the target; on any error it exits 125 without executing anything.

#![allow(unsafe_code)]
// The planner is only called at run time on Linux; elsewhere it is compiled for its unit tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::{SandboxError, SandboxPolicy};
use crate::config::glob_match;

/// Hidden first argument that turns `airlock` into the sandbox trampoline.
pub const TRAMPOLINE_ARG: &str = "__airlock-sandbox-exec";

/// Directories not searched for deny-pattern matches (vendored/generated trees). A `.env` inside
/// them is *not* denied.
pub const SKIP_PATTERN_WALK: &[&str] = &[
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".gradle",
];

/// Refuse (fail closed) rather than walk unbounded trees looking for `.env` files.
const MAX_WALK_ENTRIES: usize = 2_000_000;

/// Read-only system paths. Missing entries are skipped; symlinks are resolved.
/// `/etc` is curated rather than granted wholesale.
pub const SYSTEM_READ_ONLY: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/opt",
    "/nix/store",
    "/run/current-system",
    "/proc",
    "/sys",
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/etc/ca-certificates.conf",
    "/etc/crypto-policies",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/timezone",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/os-release",
    "/etc/lsb-release",
    "/etc/debian_version",
    "/etc/protocols",
    "/etc/services",
    "/etc/mime.types",
    "/etc/gitconfig",
    "/etc/inputrc",
    "/etc/terminfo",
    "/etc/locale.alias",
    "/etc/locale.conf",
    "/etc/default/locale",
    "/etc/environment",
    "/etc/shells",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/zsh",
    "/etc/zshenv",
    "/etc/zshrc",
    "/etc/fonts",
    "/etc/pip.conf",
];

/// Device nodes the child may open read-write (terminal, PTYs, entropy, shared memory).
pub const DEVICES_READ_WRITE: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
    "/dev/tty",
    "/dev/ptmx",
    "/dev/pts",
    "/dev/shm",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleAccess {
    /// `READ_DIR` only — a split directory.
    ListOnly,
    Read,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlannedRule {
    pub path: PathBuf,
    pub access: RuleAccess,
    pub is_dir: bool,
}

#[derive(Debug, Default)]
pub struct RulePlan {
    pub rules: Vec<PlannedRule>,
    /// Concrete denied paths, including deny-pattern matches found in the project.
    pub denied: Vec<PathBuf>,
    pub split_dirs: Vec<PathBuf>,
    pub skipped_symlinks: Vec<PathBuf>,
}

/// Plan Landlock rules for `policy` on this host (system paths + devices included).
pub fn plan(policy: &SandboxPolicy) -> Result<RulePlan, SandboxError> {
    let mut base = Vec::new();
    for (list, access) in [
        (SYSTEM_READ_ONLY, RuleAccess::Read),
        (DEVICES_READ_WRITE, RuleAccess::ReadWrite),
    ] {
        for p in list {
            if let Ok(canon) = fs::canonicalize(p) {
                base.push((canon, access));
            }
        }
    }
    plan_with(policy, &base)
}

/// Plan Landlock rules for `policy` plus the given base grants (canonical paths).
pub fn plan_with(
    policy: &SandboxPolicy,
    base: &[(PathBuf, RuleAccess)],
) -> Result<RulePlan, SandboxError> {
    let mut deny = policy.deny.clone();
    deny.extend(find_pattern_matches(
        &policy.project_dir,
        &policy.deny_patterns,
    )?);
    deny.sort();
    deny.dedup();

    let mut grants: Vec<(PathBuf, RuleAccess)> = base.to_vec();
    grants.extend(
        policy
            .read_only
            .iter()
            .map(|p| (p.clone(), RuleAccess::Read)),
    );
    grants.extend(
        policy
            .read_write
            .iter()
            .map(|p| (p.clone(), RuleAccess::ReadWrite)),
    );
    grants.push((policy.project_dir.clone(), RuleAccess::ReadWrite));
    grants.push((policy.temp_dir.clone(), RuleAccess::ReadWrite));

    let mut planner = Planner {
        deny: &deny,
        protect: &policy.protect,
        rules: BTreeSet::new(),
        split_dirs: BTreeSet::new(),
        skipped_symlinks: BTreeSet::new(),
    };
    for (path, access) in &grants {
        planner.visit(path, *access)?;
    }
    Ok(RulePlan {
        rules: planner.rules.into_iter().collect(),
        split_dirs: planner.split_dirs.into_iter().collect(),
        skipped_symlinks: planner.skipped_symlinks.into_iter().collect(),
        denied: deny,
    })
}

struct Planner<'a> {
    deny: &'a [PathBuf],
    protect: &'a [PathBuf],
    rules: BTreeSet<PlannedRule>,
    split_dirs: BTreeSet<PathBuf>,
    skipped_symlinks: BTreeSet<PathBuf>,
}

impl Planner<'_> {
    fn visit(&mut self, path: &Path, access: RuleAccess) -> Result<(), SandboxError> {
        if self.deny.iter().any(|d| path.starts_with(d)) {
            return Ok(());
        }
        let access = if access == RuleAccess::ReadWrite
            && self.protect.iter().any(|q| path.starts_with(q))
        {
            RuleAccess::Read
        } else {
            access
        };
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(SandboxError::io(format!("cannot stat {}", path.display()))(
                    e,
                ))
            }
        };
        let strictly_below =
            |list: &[PathBuf]| list.iter().any(|d| d != path && d.starts_with(path));
        let must_split = meta.is_dir()
            && (strictly_below(self.deny)
                || (access == RuleAccess::ReadWrite && strictly_below(self.protect)));
        if !must_split {
            self.rules.insert(PlannedRule {
                path: path.to_path_buf(),
                access,
                is_dir: meta.is_dir(),
            });
            return Ok(());
        }

        self.split_dirs.insert(path.to_path_buf());
        self.rules.insert(PlannedRule {
            path: path.to_path_buf(),
            access: RuleAccess::ListOnly,
            is_dir: true,
        });
        let mut children = fs::read_dir(path)
            .map_err(SandboxError::io(format!("cannot list {}", path.display())))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(SandboxError::io(format!("cannot list {}", path.display())))?;
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let child_path = child.path();
            let ft = child.file_type().map_err(SandboxError::io(format!(
                "cannot stat {}",
                child_path.display()
            )))?;
            if ft.is_symlink() {
                self.skipped_symlinks.insert(child_path);
                continue;
            }
            self.visit(&child_path, access)?;
        }
        Ok(())
    }
}

/// Every path under `root` whose file name matches one of `patterns`. Symlinked matches also
/// contribute their target, so `.env -> config/secrets` denies `config/secrets` too.
pub fn find_pattern_matches(
    root: &Path,
    patterns: &[String],
) -> Result<Vec<PathBuf>, SandboxError> {
    let mut hits = Vec::new();
    if patterns.is_empty() {
        return Ok(hits);
    }
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            // Unreadable to us means unreadable to the (same-uid) child as well.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
            Err(e) => {
                return Err(SandboxError::io(format!("cannot list {}", dir.display()))(
                    e,
                ))
            }
        };
        for entry in entries {
            let entry =
                entry.map_err(SandboxError::io(format!("cannot list {}", dir.display())))?;
            seen += 1;
            if seen > MAX_WALK_ENTRIES {
                return Err(SandboxError::Setup(format!(
                    "{} has more than {MAX_WALK_ENTRIES} entries; refusing to guess which files to deny",
                    root.display()
                )));
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(SandboxError::io(format!("cannot stat {}", path.display())))?;
            if patterns.iter().any(|p| glob_match(p, &name)) {
                if ft.is_symlink() {
                    if let Ok(target) = fs::canonicalize(&path) {
                        hits.push(target);
                    }
                }
                hits.push(path);
                continue;
            }
            if ft.is_dir() && !SKIP_PATTERN_WALK.contains(&&*name) {
                stack.push(path);
            }
        }
    }
    hits.sort();
    Ok(hits)
}

/// Human-readable plan for `--dry-run`.
pub fn render_plan(plan: &RulePlan) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Landlock rules ({}):", plan.rules.len());
    for r in &plan.rules {
        let access = match r.access {
            RuleAccess::ListOnly => "list",
            RuleAccess::Read => "read",
            RuleAccess::ReadWrite => "rw  ",
        };
        let _ = writeln!(out, "  {access}  {}", r.path.display());
    }
    if !plan.split_dirs.is_empty() {
        let _ = writeln!(
            out,
            "Split directories (no new top-level entries can be created inside):"
        );
        for d in &plan.split_dirs {
            let _ = writeln!(out, "  {}", d.display());
        }
    }
    let existing: Vec<_> = plan.denied.iter().filter(|p| p.exists()).collect();
    let _ = writeln!(out, "Denied paths present on disk ({}):", existing.len());
    for d in existing {
        let _ = writeln!(out, "  {}", d.display());
    }
    if !plan.skipped_symlinks.is_empty() {
        let _ = writeln!(
            out,
            "Symlinks in split directories (not granted; usable only if their target is): {}",
            plan.skipped_symlinks.len()
        );
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Overlay workspace primitives
// ---------------------------------------------------------------------------------------------

/// Hidden first argument that turns `airlock` into the overlay capability probe.
pub const OVERLAY_PROBE_ARG: &str = "__airlock-overlay-probe";

/// Mount options for an unprivileged overlay. Paths containing the option separators cannot be
/// expressed safely, so they are rejected rather than escaped.
pub fn overlay_options(lower: &Path, upper: &Path, work: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for (key, path) in [("lowerdir", lower), ("upperdir", upper), ("workdir", work)] {
        let s = path
            .to_str()
            .ok_or_else(|| format!("{} is not valid UTF-8", path.display()))?;
        if s.contains([',', ':', '\\']) || s.chars().any(char::is_control) {
            return Err(format!(
                "{s} contains a character overlayfs options cannot express (',' ':' '\\')"
            ));
        }
        parts.push(format!("{key}={s}"));
    }
    // userxattr: unprivileged mounts keep overlay metadata in user.overlay.* xattrs.
    parts.push("userxattr".into());
    Ok(parts.join(","))
}

/// Is `path` an overlay whiteout (a 0:0 character device)?
pub fn is_whiteout(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        meta.file_type().is_char_device() && meta.rdev() == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

#[cfg(target_os = "linux")]
fn c_path(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

const OPAQUE_XATTR: &std::ffi::CStr = c"user.overlay.opaque";

/// Create an overlay whiteout at `path`, hiding the lower-layer entry of the same name.
/// Unprivileged since Linux 5.8 (0:0 character devices are exempt from CAP_MKNOD).
#[cfg(target_os = "linux")]
pub fn make_whiteout(path: &Path) -> io::Result<()> {
    let c = c_path(path)?;
    // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
    let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Did the overlay mark this upper-layer directory opaque (lower contents replaced)?
#[cfg(target_os = "linux")]
pub fn is_opaque_dir(path: &Path) -> bool {
    let Ok(c) = c_path(path) else {
        return false;
    };
    let mut buf = [0u8; 4];
    // SAFETY: both strings are NUL-terminated and `buf` is writable for `buf.len()` bytes.
    let n = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            OPAQUE_XATTR.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    n == 1 && buf.first() == Some(&b'y')
}

/// Test helper: mark a directory opaque the way overlayfs does.
#[cfg(all(test, target_os = "linux"))]
pub fn mark_opaque(path: &Path) -> io::Result<()> {
    let c = c_path(path)?;
    // SAFETY: valid NUL-terminated strings and a 1-byte value buffer.
    let rc = unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            OPAQUE_XATTR.as_ptr(),
            b"y".as_ptr().cast(),
            1,
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub use enforce::{
    overlay_available, overlay_probe_main, trampoline_main, InteractiveSignalGuard, LandlockBackend,
};

#[cfg(target_os = "linux")]
mod enforce {
    use std::collections::BTreeMap;
    use std::convert::Infallible;
    use std::ffi::OsString;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use landlock::{
        Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort,
        PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, ABI,
    };
    use nix::sys::resource::{getrlimit, setrlimit, Resource};
    use nix::sys::signal::{signal, SigHandler, Signal};
    use seccompiler::{
        sock_filter, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
        SeccompFilter, SeccompRule, TargetArch,
    };

    use super::*;
    use crate::policy::POLICY_ENV;
    use crate::sandbox::{spawn_and_wait, LaunchSpec, NetworkMode, ResourceLimits, SandboxBackend};

    /// Highest Landlock ABI this build knows how to request.
    const TARGET_ABI: ABI = ABI::V10;

    // asm-generic ioctl numbers (identical on x86_64 and aarch64).
    const TIOCSTI: u64 = 0x5412;
    const TIOCLINUX: u64 = 0x541C;

    pub struct LandlockBackend;

    impl SandboxBackend for LandlockBackend {
        fn name(&self) -> &'static str {
            "linux-landlock"
        }

        fn probe(&self, policy: &SandboxPolicy) -> Result<Vec<String>, SandboxError> {
            let abi = kernel_landlock_abi()?;
            TargetArch::try_from(std::env::consts::ARCH).map_err(|_| {
                SandboxError::Unsupported(format!(
                    "seccomp filtering is not supported on {}",
                    std::env::consts::ARCH
                ))
            })?;
            let mut notes = vec![format!("Landlock ABI v{abi}")];
            let missing = [
                (2, "cross-directory rename/link is always denied (ABI < 2)"),
                (3, "truncate(2) is not restricted (ABI < 3)"),
                (5, "device ioctls are not restricted (ABI < 5)"),
                (6, "signals/abstract sockets are not scoped (ABI < 6)"),
            ];
            for (min, note) in missing {
                if abi < min {
                    notes.push(note.to_string());
                }
            }
            if !policy.allow_unix_sockets && abi < 9 {
                notes.push("Unix sockets blocked via seccomp (ABI < 9)".into());
            }
            if matches!(policy.network.mode, NetworkMode::Proxied { .. }) && abi < 4 {
                return Err(SandboxError::Unsupported(format!(
                    "Landlock ABI v{abi} cannot restrict TCP connections (needs v4, Linux 6.7), so \
                     domain filtering cannot be enforced; use --net none, or --net unrestricted \
                     to accept unfiltered network access"
                )));
            }
            Ok(notes)
        }

        fn describe(&self, policy: &SandboxPolicy) -> Result<String, SandboxError> {
            Ok(render_plan(&plan(policy)?))
        }

        fn run(&self, policy: &SandboxPolicy, launch: &LaunchSpec) -> Result<i32, SandboxError> {
            let exe = std::env::current_exe()
                .map_err(SandboxError::io("cannot locate the airlock binary"))?;
            let encoded = toml::to_string(policy)
                .map_err(|e| SandboxError::Setup(format!("cannot encode policy: {e}")))?;
            let mut cmd = Command::new(exe);
            cmd.arg(TRAMPOLINE_ARG)
                .arg(&launch.program)
                .arg(&launch.argv0)
                .args(&launch.args)
                .env_clear()
                .envs(launch.env.iter().map(|(k, v)| (k, v)))
                .env(POLICY_ENV, encoded)
                .current_dir(&launch.cwd);
            spawn_and_wait(cmd)
        }
    }

    /// Entry point when invoked as `airlock __airlock-sandbox-exec <program> <argv0> [args…]`.
    /// Only returns on failure; the return value is the process exit code.
    pub fn trampoline_main(args: &[OsString]) -> u8 {
        match trampoline(args) {
            Ok(never) => match never {},
            Err(TrampolineError::Exec(code, msg)) => {
                eprintln!("airlock: {msg}");
                code
            }
            Err(TrampolineError::Sandbox(e)) => {
                eprintln!("airlock: {e}");
                eprintln!("airlock: refusing to run the command unsandboxed");
                crate::sandbox::EXIT_AIRLOCK_ERROR
            }
        }
    }

    enum TrampolineError {
        Sandbox(SandboxError),
        Exec(u8, String),
    }

    impl From<SandboxError> for TrampolineError {
        fn from(e: SandboxError) -> Self {
            TrampolineError::Sandbox(e)
        }
    }

    /// Enter a private user + mount namespace and mount the overlay workspace. The namespace
    /// maps our uid/gid to themselves (the command never becomes root); the capabilities it
    /// grants are dropped at `execve` and further mounts are blocked by Landlock and seccomp.
    fn enter_namespace() -> Result<(), String> {
        use nix::mount::{mount, MsFlags};
        use nix::sched::{unshare, CloneFlags};
        use nix::unistd::{getgid, getuid};

        let (uid, gid) = (getuid(), getgid());
        unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS)
            .map_err(|e| format!("cannot create a user namespace: {e}"))?;
        let write = |file: &str, data: String| {
            std::fs::write(file, data).map_err(|e| format!("cannot write {file}: {e}"))
        };
        write("/proc/self/setgroups", "deny".into())?;
        write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .map_err(|e| format!("cannot make mounts private: {e}"))
    }

    fn mount_overlay(spec: &crate::sandbox::OverlaySpec) -> Result<(), SandboxError> {
        use nix::mount::{mount, MsFlags};

        let fail = |msg: String| SandboxError::Unsupported(format!("overlay workspace: {msg}"));
        let options = overlay_options(&spec.lower, &spec.upper, &spec.work).map_err(fail)?;
        enter_namespace().map_err(fail)?;
        mount(
            Some("overlay"),
            &spec.merged,
            Some("overlay"),
            MsFlags::empty(),
            Some(options.as_str()),
        )
        .map_err(|e| fail(format!("cannot mount overlay: {e}")))?;
        for real in &spec.binds {
            let Some(name) = real.file_name() else {
                continue;
            };
            let target = spec.merged.join(name);
            if target.is_dir() {
                mount(
                    Some(real),
                    &target,
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REC,
                    None::<&str>,
                )
                .map_err(|e| fail(format!("cannot bind {}: {e}", real.display())))?;
            }
        }
        // The inherited cwd points below the (now hidden) empty mount point.
        std::env::set_current_dir(&spec.cwd)
            .or_else(|_| std::env::set_current_dir(&spec.merged))
            .map_err(|e| fail(format!("cannot enter {}: {e}", spec.merged.display())))
    }

    /// Entry point for `airlock __airlock-overlay-probe <dir>`: try a throwaway overlay mount.
    pub fn overlay_probe_main(args: &[OsString]) -> u8 {
        use nix::mount::{mount, MsFlags};
        let Some(dir) = args.first().map(std::path::PathBuf::from) else {
            return 2;
        };
        let result = (|| -> Result<(), String> {
            let [lower, upper, work, merged] =
                ["lower", "upper", "work", "merged"].map(|d| dir.join(d));
            for d in [&lower, &upper, &work, &merged] {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            std::fs::write(lower.join("probe"), "x").map_err(|e| e.to_string())?;
            make_whiteout(&upper.join("hidden")).map_err(|e| format!("whiteout: {e}"))?;
            let options = overlay_options(&lower, &upper, &work)?;
            enter_namespace()?;
            mount(
                Some("overlay"),
                &merged,
                Some("overlay"),
                MsFlags::empty(),
                Some(options.as_str()),
            )
            .map_err(|e| format!("cannot mount overlay: {e}"))?;
            if merged.join("probe").is_file() {
                Ok(())
            } else {
                Err("overlay mounted but the lower layer is not visible".into())
            }
        })();
        match result {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        }
    }

    /// Can this host mount an unprivileged overlay under `parent`? Runs the probe in a child
    /// process (namespaces cannot be left once entered). `Err` carries the reason.
    pub fn overlay_available(parent: &Path) -> Result<(), String> {
        let dir = parent.join(format!(".overlay-probe-{}", std::process::id()));
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let output = Command::new(exe)
            .arg(OVERLAY_PROBE_ARG)
            .arg(&dir)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| e.to_string());
        // overlayfs leaves work/work with mode 000; make it removable first.
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                dir.join("work/work"),
                std::fs::Permissions::from_mode(0o700),
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
        let output = output?;
        if output.status.success() {
            Ok(())
        } else {
            let reason = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if reason.is_empty() {
                "the overlay probe failed".into()
            } else {
                reason
            })
        }
    }

    fn trampoline(args: &[OsString]) -> Result<Infallible, TrampolineError> {
        let [program, argv0, rest @ ..] = args else {
            return Err(SandboxError::Setup("malformed trampoline invocation".into()).into());
        };
        let encoded = std::env::var(POLICY_ENV)
            .map_err(|_| SandboxError::Setup(format!("{POLICY_ENV} is missing")))?;
        let policy: SandboxPolicy = toml::from_str(&encoded)
            .map_err(|e| SandboxError::Setup(format!("cannot decode policy: {e}")))?;

        // The overlay must exist before planning: Landlock rules attach to its inodes.
        if let Some(overlay) = &policy.overlay {
            mount_overlay(overlay)?;
        }
        let plan = plan(&policy)?;
        apply_rlimits(&policy.limits)?;
        let abi = apply_landlock(&policy, &plan)?;
        apply_seccomp(&policy, abi)?;

        let err = Command::new(program)
            .arg0(argv0)
            .args(rest)
            .env_remove(POLICY_ENV)
            .exec();
        let shown = program.to_string_lossy();
        Err(match err.kind() {
            io::ErrorKind::NotFound => TrampolineError::Exec(127, format!("{shown}: {err}")),
            io::ErrorKind::PermissionDenied => TrampolineError::Exec(
                126,
                format!("{shown}: {err} (is it inside a path the sandbox allows?)"),
            ),
            _ => TrampolineError::Exec(126, format!("{shown}: {err}")),
        })
    }

    /// Ask the kernel which Landlock ABI it supports, with an actionable error if none.
    fn kernel_landlock_abi() -> Result<i32, SandboxError> {
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
        // SAFETY: with a NULL attr, size 0 and only the VERSION flag, landlock_create_ruleset
        // reads no memory and creates no fd; it just returns the ABI version or -1/errno.
        let v = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0 as libc::size_t,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if v >= 1 {
            return i32::try_from(v)
                .map_err(|_| SandboxError::Unsupported("bogus Landlock ABI version".into()));
        }
        Err(SandboxError::Unsupported(
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EOPNOTSUPP) => "Landlock is built into this kernel but disabled; add `landlock` to the `lsm=` kernel boot parameter".into(),
                _ => "this kernel has no Landlock support (needs Linux >= 5.13 with CONFIG_SECURITY_LANDLOCK=y)".into(),
            },
        ))
    }

    fn ll_err(e: landlock::RulesetError) -> SandboxError {
        SandboxError::Setup(format!("landlock: {e}"))
    }

    fn apply_landlock(policy: &SandboxPolicy, plan: &RulePlan) -> Result<ABI, SandboxError> {
        let mut handled = AccessFs::from_all(TARGET_ABI);
        if policy.allow_unix_sockets {
            handled &= !AccessFs::ResolveUnix;
        }
        // ABI v1 filesystem restrictions are mandatory; everything newer is best effort.
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V1))
            .map_err(ll_err)?
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(handled)
            .map_err(ll_err)?;
        match policy.network.mode {
            NetworkMode::Blocked => {
                // No port rules: all TCP bind/connect denied (seccomp also blocks IP sockets).
                ruleset = ruleset
                    .handle_access(AccessNet::from_all(TARGET_ABI))
                    .map_err(ll_err)?;
            }
            NetworkMode::Proxied { .. } => {
                // Outbound TCP only to the proxy (rule below). Mandatory: without it the
                // allowlist would be advisory. Binding stays free for local dev servers.
                ruleset = ruleset
                    .set_compatibility(CompatLevel::HardRequirement)
                    .handle_access(AccessNet::ConnectTcp)
                    .map_err(ll_err)?
                    .set_compatibility(CompatLevel::BestEffort);
            }
            NetworkMode::Unrestricted => {}
        }
        let scopes: BitFlags<Scope> = if policy.allow_unix_sockets {
            Scope::Signal.into()
        } else {
            Scope::Signal | Scope::AbstractUnixSocket
        };
        let mut created = ruleset
            .scope(scopes)
            .map_err(ll_err)?
            .create()
            .map_err(ll_err)?;

        for rule in &plan.rules {
            let mut access = match rule.access {
                RuleAccess::ListOnly => BitFlags::from(AccessFs::ReadDir),
                RuleAccess::Read => AccessFs::from_read(TARGET_ABI),
                RuleAccess::ReadWrite => handled,
            };
            if !rule.is_dir {
                access &= AccessFs::from_file(TARGET_ABI);
            }
            if access.is_empty() {
                continue;
            }
            let fd = PathFd::new(&rule.path).map_err(|e| {
                SandboxError::Setup(format!("cannot open {}: {e}", rule.path.display()))
            })?;
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(ll_err)?;
        }

        if let NetworkMode::Proxied { port } = policy.network.mode {
            if port == 0 {
                return Err(SandboxError::Setup("proxy port was never assigned".into()));
            }
            for p in std::iter::once(port).chain(policy.network.local_ports.iter().copied()) {
                created = created
                    .add_rule(NetPort::new(p, AccessNet::ConnectTcp))
                    .map_err(ll_err)?;
            }
        }

        let status = created.restrict_self().map_err(ll_err)?;
        if status.ruleset == RulesetStatus::NotEnforced {
            return Err(SandboxError::Unsupported(
                "the kernel accepted no Landlock restrictions".into(),
            ));
        }
        if !status.no_new_privs {
            return Err(SandboxError::Setup(
                "PR_SET_NO_NEW_PRIVS was not set".into(),
            ));
        }
        Ok(match status.landlock {
            LandlockStatus::Available { effective_abi, .. } => effective_abi,
            _ => ABI::V1,
        })
    }

    /// Syscalls that return EPERM unconditionally: kernel-module/kexec/BPF attack surface,
    /// mount manipulation, kernel keyrings (may hold secrets), and io_uring (its socket ops
    /// bypass the `socket(2)` filter below).
    const DENIED_SYSCALLS: &[libc::c_long] = &[
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_bpf,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_reboot,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_open_by_handle_at,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
    ];

    fn sc_err(e: seccompiler::BackendError) -> SandboxError {
        SandboxError::Setup(format!("seccomp: {e}"))
    }

    fn arg_cond(index: u8, op: SeccompCmpOp, value: u64) -> Result<SeccompCondition, SandboxError> {
        SeccompCondition::new(index, SeccompCmpArgLen::Dword, op, value).map_err(sc_err)
    }

    fn apply_seccomp(policy: &SandboxPolicy, abi: ABI) -> Result<(), SandboxError> {
        let arch = TargetArch::try_from(std::env::consts::ARCH)
            .map_err(|e| SandboxError::Unsupported(format!("seccomp: {e}")))?;
        let no_net = policy.network.mode == NetworkMode::Blocked;
        // Landlock ABI 9 mediates pathname Unix sockets itself; below that, block AF_UNIX
        // entirely so ssh-agent / gpg-agent / D-Bus keyrings stay unreachable.
        let block_unix = !policy.allow_unix_sockets && abi < ABI::V9;

        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
        for &nr in DENIED_SYSCALLS {
            rules.insert(nr, Vec::new());
        }
        // Terminal keystroke injection into the user's shell (Dword: the kernel truncates cmd).
        rules.insert(
            libc::SYS_ioctl,
            vec![
                SeccompRule::new(vec![arg_cond(1, SeccompCmpOp::Eq, TIOCSTI)?]).map_err(sc_err)?,
                SeccompRule::new(vec![arg_cond(1, SeccompCmpOp::Eq, TIOCLINUX)?])
                    .map_err(sc_err)?,
            ],
        );
        // socket(2): allow-list of address families; everything else is EPERM.
        let mut families = vec![libc::AF_NETLINK];
        if !no_net {
            families.extend([libc::AF_INET, libc::AF_INET6]);
        }
        if !block_unix {
            families.push(libc::AF_UNIX);
        }
        let not_allowed = families
            .iter()
            .map(|&f| arg_cond(0, SeccompCmpOp::Ne, u64::from(f.unsigned_abs())))
            .collect::<Result<Vec<_>, _>>()?;
        let mut socket_rules = vec![SeccompRule::new(not_allowed).map_err(sc_err)?];
        if matches!(policy.network.mode, NetworkMode::Proxied { .. }) {
            // No UDP: DNS and QUIC would bypass the proxy. Clients send host names to the proxy,
            // so they do not need to resolve anything themselves.
            const SOCK_TYPE_MASK: u64 = 0xf;
            for family in [libc::AF_INET, libc::AF_INET6] {
                socket_rules.push(
                    SeccompRule::new(vec![
                        arg_cond(0, SeccompCmpOp::Eq, u64::from(family.unsigned_abs()))?,
                        arg_cond(
                            1,
                            SeccompCmpOp::MaskedEq(SOCK_TYPE_MASK),
                            u64::from(libc::SOCK_DGRAM.unsigned_abs()),
                        )?,
                    ])
                    .map_err(sc_err)?,
                );
            }
        }
        rules.insert(libc::SYS_socket, socket_rules);

        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM.unsigned_abs()),
            arch,
        )
        .map_err(sc_err)?;
        let program: BpfProgram = filter.try_into().map_err(sc_err)?;

        // x32 syscalls share AUDIT_ARCH_X86_64 but set bit 30 in the number, which would slip
        // past the per-number rules above. Reject them before seccompiler's own program runs.
        let mut full: BpfProgram = Vec::with_capacity(program.len() + 3);
        if arch == TargetArch::x86_64 {
            // linux/bpf_common.h: BPF_LD|BPF_W|BPF_ABS, BPF_JMP|BPF_JGE|BPF_K, BPF_RET|BPF_K.
            const BPF_LD_W_ABS: u16 = 0x20;
            const BPF_JMP_JGE_K: u16 = 0x35;
            const BPF_RET_K: u16 = 0x06;
            const SECCOMP_DATA_NR_OFFSET: u32 = 0;
            const X32_SYSCALL_BIT: u32 = 0x4000_0000;
            full.push(sock_filter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: SECCOMP_DATA_NR_OFFSET,
            });
            full.push(sock_filter {
                code: BPF_JMP_JGE_K,
                jt: 0,
                jf: 1,
                k: X32_SYSCALL_BIT,
            });
            full.push(sock_filter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ERRNO | libc::ENOSYS.unsigned_abs(),
            });
        }
        full.extend(program);
        seccompiler::apply_filter(&full).map_err(|e| SandboxError::Setup(format!("seccomp: {e}")))
    }

    fn apply_rlimits(limits: &ResourceLimits) -> Result<(), SandboxError> {
        lower_rlimit(Resource::RLIMIT_CORE, 0)?;
        if let Some(n) = limits.max_processes {
            lower_rlimit(Resource::RLIMIT_NPROC, n)?;
        }
        if let Some(b) = limits.max_memory_bytes {
            lower_rlimit(Resource::RLIMIT_AS, b)?;
        }
        if let Some(b) = limits.max_file_size_bytes {
            lower_rlimit(Resource::RLIMIT_FSIZE, b)?;
        }
        Ok(())
    }

    /// Set soft = hard = min(value, current hard). Never raises a limit.
    fn lower_rlimit(resource: Resource, value: u64) -> Result<(), SandboxError> {
        let rerr = |e: nix::Error| SandboxError::Setup(format!("setrlimit({resource:?}): {e}"));
        let (_, hard) = getrlimit(resource).map_err(rerr)?;
        let v = value.min(hard);
        setrlimit(resource, v, v).map_err(rerr)
    }

    /// While alive, the parent ignores terminal SIGINT/SIGQUIT (they still reach the child,
    /// which shares the foreground process group). Restores the previous handlers on drop.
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

    struct Fx {
        _root: tempfile::TempDir,
        project: PathBuf,
        home: PathBuf,
        temp: PathBuf,
    }

    fn fixture() -> Fx {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        let project = base.join("proj");
        let home = base.join("home");
        let temp = base.join("tmp");
        for d in [
            "proj/src",
            "proj/.git/hooks",
            "proj/.git/objects",
            "proj/web/app",
            "proj/node_modules/pkg",
            "home/.ssh",
            "home/.cargo/registry",
            "tmp",
        ] {
            fs::create_dir_all(base.join(d)).unwrap();
        }
        for (f, body) in [
            ("proj/README.md", "hi"),
            ("proj/.env", "SECRET"),
            ("proj/src/main.rs", ""),
            ("proj/web/app/.env.local", "SECRET"),
            ("proj/web/app/index.js", ""),
            ("proj/node_modules/pkg/.env", "vendored"),
            ("proj/.git/config", ""),
            ("home/.ssh/id_rsa", "KEY"),
        ] {
            fs::write(base.join(f), body).unwrap();
        }
        Fx {
            _root: root,
            project,
            home,
            temp,
        }
    }

    fn policy(fx: &Fx) -> SandboxPolicy {
        let mut p = test_support::policy(&fx.project, &fx.temp);
        p.deny = vec![fx.home.join(".ssh")];
        p.protect = vec![
            fx.project.join(".git/hooks"),
            fx.project.join(".git/config"),
        ];
        p.read_write = vec![fx.home.join(".cargo/registry")];
        p
    }

    /// The core safety property: no rule that grants more than READ_DIR covers a denied path,
    /// and no read-write rule covers a protected path.
    fn assert_invariants(plan: &RulePlan, policy: &SandboxPolicy) {
        for denied in &plan.denied {
            for r in &plan.rules {
                if r.access != RuleAccess::ListOnly {
                    assert!(
                        !denied.starts_with(&r.path),
                        "{:?} rule on {} exposes denied {}",
                        r.access,
                        r.path.display(),
                        denied.display()
                    );
                }
            }
        }
        for protected in &policy.protect {
            for r in &plan.rules {
                if r.access == RuleAccess::ReadWrite {
                    assert!(
                        !protected.starts_with(&r.path),
                        "rw rule on {} covers protected {}",
                        r.path.display(),
                        protected.display()
                    );
                }
            }
        }
    }

    fn access_of(plan: &RulePlan, path: &Path) -> Vec<RuleAccess> {
        plan.rules
            .iter()
            .filter(|r| r.path == path)
            .map(|r| r.access)
            .collect()
    }

    #[test]
    fn env_files_are_carved_out_of_the_project() {
        let fx = fixture();
        let p = policy(&fx);
        let plan = plan_with(&p, &[]).unwrap();
        assert_invariants(&plan, &p);

        assert!(plan.denied.contains(&fx.project.join(".env")));
        assert!(plan.denied.contains(&fx.project.join("web/app/.env.local")));
        // Vendored trees are not searched.
        assert!(!plan
            .denied
            .contains(&fx.project.join("node_modules/pkg/.env")));

        assert_eq!(access_of(&plan, &fx.project), [RuleAccess::ListOnly]);
        assert_eq!(
            access_of(&plan, &fx.project.join("src")),
            [RuleAccess::ReadWrite]
        );
        assert_eq!(
            access_of(&plan, &fx.project.join("README.md")),
            [RuleAccess::ReadWrite]
        );
        assert_eq!(
            access_of(&plan, &fx.project.join("web")),
            [RuleAccess::ListOnly]
        );
        assert_eq!(
            access_of(&plan, &fx.project.join("web/app/index.js")),
            [RuleAccess::ReadWrite]
        );
        assert!(access_of(&plan, &fx.project.join(".env")).is_empty());
    }

    #[test]
    fn git_hooks_and_config_are_read_only() {
        let fx = fixture();
        let p = policy(&fx);
        let plan = plan_with(&p, &[]).unwrap();
        assert_invariants(&plan, &p);
        assert_eq!(
            access_of(&plan, &fx.project.join(".git")),
            [RuleAccess::ListOnly]
        );
        assert_eq!(
            access_of(&plan, &fx.project.join(".git/hooks")),
            [RuleAccess::Read]
        );
        assert_eq!(
            access_of(&plan, &fx.project.join(".git/config")),
            [RuleAccess::Read]
        );
        assert_eq!(
            access_of(&plan, &fx.project.join(".git/objects")),
            [RuleAccess::ReadWrite]
        );
    }

    #[test]
    fn broad_grant_over_home_is_split_around_denied_paths() {
        let fx = fixture();
        let mut p = policy(&fx);
        p.read_only.push(fx.home.clone());
        let plan = plan_with(&p, &[]).unwrap();
        assert_invariants(&plan, &p);
        assert_eq!(access_of(&plan, &fx.home), [RuleAccess::ListOnly]);
        assert!(access_of(&plan, &fx.home.join(".ssh")).is_empty());
        assert!(plan
            .rules
            .iter()
            .all(|r| !r.path.starts_with(fx.home.join(".ssh"))));
    }

    #[test]
    fn grant_inside_denied_path_is_ignored() {
        let fx = fixture();
        let mut p = policy(&fx);
        p.read_only.push(fx.home.join(".ssh/id_rsa"));
        let plan = plan_with(&p, &[]).unwrap();
        assert_invariants(&plan, &p);
        assert!(access_of(&plan, &fx.home.join(".ssh/id_rsa")).is_empty());
    }

    #[test]
    fn project_without_secrets_is_one_rule() {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        fs::create_dir_all(base.join("p/src")).unwrap();
        let p = test_support::policy(&base.join("p"), &base.join("p/src"));
        let plan = plan_with(&p, &[]).unwrap();
        assert_eq!(access_of(&plan, &base.join("p")), [RuleAccess::ReadWrite]);
        assert!(plan.split_dirs.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_env_denies_its_target_and_symlinks_are_not_granted() {
        let fx = fixture();
        fs::create_dir_all(fx.project.join("config")).unwrap();
        fs::write(fx.project.join("config/real-secrets"), "S").unwrap();
        fs::remove_file(fx.project.join(".env")).unwrap();
        std::os::unix::fs::symlink("config/real-secrets", fx.project.join(".env")).unwrap();
        std::os::unix::fs::symlink(fx.home.join(".ssh"), fx.project.join("ssh-link")).unwrap();

        let p = policy(&fx);
        let plan = plan_with(&p, &[]).unwrap();
        assert_invariants(&plan, &p);
        assert!(plan
            .denied
            .contains(&fx.project.join("config/real-secrets")));
        assert_eq!(
            access_of(&plan, &fx.project.join("config")),
            [RuleAccess::ListOnly]
        );
        assert!(plan.skipped_symlinks.contains(&fx.project.join("ssh-link")));
        assert!(access_of(&plan, &fx.project.join("ssh-link")).is_empty());
    }
}
