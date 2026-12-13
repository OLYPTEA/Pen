//! Resolves CLI flags, merged config, detection results and the wrapped program into a concrete,
//! canonical [`SandboxPolicy`] plus the child's environment.
//!
//! Invariant: deny beats protect beats grant. Any grant that falls inside a denied path is
//! dropped; any write grant inside a protected path is downgraded to read-only. Both are recorded
//! in `notes` so `--dry-run` shows exactly what happened.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::cli::Cli;
use crate::config::{
    self, glob_match, ConfigFile, NetMode, PathSpec, BUILTIN_DENY, BUILTIN_DENY_PATTERNS,
    BUILTIN_ENV_SCRUB, BUILTIN_PROTECT, DEFAULT_MAX_PROCESSES,
};
use crate::detector::{Detection, PathReq};
use crate::sandbox::{NetworkMode, NetworkPolicy, ResourceLimits, SandboxPolicy};

/// Name of the env var carrying the policy to the Linux trampoline. Never passed to the agent.
pub const POLICY_ENV: &str = "AIRLOCK_SANDBOX_POLICY";

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("command not found: {0}")]
    CommandNotFound(String),
    #[error(
        "refusing to sandbox around {0}: the project directory must not be `/` or contain your home directory"
    )]
    ProjectTooBroad(PathBuf),
    #[error("refusing to run: project directory {project} is inside denied path {denied}")]
    ProjectDenied { project: PathBuf, denied: PathBuf },
    #[error("refusing to grant {0}: it is `/` or contains your home directory")]
    GrantTooBroad(PathBuf),
    #[error("invalid path {spec:?}: {reason}")]
    InvalidPath { spec: String, reason: &'static str },
    #[error("invalid domain {0:?}: expected a host name such as `example.com` or `*.example.com`")]
    InvalidDomain(String),
    #[error("limit `{0}` is too large")]
    LimitOverflow(&'static str),
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
}

fn io_err(context: impl Into<String>) -> impl FnOnce(io::Error) -> PolicyError {
    let context = context.into();
    move |source| PolicyError::Io { context, source }
}

// ---------------------------------------------------------------------------------------------
// Program resolution
// ---------------------------------------------------------------------------------------------

/// Find the executable the user asked for, the way a shell would. Relative `PATH` entries are
/// ignored (they would make resolution depend on the project contents).
pub fn resolve_program(
    cmd: &OsStr,
    path_env: Option<&OsStr>,
    cwd: &Path,
) -> Result<PathBuf, PolicyError> {
    let as_path = Path::new(cmd);
    if as_path.components().count() > 1 || as_path.is_absolute() {
        let full = cwd.join(as_path);
        return if is_executable(&full) {
            Ok(full)
        } else {
            Err(PolicyError::CommandNotFound(
                cmd.to_string_lossy().into_owned(),
            ))
        };
    }
    find_in_path(cmd, path_env)
        .ok_or_else(|| PolicyError::CommandNotFound(cmd.to_string_lossy().into_owned()))
}

fn find_in_path(name: &OsStr, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let path_env = path_env?;
    std::env::split_paths(path_env)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Read-only grants needed to execute `program`: the binary itself, the install root of
/// user-local tools (`~/.nvm/versions/node/vX`, an npm package dir, …), and a `#!` interpreter.
pub fn program_grants(program: &Path, home: &Path, path_env: Option<&OsStr>) -> Vec<PathBuf> {
    let home = canonical_or_self(home);
    let mut grants = Vec::new();
    let mut pending = vec![program.to_path_buf()];
    // The interpreter of the interpreter is not followed: one level covers `#!/usr/bin/env node`.
    for depth in 0..2 {
        let Some(exe) = pending.pop() else { break };
        let Ok(canon) = fs::canonicalize(&exe) else {
            continue;
        };
        grants.push(install_root(&canon, &home));
        if depth == 0 {
            if let Some(interp) = shebang_interpreter(&canon, path_env) {
                pending.push(interp);
            }
        }
    }
    grants
}

/// Widen a user-local executable to the directory tree it needs at run time.
fn install_root(exe: &Path, home: &Path) -> PathBuf {
    if !exe.starts_with(home) {
        return exe.to_path_buf();
    }
    // …/node_modules/[@scope/]pkg/…  →  the package directory.
    let comps: Vec<_> = exe.components().collect();
    if let Some(idx) = comps.iter().rposition(|c| c.as_os_str() == "node_modules") {
        let scoped = comps
            .get(idx + 1)
            .is_some_and(|c| c.as_os_str().to_string_lossy().starts_with('@'));
        let end = idx + if scoped { 3 } else { 2 };
        if end < comps.len() {
            return comps.iter().take(end).collect();
        }
    }
    bin_prefix(exe.parent(), home).unwrap_or_else(|| exe.to_path_buf())
}

/// `<prefix>/bin` → `<prefix>`, unless the prefix is `~` or `~/.local` (too broad).
fn bin_prefix(dir: Option<&Path>, home: &Path) -> Option<PathBuf> {
    let dir = dir?;
    if dir.file_name()? != "bin" {
        return None;
    }
    let prefix = dir.parent()?;
    (prefix != home && prefix != home.join(".local") && prefix.starts_with(home))
        .then(|| prefix.to_path_buf())
}

fn shebang_interpreter(script: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let mut head = [0u8; 256];
    let n = fs::File::open(script).ok()?.read(&mut head).ok()?;
    let line = head.get(..n)?.strip_prefix(b"#!")?;
    let line = line.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split_whitespace();
    let interp = PathBuf::from(parts.next()?);
    if interp.file_name()? == "env" {
        let name = parts.find(|p| !p.starts_with('-'))?;
        return find_in_path(OsStr::new(name), path_env);
    }
    Some(interp)
}

/// Read-only grants for `PATH` entries inside `$HOME` (`~/.cargo/bin`, `~/.nvm/…/bin`, …), so
/// user-installed tools keep working. Entries outside `$HOME` are covered by the system lists.
pub fn path_env_grants(path_env: Option<&OsStr>, home: &Path) -> Vec<PathBuf> {
    let home = canonical_or_self(home);
    let Some(path_env) = path_env else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for dir in std::env::split_paths(path_env) {
        if !dir.is_absolute() {
            continue;
        }
        let Ok(canon) = fs::canonicalize(&dir) else {
            continue;
        };
        if !canon.starts_with(&home) || canon == home || !canon.is_dir() {
            continue;
        }
        out.push(bin_prefix(Some(&canon), &home).unwrap_or(canon));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Policy resolution
// ---------------------------------------------------------------------------------------------

pub struct PolicyInput<'a> {
    /// Canonical project directory.
    pub project_dir: &'a Path,
    /// `$HOME` as given.
    pub home: &'a Path,
    /// Airlock's own config directory (write-protected inside the sandbox).
    pub config_dir: &'a Path,
    /// Merged global + (trusted) local config.
    pub config: &'a ConfigFile,
    pub cli: &'a Cli,
    /// Directory CLI-relative paths are resolved against.
    pub cwd: &'a Path,
    pub detection: &'a Detection,
    /// Extra read-only grants derived from the program and `PATH`.
    pub exec_grants: &'a [PathBuf],
    /// Canonical private temp dir for this session.
    pub temp_dir: &'a Path,
    /// Create missing cache directories proposed by detection (false for `--dry-run`).
    pub create_missing: bool,
}

#[derive(Debug)]
pub struct Resolved {
    pub policy: SandboxPolicy,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Read,
    Write,
}

struct Collector<'a> {
    home: &'a Path,
    create_missing: bool,
    read_only: Vec<PathBuf>,
    read_write: Vec<PathBuf>,
    notes: Vec<String>,
}

impl Collector<'_> {
    /// Canonicalize and record a grant. Missing paths are skipped (or created when allowed).
    fn add(&mut self, path: PathBuf, level: Level, create: bool) -> Result<(), PolicyError> {
        let home = canonical_or_self(self.home);
        let too_broad = |p: &Path| p.parent().is_none() || home.starts_with(p);
        if too_broad(&path) {
            return Err(PolicyError::GrantTooBroad(path));
        }
        let canon = match fs::canonicalize(&path) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let creatable = create && level == Level::Write && path.starts_with(self.home);
                if creatable && self.create_missing {
                    fs::create_dir_all(&path)
                        .map_err(io_err(format!("cannot create {}", path.display())))?;
                    self.notes
                        .push(format!("created missing cache dir {}", path.display()));
                    fs::canonicalize(&path)
                        .map_err(io_err(format!("cannot resolve {}", path.display())))?
                } else {
                    if creatable {
                        self.notes
                            .push(format!("would create missing cache dir {}", path.display()));
                    }
                    return Ok(());
                }
            }
            Err(e) => return Err(io_err(format!("cannot resolve {}", path.display()))(e)),
        };
        if too_broad(&canon) {
            return Err(PolicyError::GrantTooBroad(canon));
        }
        match level {
            Level::Read => self.read_only.push(canon),
            Level::Write => self.read_write.push(canon),
        }
        Ok(())
    }

    fn add_req(&mut self, req: &PathReq, level: Level, project: &Path) -> Result<(), PolicyError> {
        let spec = PathSpec::parse(req.spec).map_err(|reason| PolicyError::InvalidPath {
            spec: req.spec.to_string(),
            reason,
        })?;
        match spec.resolve(self.home, project) {
            Some(path) => self.add(path, level, req.create),
            None => Ok(()),
        }
    }
}

pub fn resolve(inp: &PolicyInput<'_>) -> Result<Resolved, PolicyError> {
    let project = inp.project_dir;
    let home = inp.home;
    if project.parent().is_none() || canonical_or_self(home).starts_with(project) {
        return Err(PolicyError::ProjectTooBroad(project.to_path_buf()));
    }

    // --- deny / protect -----------------------------------------------------------------------
    let mut deny = Vec::new();
    let mut deny_patterns: Vec<String> = BUILTIN_DENY_PATTERNS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let deny_specs = BUILTIN_DENY
        .iter()
        .map(|s| s.to_string())
        .chain(inp.config.filesystem.deny.iter().cloned());
    for spec in deny_specs {
        match parse_spec(&spec)? {
            PathSpec::Pattern(p) => deny_patterns.push(p),
            other => {
                if let Some(p) = other.resolve(home, project) {
                    push_with_canonical(&mut deny, p);
                }
            }
        }
    }

    let mut protect = Vec::new();
    push_with_canonical(&mut protect, inp.config_dir.to_path_buf());
    let protect_specs = BUILTIN_PROTECT
        .iter()
        .map(|s| s.to_string())
        .chain(inp.config.filesystem.protect.iter().cloned());
    for spec in protect_specs {
        // A pattern here would resolve to nothing and silently protect nothing: refuse it.
        match parse_spec(&spec)?.resolve(home, project) {
            Some(p) => push_with_canonical(&mut protect, p),
            None => {
                return Err(PolicyError::InvalidPath {
                    spec,
                    reason: "protect entries must be paths; use ./name for a project-root file",
                })
            }
        }
    }

    if let Some(d) = deny.iter().find(|d| project.starts_with(d)) {
        return Err(PolicyError::ProjectDenied {
            project: project.to_path_buf(),
            denied: d.clone(),
        });
    }

    // --- grants -------------------------------------------------------------------------------
    let mut c = Collector {
        home,
        create_missing: inp.create_missing,
        read_only: Vec::new(),
        read_write: Vec::new(),
        notes: Vec::new(),
    };
    let req = inp.detection.requirements();
    for r in &req.read_only {
        c.add_req(r, Level::Read, project)?;
    }
    for r in &req.read_write {
        c.add_req(r, Level::Write, project)?;
    }
    for g in inp.exec_grants {
        c.add(g.clone(), Level::Read, false)?;
    }
    for (list, level) in [
        (&inp.config.filesystem.read_only, Level::Read),
        (&inp.config.filesystem.read_write, Level::Write),
    ] {
        for spec in list {
            if let Some(p) = parse_spec(spec)?.resolve(home, project) {
                let before = c.read_only.len() + c.read_write.len();
                c.add(p.clone(), level, false)?;
                if c.read_only.len() + c.read_write.len() == before {
                    c.notes.push(format!(
                        "configured path {} does not exist; skipped",
                        p.display()
                    ));
                }
            }
        }
    }
    for (list, level) in [
        (&inp.cli.allow_read, Level::Read),
        (&inp.cli.allow_write, Level::Write),
    ] {
        for p in list {
            let before = c.read_only.len() + c.read_write.len();
            c.add(inp.cwd.join(p), level, false)?;
            if c.read_only.len() + c.read_write.len() == before {
                c.notes.push(format!(
                    "--allow path {} does not exist; skipped",
                    p.display()
                ));
            }
        }
    }
    let Collector {
        mut read_only,
        mut read_write,
        mut notes,
        ..
    } = c;

    // --- deny wins, protect downgrades ---------------------------------------------------------
    let is_denied = |p: &Path| {
        deny.iter().any(|d| p.starts_with(d))
            || p.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| deny_patterns.iter().any(|pat| glob_match(pat, name)))
    };
    read_only.retain(|p| {
        let keep = !is_denied(p);
        if !keep {
            notes.push(format!("dropped read grant {} (denied)", p.display()));
        }
        keep
    });
    let mut downgraded = Vec::new();
    read_write.retain(|p| {
        if is_denied(p) {
            notes.push(format!("dropped write grant {} (denied)", p.display()));
            return false;
        }
        if protect.iter().any(|q| p.starts_with(q)) {
            notes.push(format!(
                "write grant {} downgraded to read-only (protected)",
                p.display()
            ));
            downgraded.push(p.clone());
            return false;
        }
        true
    });
    read_only.extend(downgraded);

    // --- network & limits ----------------------------------------------------------------------
    let mut domains = BTreeSet::new();
    let domain_sources = req
        .domains
        .iter()
        .map(|d| d.to_string())
        .chain(inp.config.network.allow_domains.iter().cloned())
        .chain(inp.cli.allow_domains.iter().cloned());
    for d in domain_sources {
        domains.insert(config::normalize_domain(&d).ok_or(PolicyError::InvalidDomain(d))?);
    }
    // Precedence: --no-net > --net > config no_net > config mode > proxied.
    let net = &inp.config.network;
    let net_mode = if inp.cli.no_net {
        NetMode::None
    } else if let Some(mode) = inp.cli.net {
        mode
    } else if net.no_net == Some(true) {
        NetMode::None
    } else {
        net.mode.unwrap_or(NetMode::Proxied)
    };

    let mb = |v: Option<u64>, name: &'static str| -> Result<Option<u64>, PolicyError> {
        v.map(|mb| {
            mb.checked_mul(1024 * 1024)
                .ok_or(PolicyError::LimitOverflow(name))
        })
        .transpose()
    };
    let limits = ResourceLimits {
        max_processes: Some(
            inp.config
                .limits
                .max_processes
                .unwrap_or(DEFAULT_MAX_PROCESSES),
        ),
        max_memory_bytes: mb(inp.config.limits.max_memory_mb, "max_memory_mb")?,
        max_file_size_bytes: mb(inp.config.limits.max_file_size_mb, "max_file_size_mb")?,
    };

    let policy = SandboxPolicy {
        project_dir: project.to_path_buf(),
        temp_dir: inp.temp_dir.to_path_buf(),
        read_only: sorted(read_only),
        read_write: sorted(read_write),
        deny: sorted(deny),
        deny_patterns: dedup_strings(deny_patterns),
        protect: sorted(protect),
        allow_unix_sockets: inp.config.sandbox.allow_unix_sockets.unwrap_or(false),
        allow_keychain: inp
            .config
            .sandbox
            .allow_keychain
            .unwrap_or_else(|| inp.detection.agent.is_some_and(|a| a.needs_keychain())),
        network: NetworkPolicy {
            allowed_domains: domains.into_iter().collect(),
            allowed_ports: Some(
                net.allowed_ports
                    .clone()
                    .unwrap_or_else(|| DEFAULT_PROXY_PORTS.to_vec()),
            ),
            local_ports: net.local_ports.clone(),
            allow_private: net.allow_private.unwrap_or(false),
            mode: match net_mode {
                NetMode::None => NetworkMode::Blocked,
                NetMode::Unrestricted => NetworkMode::Unrestricted,
                // The port is filled in once the proxy is listening.
                NetMode::Proxied => NetworkMode::Proxied { port: 0 },
            },
        },
        limits,
        overlay: None,
    };
    Ok(Resolved { policy, notes })
}

/// Destination ports the proxy allows unless configured otherwise.
pub const DEFAULT_PROXY_PORTS: &[u16] = &[80, 443];

/// Variables every proxy-aware client honours, pointed at Airlock's proxy. `NO_PROXY` keeps
/// loopback direct (still subject to the sandbox's port rules).
pub fn set_proxy_env(env: &mut Vec<(OsString, OsString)>, proxy_url: &str) {
    const KEYS: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];
    env.retain(|(k, _)| {
        k.to_str().map_or(true, |k| {
            !KEYS.iter().any(|key| key.eq_ignore_ascii_case(k))
        })
    });
    for key in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        env.push((key.into(), proxy_url.into()));
        env.push((key.to_ascii_lowercase().into(), proxy_url.into()));
    }
    let no_proxy = "localhost,127.0.0.1,::1";
    env.push(("NO_PROXY".into(), no_proxy.into()));
    env.push(("no_proxy".into(), no_proxy.into()));
    // Node's built-in fetch ignores *_PROXY unless asked (Node >= 22.21 / 24).
    env.retain(|(k, _)| k != "NODE_USE_ENV_PROXY");
    env.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
}

fn parse_spec(spec: &str) -> Result<PathSpec, PolicyError> {
    PathSpec::parse(spec).map_err(|reason| PolicyError::InvalidPath {
        spec: spec.to_string(),
        reason,
    })
}

/// Push `path`, plus its canonical form if it exists and differs (symlinked `~/.ssh`, …).
fn push_with_canonical(list: &mut Vec<PathBuf>, path: PathBuf) {
    if let Ok(canon) = fs::canonicalize(&path) {
        if canon != path {
            list.push(canon);
        }
    }
    list.push(path);
}

fn canonical_or_self(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn sorted(mut v: Vec<PathBuf>) -> Vec<PathBuf> {
    v.sort();
    v.dedup();
    v
}

fn dedup_strings(v: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    v.into_iter().filter(|s| seen.insert(s.clone())).collect()
}

// ---------------------------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------------------------

/// Build the child environment: scrub secrets, point temp vars at the private temp dir, add
/// agent-specific settings. Returns the env and the names that were removed.
pub fn build_env(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    cfg: &config::EnvConfig,
    detection: &Detection,
    temp_dir: &Path,
) -> (Vec<(OsString, OsString)>, Vec<String>) {
    let scrub: Vec<&str> = BUILTIN_ENV_SCRUB
        .iter()
        .copied()
        .chain(cfg.scrub.iter().map(String::as_str))
        .collect();
    let mut set: Vec<(OsString, OsString)> = ["TMPDIR", "TMP", "TEMP"]
        .iter()
        .map(|k| (OsString::from(k), temp_dir.as_os_str().to_os_string()))
        .collect();
    set.push(("AIRLOCK".into(), "1".into()));
    if let Some(agent) = detection.agent {
        set.extend(agent.env().iter().map(|(k, v)| (k.into(), v.into())));
    }

    let mut removed = Vec::new();
    let mut env: Vec<(OsString, OsString)> = Vec::new();
    for (key, value) in vars {
        if key == POLICY_ENV || set.iter().any(|(k, _)| *k == key) {
            continue;
        }
        if let Some(name) = key.to_str() {
            let scrubbed = scrub.iter().any(|pat| glob_match(pat, name))
                && !cfg.passthrough.iter().any(|pat| glob_match(pat, name));
            if scrubbed {
                removed.push(name.to_string());
                continue;
            }
        }
        env.push((key, value));
    }
    env.extend(set);
    removed.sort();
    (env, removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detector::{Agent, Ecosystem};
    use clap::Parser;

    struct Fx {
        _root: tempfile::TempDir,
        home: PathBuf,
        project: PathBuf,
        temp: PathBuf,
        config_dir: PathBuf,
    }

    fn fixture() -> Fx {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        let project = home.join("code/proj");
        let temp = base.join("tmp");
        for d in [&project, &temp, &home.join(".ssh"), &home.join("notes")] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(home.join(".ssh/id_rsa"), "secret").unwrap();
        Fx {
            config_dir: home.join(".config/airlock"),
            _root: root,
            home,
            project,
            temp,
        }
    }

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(["airlock"].iter().chain(args).chain(&["true"])).unwrap()
    }

    fn run(
        fx: &Fx,
        config: &ConfigFile,
        cli: &Cli,
        det: &Detection,
        create: bool,
    ) -> Result<Resolved, PolicyError> {
        resolve(&PolicyInput {
            project_dir: &fx.project,
            home: &fx.home,
            config_dir: &fx.config_dir,
            config,
            cli,
            cwd: &fx.project,
            detection: det,
            exec_grants: &[],
            temp_dir: &fx.temp,
            create_missing: create,
        })
    }

    #[test]
    fn builtin_denies_and_protects_are_present() {
        let fx = fixture();
        let r = run(
            &fx,
            &ConfigFile::default(),
            &cli(&[]),
            &Detection::default(),
            false,
        )
        .unwrap();
        let p = r.policy;
        assert!(p.deny.contains(&fx.home.join(".ssh")));
        assert!(p.deny.contains(&fx.home.join(".aws")));
        assert!(p.deny_patterns.contains(&".env".to_string()));
        assert!(p.protect.contains(&fx.project.join(".git/hooks")));
        assert!(p.protect.contains(&fx.project.join(".git/config")));
        assert!(p.protect.contains(&fx.project.join(".airlock.toml")));
        assert!(p.protect.contains(&fx.config_dir));
        assert_eq!(p.network.mode, NetworkMode::Proxied { port: 0 });
        assert_eq!(
            p.network.allowed_ports.as_deref(),
            Some(DEFAULT_PROXY_PORTS)
        );
        assert_eq!(p.limits.max_processes, Some(DEFAULT_MAX_PROCESSES));
    }

    #[test]
    fn explicit_grant_of_denied_path_is_dropped() {
        let fx = fixture();
        let mut cfg = ConfigFile::default();
        cfg.filesystem.read_write = vec!["~/.ssh".into(), "~/notes".into()];
        let r = run(
            &fx,
            &cfg,
            &cli(&["--allow-read", "../../.ssh/id_rsa"]),
            &Detection::default(),
            false,
        )
        .unwrap();
        let ssh = fx.home.join(".ssh");
        assert!(r.policy.read_write.iter().all(|p| !p.starts_with(&ssh)));
        assert!(r.policy.read_only.iter().all(|p| !p.starts_with(&ssh)));
        assert!(r.policy.read_write.contains(&fx.home.join("notes")));
        assert!(r.notes.iter().any(|n| n.contains("denied")));
    }

    #[test]
    fn config_cannot_remove_builtin_denies() {
        let fx = fixture();
        let mut cfg = ConfigFile::default();
        cfg.filesystem.deny = vec![];
        let r = run(&fx, &cfg, &cli(&[]), &Detection::default(), false).unwrap();
        assert!(r.policy.deny.contains(&fx.home.join(".ssh")));
    }

    #[test]
    fn write_grant_inside_protected_path_is_downgraded() {
        let fx = fixture();
        fs::create_dir_all(fx.project.join(".git/hooks")).unwrap();
        let r = run(
            &fx,
            &ConfigFile::default(),
            &cli(&["--allow-write", ".git/hooks"]),
            &Detection::default(),
            false,
        )
        .unwrap();
        let hooks = fx.project.join(".git/hooks");
        assert!(!r.policy.read_write.contains(&hooks));
        assert!(r.policy.read_only.contains(&hooks));
    }

    #[test]
    fn home_or_root_cannot_be_the_project() {
        let fx = fixture();
        let cfg = ConfigFile::default();
        let c = cli(&[]);
        let det = Detection::default();
        for project in [fx.home.clone(), fx.home.parent().unwrap().to_path_buf()] {
            let err = resolve(&PolicyInput {
                project_dir: &project,
                home: &fx.home,
                config_dir: &fx.config_dir,
                config: &cfg,
                cli: &c,
                cwd: &project,
                detection: &det,
                exec_grants: &[],
                temp_dir: &fx.temp,
                create_missing: false,
            })
            .unwrap_err();
            assert!(matches!(err, PolicyError::ProjectTooBroad(_)));
        }
    }

    #[test]
    fn granting_home_is_refused() {
        let fx = fixture();
        let err = run(
            &fx,
            &ConfigFile::default(),
            &cli(&["--allow-read", "../.."]),
            &Detection::default(),
            false,
        )
        .unwrap_err();
        assert!(matches!(err, PolicyError::GrantTooBroad(_)));
    }

    #[test]
    fn project_inside_denied_path_is_refused() {
        let fx = fixture();
        let mut cfg = ConfigFile::default();
        cfg.filesystem.deny = vec!["~/code".into()];
        let err = run(&fx, &cfg, &cli(&[]), &Detection::default(), false).unwrap_err();
        assert!(matches!(err, PolicyError::ProjectDenied { .. }));
    }

    #[test]
    fn cache_dirs_created_only_when_allowed() {
        let fx = fixture();
        let det = Detection {
            ecosystems: vec![Ecosystem::Rust],
            agent: Some(Agent::Codex),
        };
        let dry = run(&fx, &ConfigFile::default(), &cli(&[]), &det, false).unwrap();
        assert!(!fx.home.join(".codex").exists());
        assert!(dry.notes.iter().any(|n| n.contains("would create")));

        let real = run(&fx, &ConfigFile::default(), &cli(&[]), &det, true).unwrap();
        assert!(real.policy.read_write.contains(&fx.home.join(".codex")));
        assert!(real
            .policy
            .read_write
            .contains(&fx.home.join(".cargo/registry")));
        assert!(real
            .policy
            .network
            .allowed_domains
            .contains(&"crates.io".to_string()));
        assert!(real
            .policy
            .network
            .allowed_domains
            .contains(&"api.openai.com".to_string()));
    }

    #[test]
    fn network_mode_precedence() {
        let fx = fixture();
        let det = Detection::default();
        let mut cfg = ConfigFile::default();
        cfg.network.mode = Some(NetMode::Unrestricted);
        let mode = |cfg: &ConfigFile, args: &[&str]| {
            run(&fx, cfg, &cli(args), &det, false)
                .unwrap()
                .policy
                .network
                .mode
        };
        assert_eq!(mode(&cfg, &[]), NetworkMode::Unrestricted);
        assert_eq!(
            mode(&cfg, &["--net", "proxied"]),
            NetworkMode::Proxied { port: 0 }
        );
        assert_eq!(mode(&cfg, &["--no-net"]), NetworkMode::Blocked);
        cfg.network.no_net = Some(true);
        assert_eq!(mode(&cfg, &[]), NetworkMode::Blocked);
        assert_eq!(
            mode(&ConfigFile::default(), &[]),
            NetworkMode::Proxied { port: 0 }
        );
    }

    #[test]
    fn proxy_env_replaces_existing_settings() {
        let mut env: Vec<(OsString, OsString)> = vec![
            ("https_proxy".into(), "http://corp:3128".into()),
            ("NO_PROXY".into(), "*".into()),
            ("PATH".into(), "/bin".into()),
        ];
        set_proxy_env(&mut env, "http://127.0.0.1:9");
        let get = |k: &str| {
            env.iter()
                .filter(|(key, _)| key == k)
                .map(|(_, v)| v.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(get("https_proxy"), ["http://127.0.0.1:9"]);
        assert_eq!(get("HTTPS_PROXY"), ["http://127.0.0.1:9"]);
        assert_eq!(get("NO_PROXY"), ["localhost,127.0.0.1,::1"]);
        assert_eq!(get("PATH"), ["/bin"]);
    }

    #[test]
    fn no_net_from_cli_or_config() {
        let fx = fixture();
        let r = run(
            &fx,
            &ConfigFile::default(),
            &cli(&["--no-net"]),
            &Detection::default(),
            false,
        )
        .unwrap();
        assert_eq!(r.policy.network.mode, NetworkMode::Blocked);
        let mut cfg = ConfigFile::default();
        cfg.network.no_net = Some(true);
        let r = run(&fx, &cfg, &cli(&[]), &Detection::default(), false).unwrap();
        assert_eq!(r.policy.network.mode, NetworkMode::Blocked);
    }

    #[test]
    fn invalid_cli_domain_is_rejected() {
        let fx = fixture();
        let err = run(
            &fx,
            &ConfigFile::default(),
            &cli(&["--allow-domain", "https://evil.com"]),
            &Detection::default(),
            false,
        )
        .unwrap_err();
        assert!(matches!(err, PolicyError::InvalidDomain(_)));
    }

    #[test]
    fn env_is_scrubbed_and_temp_redirected() {
        let vars = [
            ("SSH_AUTH_SOCK", "/tmp/ssh-x/agent.1"),
            ("AWS_SECRET_ACCESS_KEY", "k"),
            ("AWS_PROFILE", "dev"),
            ("GITHUB_TOKEN", "t"),
            ("ANTHROPIC_API_KEY", "keep"),
            ("TMPDIR", "/tmp"),
            ("PATH", "/usr/bin"),
            (POLICY_ENV, "x"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let cfg = config::EnvConfig {
            passthrough: vec!["AWS_PROFILE".into()],
            ..Default::default()
        };
        let det = Detection {
            ecosystems: vec![],
            agent: Some(Agent::Claude),
        };
        let (env, removed) = build_env(vars, &cfg, &det, Path::new("/sess"));
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        assert_eq!(
            removed,
            ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "SSH_AUTH_SOCK"]
        );
        assert_eq!(get("AWS_PROFILE").unwrap(), "dev");
        assert_eq!(get("ANTHROPIC_API_KEY").unwrap(), "keep");
        assert_eq!(get("TMPDIR").unwrap(), "/sess");
        assert_eq!(get("DISABLE_AUTOUPDATER").unwrap(), "1");
        assert!(get(POLICY_ENV).is_none());
        assert_eq!(env.iter().filter(|(k, _)| k == "TMPDIR").count(), 1);
    }

    #[test]
    fn install_root_heuristics() {
        let home = Path::new("/h");
        assert_eq!(
            install_root(Path::new("/h/.nvm/versions/node/v22/bin/node"), home),
            Path::new("/h/.nvm/versions/node/v22")
        );
        assert_eq!(
            install_root(Path::new("/h/.local/bin/claude"), home),
            Path::new("/h/.local/bin/claude")
        );
        assert_eq!(
            install_root(
                Path::new("/h/.npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
                home
            ),
            Path::new("/h/.npm-global/lib/node_modules/@anthropic-ai/claude-code")
        );
        assert_eq!(
            install_root(Path::new("/h/x/node_modules/pkg/bin/run.js"), home),
            Path::new("/h/x/node_modules/pkg")
        );
        assert_eq!(
            install_root(Path::new("/usr/bin/git"), home),
            Path::new("/usr/bin/git")
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolves_program_and_shebang_interpreter() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture();
        let bin = fx.home.join(".tool/bin");
        fs::create_dir_all(&bin).unwrap();
        let interp = bin.join("fakenode");
        let script = bin.join("agent");
        fs::write(&interp, "").unwrap();
        fs::write(&script, "#!/usr/bin/env fakenode\n").unwrap();
        for f in [&interp, &script] {
            fs::set_permissions(f, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path_env = OsString::from(bin.as_os_str());
        let found = resolve_program(OsStr::new("agent"), Some(&path_env), &fx.project).unwrap();
        assert_eq!(found, script);
        let grants = program_grants(&found, &fx.home, Some(&path_env));
        assert_eq!(grants, vec![fx.home.join(".tool"), fx.home.join(".tool")]);
        assert!(resolve_program(OsStr::new("nope"), Some(&path_env), &fx.project).is_err());
        assert_eq!(
            path_env_grants(Some(&path_env), &fx.home),
            vec![fx.home.join(".tool")]
        );
    }
}
