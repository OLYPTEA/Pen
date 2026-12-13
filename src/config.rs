//! Configuration: built-in invariants, TOML schema, layered merge, and local-config trust.
//!
//! Precedence: built-in defaults < global `~/.config/airlock/config.toml` < local
//! `.airlock.toml` (only once trusted) < CLI flags. Lists are unioned; scalars are overridden by
//! the later layer. The built-in deny/protect lists can only ever be *extended*.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const LOCAL_CONFIG_FILE: &str = ".airlock.toml";
pub const GLOBAL_CONFIG_FILE: &str = "config.toml";

/// Paths that are never readable or writable inside the sandbox.
pub const BUILTIN_DENY: &[&str] = &[
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.config/gh",
    "~/.config/gcloud",
    "~/.azure",
    "~/.kube",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.git-credentials",
    "~/.config/git/credentials",
    "~/.npmrc",
    "~/.pypirc",
    "~/.cargo/credentials",
    "~/.cargo/credentials.toml",
    "~/.vault-token",
    "~/.password-store",
    "~/.local/share/keyrings",
    "~/Library/Keychains",
];

/// File-name patterns denied anywhere in the project tree.
pub const BUILTIN_DENY_PATTERNS: &[&str] = &[".env", ".env.*"];

/// Paths that stay readable but are never writable inside the sandbox.
/// `.git/hooks` and `.git/config` (core.hooksPath, core.fsmonitor, filters) both execute code
/// outside the sandbox on the user's next git command; `.airlock.toml` is the policy itself.
/// The global config dir (including the trust store) is added at runtime.
/// Entries must be paths (`./name` for project-root files), never bare file-name patterns.
pub const BUILTIN_PROTECT: &[&str] = &[".git/hooks", ".git/config", "./.airlock.toml"];

/// Environment variables removed from the child (`*` suffix = prefix match).
/// Agent API keys (ANTHROPIC_API_KEY, OPENAI_API_KEY, …) are deliberately kept.
pub const BUILTIN_ENV_SCRUB: &[&str] = &[
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GPG_AGENT_INFO",
    "DBUS_SESSION_BUS_ADDRESS",
    "KRB5CCNAME",
    "AWS_*",
    "AZURE_CLIENT_SECRET",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GITLAB_TOKEN",
    "GL_TOKEN",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "PYPI_TOKEN",
    "TWINE_PASSWORD",
    "CARGO_REGISTRY_TOKEN",
    "DOCKER_PASSWORD",
    "HEROKU_API_KEY",
    "DIGITALOCEAN_ACCESS_TOKEN",
    "VAULT_TOKEN",
    "KUBECONFIG",
    "SLACK_TOKEN",
];

pub const DEFAULT_MAX_PROCESSES: u64 = 4096;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("invalid config {path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("invalid entry {entry:?} in {field}: {reason}")]
    Invalid {
        field: &'static str,
        entry: String,
        reason: &'static str,
    },
    #[error("cannot write {path}: {source}")]
    Write { path: PathBuf, source: io::Error },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigFile {
    pub filesystem: FilesystemConfig,
    pub network: NetworkConfig,
    pub env: EnvConfig,
    pub limits: LimitsConfig,
    pub sandbox: SandboxConfig,
    pub workspace: WorkspaceConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspaceConfig {
    /// Top-level project directories linked into the staging copy instead of copied
    /// (dependency/build dirs). Writes to them are NOT transactional.
    /// Default: `workspace::DEFAULT_PASSTHROUGH`.
    pub passthrough: Option<Vec<String>>,
    pub mode: Option<WorkspaceMode>,
}

/// How the staging workspace is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceMode {
    /// Overlay where the kernel allows it (Linux), otherwise copy (default).
    Auto,
    /// Copy the project (copy-on-write where the filesystem supports it).
    Copy,
    /// Linux overlayfs in a private user namespace; fail if unavailable.
    Overlay,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemConfig {
    /// `~/x`, `/abs`, or project-relative paths.
    pub read_only: Vec<String>,
    pub read_write: Vec<String>,
    /// Paths as above, or bare file-name globs (`*.pem`) matched anywhere in the project.
    pub deny: Vec<String>,
    pub protect: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    pub allow_domains: Vec<String>,
    /// Shorthand for `mode = "none"`.
    pub no_net: Option<bool>,
    pub mode: Option<NetMode>,
    /// Destination ports the proxy allows (default 80 and 443).
    pub allowed_ports: Option<Vec<u16>>,
    /// Local TCP ports the command may connect to directly (its own dev servers). Note: the
    /// kernel filters by port only, so these ports are reachable on any host.
    pub local_ports: Vec<u16>,
    /// Let allowed domains resolve to private/loopback addresses (internal registries).
    pub allow_private: Option<bool>,
}

/// How outbound network access is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum NetMode {
    /// Only allow-listed domains, through Airlock's proxy (default).
    Proxied,
    /// No network at all.
    None,
    /// No network restriction.
    Unrestricted,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnvConfig {
    /// Keep these variables even if they match a scrub rule.
    pub passthrough: Vec<String>,
    /// Extra variables to remove (`PREFIX_*` allowed).
    pub scrub: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    pub max_processes: Option<u64>,
    /// Virtual address-space cap (RLIMIT_AS). Can break V8/Go/JVM, which reserve large mappings.
    pub max_memory_mb: Option<u64>,
    pub max_file_size_mb: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    /// Allow connecting to arbitrary Unix sockets (ssh-agent, D-Bus, docker.sock, …).
    pub allow_unix_sockets: Option<bool>,
    /// macOS: allow the login keychain services (default: only for agents that need them).
    pub allow_keychain: Option<bool>,
}

impl ConfigFile {
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let cfg: ConfigFile = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_path_buf(),
            source: Box::new(e),
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load `path` if it exists.
    pub fn load_optional(path: &Path) -> Result<Option<Self>, ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(ConfigError::Read {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let fs = &self.filesystem;
        for (field, list) in [
            ("filesystem.read_only", &fs.read_only),
            ("filesystem.read_write", &fs.read_write),
            ("filesystem.deny", &fs.deny),
            ("filesystem.protect", &fs.protect),
        ] {
            for entry in list {
                PathSpec::parse(entry).map_err(|reason| ConfigError::Invalid {
                    field,
                    entry: entry.clone(),
                    reason,
                })?;
            }
        }
        for (field, list) in [
            ("filesystem.read_only", &fs.read_only),
            ("filesystem.read_write", &fs.read_write),
            ("filesystem.protect", &fs.protect),
        ] {
            for entry in list {
                if matches!(PathSpec::parse(entry), Ok(PathSpec::Pattern(_))) {
                    return Err(ConfigError::Invalid {
                        field,
                        entry: entry.clone(),
                        reason: "file-name patterns are only allowed in `deny`; use ./name for a project file",
                    });
                }
            }
        }
        for name in self.workspace.passthrough.iter().flatten() {
            let bad = name.is_empty()
                || name == "."
                || name == ".."
                || name == ".git"
                || name.contains(['/', '\\'])
                || name.chars().any(char::is_control);
            if bad {
                return Err(ConfigError::Invalid {
                    field: "workspace.passthrough",
                    entry: name.clone(),
                    reason: "expected a plain top-level directory name (not .git)",
                });
            }
        }
        for domain in &self.network.allow_domains {
            if normalize_domain(domain).is_none() {
                return Err(ConfigError::Invalid {
                    field: "network.allow_domains",
                    entry: domain.clone(),
                    reason: "expected a host name such as `example.com` or `*.example.com`",
                });
            }
        }
        Ok(())
    }

    /// Layer `other` on top of `self`.
    pub fn merge(mut self, other: ConfigFile) -> ConfigFile {
        fn union(into: &mut Vec<String>, from: Vec<String>) {
            for item in from {
                if !into.contains(&item) {
                    into.push(item);
                }
            }
        }
        union(&mut self.filesystem.read_only, other.filesystem.read_only);
        union(&mut self.filesystem.read_write, other.filesystem.read_write);
        union(&mut self.filesystem.deny, other.filesystem.deny);
        union(&mut self.filesystem.protect, other.filesystem.protect);
        union(&mut self.network.allow_domains, other.network.allow_domains);
        self.network.no_net = other.network.no_net.or(self.network.no_net);
        self.network.mode = other.network.mode.or(self.network.mode);
        self.network.allowed_ports = other.network.allowed_ports.or(self.network.allowed_ports);
        for port in other.network.local_ports {
            if !self.network.local_ports.contains(&port) {
                self.network.local_ports.push(port);
            }
        }
        self.network.allow_private = other.network.allow_private.or(self.network.allow_private);
        union(&mut self.env.passthrough, other.env.passthrough);
        union(&mut self.env.scrub, other.env.scrub);
        self.limits.max_processes = other.limits.max_processes.or(self.limits.max_processes);
        self.limits.max_memory_mb = other.limits.max_memory_mb.or(self.limits.max_memory_mb);
        self.limits.max_file_size_mb = other
            .limits
            .max_file_size_mb
            .or(self.limits.max_file_size_mb);
        self.sandbox.allow_unix_sockets = other
            .sandbox
            .allow_unix_sockets
            .or(self.sandbox.allow_unix_sockets);
        self.sandbox.allow_keychain = other.sandbox.allow_keychain.or(self.sandbox.allow_keychain);
        self.workspace.passthrough = other.workspace.passthrough.or(self.workspace.passthrough);
        self.workspace.mode = other.workspace.mode.or(self.workspace.mode);
        self
    }
}

/// How a filesystem entry in config (or a built-in list) is interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSpec {
    /// `~/…` — relative to `$HOME`.
    Home(PathBuf),
    /// `/…` — absolute.
    Absolute(PathBuf),
    /// Contains `/` (or starts with `./`) — relative to the project root.
    Project(PathBuf),
    /// Bare file name, possibly with `*`/`?` — matched against every name in the project tree.
    Pattern(String),
}

impl PathSpec {
    pub fn parse(spec: &str) -> Result<PathSpec, &'static str> {
        if spec.is_empty() {
            return Err("empty path");
        }
        if spec
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
        {
            return Err("control characters, quotes and backslashes are not allowed");
        }
        if spec == "~" || spec == "/" {
            return Err("refusing to reference the whole home directory or filesystem root");
        }
        if spec.split('/').any(|part| part == "..") {
            return Err("`..` components are not allowed");
        }
        if let Some(rest) = spec.strip_prefix("~/") {
            return Ok(PathSpec::Home(PathBuf::from(rest)));
        }
        if spec.starts_with('~') {
            return Err("only `~/` is supported, not `~user`");
        }
        if spec.starts_with('/') {
            return Ok(PathSpec::Absolute(PathBuf::from(spec)));
        }
        let rel = spec.strip_prefix("./").unwrap_or(spec);
        if rel.contains('/') || spec.starts_with("./") {
            return Ok(PathSpec::Project(PathBuf::from(rel)));
        }
        Ok(PathSpec::Pattern(spec.to_string()))
    }

    /// Resolve to an absolute path; `None` for patterns.
    pub fn resolve(&self, home: &Path, project: &Path) -> Option<PathBuf> {
        match self {
            PathSpec::Home(rel) => Some(home.join(rel)),
            PathSpec::Absolute(p) => Some(p.clone()),
            PathSpec::Project(rel) => Some(project.join(rel)),
            PathSpec::Pattern(_) => None,
        }
    }
}

/// Minimal glob: `*` matches any run of characters, `?` exactly one. No path separators involved.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
            }
            Some(&c) if c == '?' || Some(&c) == t.get(ti) => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    pi = sp + 1;
                    ti = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    p.get(pi..)
        .is_some_and(|rest| rest.iter().all(|&c| c == '*'))
}

/// Lower-case and validate a domain allowlist entry (`example.com`, `*.example.com`, `localhost`).
pub fn normalize_domain(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let host = lower.strip_prefix("*.").unwrap_or(&lower);
    let valid_label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    (!host.is_empty() && host.len() <= 253 && host.split('.').all(valid_label)).then_some(lower)
}

/// `$XDG_CACHE_HOME/airlock`, or `~/.cache/airlock` (staging workspaces live here).
pub fn cache_dir(home: &Path, xdg_cache_home: Option<&Path>) -> PathBuf {
    match xdg_cache_home {
        Some(xdg) if xdg.is_absolute() => xdg.join("airlock"),
        _ => home.join(".cache").join("airlock"),
    }
}

/// `$XDG_CONFIG_HOME/airlock`, or `~/.config/airlock`.
pub fn config_dir(home: &Path, xdg_config_home: Option<&Path>) -> PathBuf {
    match xdg_config_home {
        Some(xdg) if xdg.is_absolute() => xdg.join("airlock"),
        _ => home.join(".config").join("airlock"),
    }
}

// ---------------------------------------------------------------------------------------------
// Trust store for project-local configs
// ---------------------------------------------------------------------------------------------

/// A project's `.airlock.toml` ships with the repository and is editable by the agent, so it is
/// only honoured once the user has approved its exact bytes. Approved copies live under
/// `<config_dir>/trusted/`, which the sandbox write-protects.
pub struct TrustStore {
    dir: PathBuf,
}

impl TrustStore {
    pub fn new(config_dir: &Path) -> Self {
        TrustStore {
            dir: config_dir.join("trusted"),
        }
    }

    fn entry_path(&self, project: &Path) -> PathBuf {
        self.dir.join(format!(
            "{:016x}.toml",
            fnv1a(project.as_os_str().as_encoded_bytes())
        ))
    }

    fn record(project: &Path, content: &str) -> String {
        format!(
            "# airlock trusted config for {}\n{}",
            project.display(),
            content
        )
    }

    pub fn is_trusted(&self, project: &Path, content: &str) -> bool {
        fs::read_to_string(self.entry_path(project))
            .map(|stored| stored == Self::record(project, content))
            .unwrap_or(false)
    }

    pub fn trust(&self, project: &Path, content: &str) -> Result<(), ConfigError> {
        let path = self.entry_path(project);
        let werr = |source| ConfigError::Write {
            path: path.clone(),
            source,
        };
        fs::create_dir_all(&self.dir).map_err(werr)?;
        let tmp = path.with_extension("toml.tmp");
        let mut file = fs::File::create(&tmp).map_err(werr)?;
        file.write_all(Self::record(project, content).as_bytes())
            .map_err(werr)?;
        file.sync_all().map_err(werr)?;
        fs::rename(&tmp, &path).map_err(werr)
    }
}

/// 64-bit FNV-1a, used only to derive trust-store file names (contents are compared in full).
pub(crate) fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Contents for `airlock --init`.
pub fn init_template(ecosystems: &[crate::detector::Ecosystem]) -> String {
    let detected = if ecosystems.is_empty() {
        "none".to_string()
    } else {
        ecosystems
            .iter()
            .map(|e| e.name())
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        r#"# Airlock project policy. Applied only after you approve its exact contents.
# Detected ecosystems: {detected}
#
# Paths: "~/x" (home), "/x" (absolute), "./x" or "a/b" (project-relative).
# deny/protect also accept bare file-name globs such as "*.pem".
# Built-in denies (~/.ssh, ~/.aws, .env, ...) cannot be removed.

[filesystem]
read_only = []
read_write = []
deny = []
protect = []

[network]
# Extra domains to allow through the proxy ("example.com" or "*.example.com").
allow_domains = []
# mode = "proxied"        # or "none" / "unrestricted"
# allowed_ports = [80, 443]
# local_ports = [3000]    # dev servers the command may reach directly
# allow_private = false   # let allowed domains resolve to private IPs

[env]
# Keep variables the built-in scrub list would remove, e.g. "AWS_PROFILE".
passthrough = []
scrub = []

[limits]
# max_processes = {DEFAULT_MAX_PROCESSES}
# max_memory_mb = 8192
# max_file_size_mb = 4096

[workspace]
# Top-level dirs linked instead of copied into the staging workspace (not transactional).
# passthrough = ["node_modules", "target", ".venv", "venv"]
# mode = "auto"           # or "copy" / "overlay" (Linux)

[sandbox]
# allow_unix_sockets = false
# allow_keychain = false
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let text = r#"
            [filesystem]
            read_only = ["~/notes"]
            deny = ["*.pem", "secrets/prod.json"]
            [network]
            allow_domains = ["example.com"]
            no_net = true
            [limits]
            max_processes = 100
        "#;
        let cfg = ConfigFile::parse(text, Path::new("x.toml")).unwrap();
        assert_eq!(cfg.filesystem.read_only, ["~/notes"]);
        assert_eq!(cfg.network.no_net, Some(true));
        assert_eq!(cfg.limits.max_processes, Some(100));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = ConfigFile::parse("[filesystem]\nread_onyl = []\n", Path::new("x")).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn dangerous_specs_are_rejected() {
        for bad in ["~", "/", "../up", "~root/x", "a\"b", "", "./a/../../b"] {
            assert!(PathSpec::parse(bad).is_err(), "{bad:?} should be rejected");
        }
        let cfg = "[filesystem]\nread_write = [\"*.log\"]\n";
        assert!(ConfigFile::parse(cfg, Path::new("x")).is_err());
    }

    #[test]
    fn path_spec_classification() {
        assert_eq!(
            PathSpec::parse("~/.ssh").unwrap(),
            PathSpec::Home(".ssh".into())
        );
        assert_eq!(
            PathSpec::parse("/etc/x").unwrap(),
            PathSpec::Absolute("/etc/x".into())
        );
        assert_eq!(
            PathSpec::parse(".git/hooks").unwrap(),
            PathSpec::Project(".git/hooks".into())
        );
        assert_eq!(
            PathSpec::parse("./Makefile").unwrap(),
            PathSpec::Project("Makefile".into())
        );
        assert_eq!(
            PathSpec::parse(".env.*").unwrap(),
            PathSpec::Pattern(".env.*".into())
        );
    }

    #[test]
    fn merge_unions_lists_and_overrides_scalars() {
        let mut a = ConfigFile::default();
        a.filesystem.deny = vec!["x".into()];
        a.network.no_net = Some(true);
        a.limits.max_processes = Some(10);
        let mut b = ConfigFile::default();
        b.filesystem.deny = vec!["x".into(), "y".into()];
        b.network.no_net = Some(false);
        let m = a.merge(b);
        assert_eq!(m.filesystem.deny, ["x", "y"]);
        assert_eq!(m.network.no_net, Some(false));
        assert_eq!(m.limits.max_processes, Some(10));
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(".env", ".env"));
        assert!(!glob_match(".env", ".envrc"));
        assert!(glob_match(".env.*", ".env.local"));
        assert!(glob_match(".env.*", ".env."));
        assert!(!glob_match(".env.*", ".env"));
        assert!(glob_match("*.pem", "server.pem"));
        assert!(!glob_match("*.pem", "server.pem.bak"));
        assert!(glob_match("a?c", "abc"));
        assert!(glob_match("*", ""));
        assert!(glob_match("AWS_*", "AWS_SECRET_ACCESS_KEY"));
        assert!(!glob_match("AWS_*", "XAWS_"));
    }

    #[test]
    fn trust_store_requires_exact_content() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::new(dir.path());
        let proj = Path::new("/work/proj");
        assert!(!store.is_trusted(proj, "a = 1"));
        store.trust(proj, "a = 1").unwrap();
        assert!(store.is_trusted(proj, "a = 1"));
        assert!(!store.is_trusted(proj, "a = 2"));
        assert!(!store.is_trusted(Path::new("/work/other"), "a = 1"));
    }

    #[test]
    fn init_template_parses() {
        let t = init_template(&[crate::detector::Ecosystem::Rust]);
        ConfigFile::parse(&t, Path::new("init")).unwrap();
    }

    #[test]
    fn domain_normalization() {
        assert_eq!(normalize_domain("Crates.IO").as_deref(), Some("crates.io"));
        assert_eq!(
            normalize_domain("*.example.com").as_deref(),
            Some("*.example.com")
        );
        for bad in [
            "",
            "*.",
            "exa mple.com",
            "-a.com",
            "a..com",
            "http://x.com",
            "x.com/",
        ] {
            assert!(normalize_domain(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn protect_rejects_patterns() {
        let cfg = "[filesystem]\nprotect = [\"*.lock\"]\n";
        assert!(ConfigFile::parse(cfg, Path::new("x")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn xdg_config_home_is_honoured_only_if_absolute() {
        let home = Path::new("/h");
        assert_eq!(config_dir(home, None), Path::new("/h/.config/airlock"));
        assert_eq!(
            config_dir(home, Some(Path::new("/x"))),
            Path::new("/x/airlock")
        );
        assert_eq!(
            config_dir(home, Some(Path::new("rel"))),
            Path::new("/h/.config/airlock")
        );
    }
}
