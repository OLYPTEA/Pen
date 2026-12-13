//! Project ecosystem and agent detection.
//!
//! Detection only *proposes* access (build caches, registry domains, agent state dirs); every
//! proposal is filtered through the deny/protect lists by `policy.rs` and shown by `--dry-run`.
//! Paths here are `~/`-relative specs, expanded later against `$HOME`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// A build ecosystem Airlock knows how to provision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    Rust,
    Node,
    Python,
    CMake,
    Go,
}

/// A host path the sandbox should expose, as a `~/`-relative or absolute spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathReq {
    pub spec: &'static str,
    /// Create the directory (under `$HOME` only) if it does not exist yet, so the tool can use it.
    pub create: bool,
}

const fn path(spec: &'static str) -> PathReq {
    PathReq {
        spec,
        create: false,
    }
}

const fn cache(spec: &'static str) -> PathReq {
    PathReq { spec, create: true }
}

/// Access an ecosystem or agent needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Requirements {
    pub read_only: Vec<PathReq>,
    pub read_write: Vec<PathReq>,
    pub domains: Vec<&'static str>,
}

impl Requirements {
    fn extend(&mut self, other: Requirements) {
        self.read_only.extend(other.read_only);
        self.read_write.extend(other.read_write);
        self.domains.extend(other.domains);
    }
}

impl Ecosystem {
    pub const ALL: [Ecosystem; 5] = [
        Ecosystem::Rust,
        Ecosystem::Node,
        Ecosystem::Python,
        Ecosystem::CMake,
        Ecosystem::Go,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Ecosystem::Rust => "rust",
            Ecosystem::Node => "node",
            Ecosystem::Python => "python",
            Ecosystem::CMake => "cmake",
            Ecosystem::Go => "go",
        }
    }

    /// Files whose presence identifies the ecosystem.
    pub fn markers(self) -> &'static [&'static str] {
        match self {
            Ecosystem::Rust => &["Cargo.toml", "rust-toolchain.toml", "rust-toolchain"],
            Ecosystem::Node => &["package.json"],
            Ecosystem::Python => &[
                "pyproject.toml",
                "requirements.txt",
                "setup.py",
                "setup.cfg",
                "Pipfile",
                "uv.lock",
                "poetry.lock",
            ],
            Ecosystem::CMake => &["CMakeLists.txt"],
            Ecosystem::Go => &["go.mod", "go.work"],
        }
    }

    /// Caches and registries for this ecosystem on the current OS.
    ///
    /// Toolchain *installs* (`~/.rustup`, `~/.cargo/bin`, `~/go/bin`) are read-only on purpose:
    /// writable toolchains would let the agent plant binaries that later run unsandboxed.
    pub fn requirements(self) -> Requirements {
        let macos = cfg!(target_os = "macos");
        match self {
            Ecosystem::Rust => Requirements {
                read_only: vec![path("~/.cargo"), path("~/.rustup")],
                read_write: vec![cache("~/.cargo/registry"), cache("~/.cargo/git")],
                domains: vec![
                    "crates.io",
                    "index.crates.io",
                    "static.crates.io",
                    "static.rust-lang.org",
                ],
            },
            Ecosystem::Node => Requirements {
                read_only: vec![],
                read_write: if macos {
                    vec![
                        cache("~/.npm"),
                        path("~/Library/Caches/Yarn"),
                        path("~/Library/pnpm/store"),
                        path("~/Library/Caches/pnpm"),
                        path("~/.yarn/berry/cache"),
                        path("~/.bun/install/cache"),
                    ]
                } else {
                    vec![
                        cache("~/.npm"),
                        path("~/.cache/yarn"),
                        path("~/.local/share/pnpm/store"),
                        path("~/.cache/pnpm"),
                        path("~/.yarn/berry/cache"),
                        path("~/.bun/install/cache"),
                    ]
                },
                domains: vec![
                    "registry.npmjs.org",
                    "registry.yarnpkg.com",
                    "repo.yarnpkg.com",
                    "nodejs.org",
                ],
            },
            Ecosystem::Python => Requirements {
                read_only: vec![],
                read_write: if macos {
                    vec![
                        cache("~/Library/Caches/pip"),
                        path("~/Library/Caches/pypoetry"),
                        path("~/.cache/uv"),
                    ]
                } else {
                    vec![
                        cache("~/.cache/pip"),
                        path("~/.cache/pypoetry"),
                        path("~/.cache/uv"),
                    ]
                },
                domains: vec!["pypi.org", "files.pythonhosted.org"],
            },
            Ecosystem::CMake => Requirements {
                read_only: vec![],
                read_write: if macos {
                    vec![path("~/Library/Caches/ccache"), path("~/.conan2")]
                } else {
                    vec![
                        path("~/.cache/ccache"),
                        path("~/.ccache"),
                        path("~/.conan2"),
                    ]
                },
                domains: vec![],
            },
            Ecosystem::Go => Requirements {
                read_only: vec![path("~/go"), path("~/.config/go")],
                read_write: if macos {
                    vec![cache("~/go/pkg/mod"), cache("~/Library/Caches/go-build")]
                } else {
                    vec![cache("~/go/pkg/mod"), cache("~/.cache/go-build")]
                },
                domains: vec!["proxy.golang.org", "sum.golang.org"],
            },
        }
    }
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A known agent CLI, identified by the wrapped command's file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    Claude,
    Gemini,
    Codex,
    OpenCode,
}

impl Agent {
    pub fn from_program(program: &Path) -> Option<Agent> {
        let name = program.file_name()?.to_str()?;
        match name {
            "claude" => Some(Agent::Claude),
            "gemini" => Some(Agent::Gemini),
            "codex" => Some(Agent::Codex),
            "opencode" => Some(Agent::OpenCode),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Gemini => "gemini",
            Agent::Codex => "codex",
            Agent::OpenCode => "opencode",
        }
    }

    /// State/config directories the agent must write and the API endpoints it talks to.
    pub fn requirements(self) -> Requirements {
        match self {
            Agent::Claude => Requirements {
                read_only: vec![path("~/.local/share/claude")],
                read_write: vec![cache("~/.claude"), path("~/.claude.json")],
                domains: vec![
                    "api.anthropic.com",
                    "statsig.anthropic.com",
                    "console.anthropic.com",
                    "claude.ai",
                ],
            },
            Agent::Gemini => Requirements {
                read_only: vec![],
                read_write: vec![cache("~/.gemini")],
                domains: vec![
                    "generativelanguage.googleapis.com",
                    "cloudcode-pa.googleapis.com",
                    "oauth2.googleapis.com",
                    "accounts.google.com",
                ],
            },
            Agent::Codex => Requirements {
                read_only: vec![],
                read_write: vec![cache("~/.codex")],
                domains: vec!["api.openai.com", "auth.openai.com", "chatgpt.com"],
            },
            Agent::OpenCode => Requirements {
                read_only: vec![],
                read_write: vec![
                    cache("~/.config/opencode"),
                    cache("~/.local/share/opencode"),
                    path("~/.local/state/opencode"),
                    path("~/.cache/opencode"),
                ],
                domains: vec![
                    "opencode.ai",
                    "models.dev",
                    "api.anthropic.com",
                    "api.openai.com",
                ],
            },
        }
    }

    /// Whether the agent stores its credentials in the macOS login keychain.
    pub fn needs_keychain(self) -> bool {
        matches!(self, Agent::Claude)
    }

    /// Environment the agent should get inside the sandbox.
    pub fn env(self) -> &'static [(&'static str, &'static str)] {
        match self {
            // Self-updates would write new binaries that later run unsandboxed (and fail anyway).
            Agent::Claude => &[("DISABLE_AUTOUPDATER", "1")],
            _ => &[],
        }
    }
}

/// Result of inspecting the project directory and the wrapped command.
#[derive(Debug, Clone, Default)]
pub struct Detection {
    pub ecosystems: Vec<Ecosystem>,
    pub agent: Option<Agent>,
}

impl Detection {
    /// Union of everything the detected ecosystems and agent need.
    pub fn requirements(&self) -> Requirements {
        let mut req = Requirements::default();
        for eco in &self.ecosystems {
            req.extend(eco.requirements());
        }
        if let Some(agent) = self.agent {
            req.extend(agent.requirements());
        }
        req
    }
}

/// The repository root containing `start`: the nearest ancestor (or `start` itself) holding a
/// `.git` directory or file (worktrees and submodules use a file). The search stops below
/// `home` and never returns `home`, `/`, or anything above `home`: a dotfiles repository in
/// `$HOME` must not turn the whole home directory into the project.
pub fn find_git_root(start: &Path, home: &Path) -> Option<PathBuf> {
    let inside_home = start.starts_with(home);
    let mut dir = start;
    loop {
        if dir == home || dir.parent().is_none() {
            return None;
        }
        if dir.join(".git").symlink_metadata().is_ok() {
            return Some(dir.to_path_buf());
        }
        dir = dir.parent()?;
        if inside_home && !dir.starts_with(home) {
            return None;
        }
    }
}

/// Directories never inspected for ecosystem markers (vendored or generated trees).
const SKIP_DETECT: &[&str] = &["node_modules", "target", "vendor", "dist", "build"];

/// Detect ecosystems from markers in `project_dir` and its immediate subdirectories
/// (monorepos such as `frontend/package.json` next to a root `Cargo.toml`).
pub fn detect(project_dir: &Path, program: Option<&Path>) -> Detection {
    let mut found = BTreeSet::new();
    scan_markers(project_dir, &mut found);
    if let Ok(entries) = std::fs::read_dir(project_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with('.') || SKIP_DETECT.contains(&name) {
                continue;
            }
            // file_type() does not follow symlinks: never wander outside the project.
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                scan_markers(&entry.path(), &mut found);
            }
        }
    }
    Detection {
        ecosystems: found.into_iter().collect(),
        agent: program.and_then(Agent::from_program),
    }
}

fn scan_markers(dir: &Path, found: &mut BTreeSet<Ecosystem>) {
    for eco in Ecosystem::ALL {
        if eco.markers().iter().any(|m| dir.join(m).is_file()) {
            found.insert(eco);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn detects_root_and_nested_markers() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        fs::create_dir(dir.path().join("web")).unwrap();
        fs::write(dir.path().join("web/package.json"), "{}").unwrap();
        fs::create_dir_all(dir.path().join("node_modules/x")).unwrap();
        fs::write(dir.path().join("node_modules/x/go.mod"), "").unwrap();

        let d = detect(dir.path(), None);
        assert_eq!(d.ecosystems, [Ecosystem::Rust, Ecosystem::Node]);
        assert!(d.agent.is_none());
    }

    #[test]
    fn git_root_is_found_from_a_subdirectory_but_never_home() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let repo = home.join("code/repo");
        let deep = repo.join("src/a/b");
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir(repo.join(".git")).unwrap();
        assert_eq!(find_git_root(&deep, &home), Some(repo.clone()));
        assert_eq!(find_git_root(&repo, &home), Some(repo.clone()));

        // A worktree/submodule marks its root with a `.git` file.
        let sub = repo.join("vendor/sub");
        fs::create_dir_all(sub.join("x")).unwrap();
        fs::write(sub.join(".git"), "gitdir: ../../.git/modules/sub").unwrap();
        assert_eq!(find_git_root(&sub.join("x"), &home), Some(sub));

        // A dotfiles repository in $HOME is never the project.
        fs::create_dir(home.join(".git")).unwrap();
        let loose = home.join("notes/today");
        fs::create_dir_all(&loose).unwrap();
        assert_eq!(find_git_root(&loose, &home), None);
        assert_eq!(find_git_root(&home, &home), None);

        // Outside $HOME, the filesystem root is never returned.
        let outside = dir.path().join("srv/data");
        fs::create_dir_all(&outside).unwrap();
        assert_eq!(find_git_root(&outside, &home), None);
    }

    #[test]
    fn empty_project_detects_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(detect(dir.path(), None).ecosystems.is_empty());
    }

    #[test]
    fn agent_detected_from_program_basename() {
        assert_eq!(
            Agent::from_program(Path::new("/home/u/.local/bin/claude")),
            Some(Agent::Claude)
        );
        assert_eq!(Agent::from_program(Path::new("codex")), Some(Agent::Codex));
        assert_eq!(Agent::from_program(Path::new("/usr/bin/bash")), None);
    }

    #[test]
    fn toolchains_are_never_writable() {
        let req = Ecosystem::Rust.requirements();
        assert!(req.read_write.iter().all(|p| p.spec != "~/.cargo"
            && p.spec != "~/.rustup"
            && !p.spec.starts_with("~/.cargo/bin")));
    }

    #[test]
    fn requirements_union_includes_agent_domains() {
        let d = Detection {
            ecosystems: vec![Ecosystem::Python],
            agent: Some(Agent::Codex),
        };
        let req = d.requirements();
        assert!(req.domains.contains(&"pypi.org"));
        assert!(req.domains.contains(&"api.openai.com"));
    }
}
