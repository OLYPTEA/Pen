//! Terminal output: pre-run banner, `--dry-run` report, trust prompt.
//! (The post-run audit summary and `[A]pply / [D]iff / [R]ollback` prompt arrive with M2.)

use std::fmt::Write as _;
use std::io::{self, BufRead as _, Write as _};
use std::path::{Path, PathBuf};

use crate::detector::Detection;
use crate::sandbox::{NetworkMode, SandboxPolicy};

/// Replace terminal control characters (escape sequences in a hostile `.airlock.toml`, odd file
/// names) before echoing untrusted text.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Display `path` with `$HOME` shortened to `~`.
pub fn tildify(path: &Path, home: &Path) -> String {
    let shown = match path.strip_prefix(home) {
        Ok(rest) if rest.as_os_str().is_empty() => "~".to_string(),
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => path.display().to_string(),
    };
    sanitize(&shown)
}

fn join_paths(paths: &[PathBuf], home: &Path) -> String {
    paths
        .iter()
        .map(|p| tildify(p, home))
        .collect::<Vec<_>>()
        .join(", ")
}

fn network_line(policy: &SandboxPolicy) -> String {
    match policy.network.mode {
        NetworkMode::Blocked => "BLOCKED (--no-net)".to_string(),
        NetworkMode::Unrestricted => {
            "UNRESTRICTED - domain filtering is not implemented yet (Milestone 2); use --no-net to block"
                .to_string()
        }
    }
}

pub struct BannerInput<'a> {
    pub backend: &'a str,
    pub capabilities: &'a [String],
    pub policy: &'a SandboxPolicy,
    pub detection: &'a Detection,
    pub home: &'a Path,
    pub scrubbed_env: &'a [String],
    pub notes: &'a [String],
    pub verbose: bool,
}

/// Short pre-run summary (stderr).
pub fn banner(b: &BannerInput<'_>) -> String {
    let p = b.policy;
    let mut out = String::new();
    let caps = if b.capabilities.is_empty() {
        String::new()
    } else {
        format!(" ({})", b.capabilities.join("; "))
    };
    let _ = writeln!(out, "airlock: sandbox {}{caps}", b.backend);
    let _ = writeln!(
        out,
        "airlock: project  {} (read-write)",
        tildify(&p.project_dir, b.home)
    );
    let ecos: Vec<_> = b.detection.ecosystems.iter().map(|e| e.name()).collect();
    let _ = writeln!(
        out,
        "airlock: detected {}{}",
        if ecos.is_empty() {
            "no ecosystem".to_string()
        } else {
            ecos.join(", ")
        },
        b.detection
            .agent
            .map(|a| format!("; agent {}", a.name()))
            .unwrap_or_default()
    );
    let existing_denies: Vec<PathBuf> = p.deny.iter().filter(|d| d.exists()).cloned().collect();
    let _ = writeln!(
        out,
        "airlock: denied   {} + files matching {}",
        if existing_denies.is_empty() {
            "-".to_string()
        } else {
            join_paths(&existing_denies, b.home)
        },
        p.deny_patterns.join(" ")
    );
    let _ = writeln!(out, "airlock: network  {}", network_line(p));
    if !b.scrubbed_env.is_empty() {
        let _ = writeln!(
            out,
            "airlock: env      removed {}",
            b.scrubbed_env.join(", ")
        );
    }
    if b.verbose {
        let _ = writeln!(
            out,
            "airlock: read-only  {}",
            join_paths(&p.read_only, b.home)
        );
        let _ = writeln!(
            out,
            "airlock: read-write {}",
            join_paths(&p.read_write, b.home)
        );
        let _ = writeln!(
            out,
            "airlock: protected  {}",
            join_paths(&p.protect, b.home)
        );
        for n in b.notes {
            let _ = writeln!(out, "airlock: note: {}", sanitize(n));
        }
    }
    out
}

/// Full `--dry-run` report (stdout).
pub fn dry_run_report(
    b: &BannerInput<'_>,
    backend_plan: Result<String, String>,
    local_config: &str,
) -> String {
    let p = b.policy;
    let mut out = String::new();
    let ecos: Vec<_> = b.detection.ecosystems.iter().map(|e| e.name()).collect();
    let _ = writeln!(out, "Airlock dry run");
    let _ = writeln!(out, "  backend:      {}", b.backend);
    let _ = writeln!(out, "  project:      {}", tildify(&p.project_dir, b.home));
    let _ = writeln!(
        out,
        "  temp dir:     {} (removed on exit)",
        tildify(&p.temp_dir, b.home)
    );
    let _ = writeln!(
        out,
        "  ecosystems:   {}",
        if ecos.is_empty() {
            "-".into()
        } else {
            ecos.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "  agent:        {}",
        b.detection.agent.map(|a| a.name()).unwrap_or("-")
    );
    let _ = writeln!(out, "  local config: {local_config}");
    let section = |out: &mut String, title: &str, items: &[PathBuf]| {
        let _ = writeln!(out, "\n{title}:");
        if items.is_empty() {
            let _ = writeln!(out, "  -");
        }
        for i in items {
            let _ = writeln!(out, "  {}", tildify(i, b.home));
        }
    };
    section(&mut out, "Read-only", &p.read_only);
    section(&mut out, "Read-write", &p.read_write);
    section(&mut out, "Denied (read + write)", &p.deny);
    let _ = writeln!(
        out,
        "  + any file named {} inside the project",
        p.deny_patterns.join(" | ")
    );
    section(&mut out, "Write-protected", &p.protect);
    let _ = writeln!(out, "\nNetwork: {}", network_line(p));
    let _ = writeln!(
        out,
        "Allowed domains (M2): {}",
        p.network.allowed_domains.join(", ")
    );
    let _ = writeln!(
        out,
        "Unix sockets: {}   Keychain (macOS): {}",
        if p.allow_unix_sockets {
            "allowed"
        } else {
            "blocked"
        },
        if p.allow_keychain {
            "allowed"
        } else {
            "blocked"
        }
    );
    let lim = &p.limits;
    let fmt_mb = |v: Option<u64>| {
        v.map(|b| format!("{} MiB", b / (1024 * 1024)))
            .unwrap_or_else(|| "-".into())
    };
    let _ = writeln!(
        out,
        "Limits: processes {}, address space {}, file size {}",
        lim.max_processes
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into()),
        fmt_mb(lim.max_memory_bytes),
        fmt_mb(lim.max_file_size_bytes)
    );
    let _ = writeln!(
        out,
        "Env removed: {}",
        if b.scrubbed_env.is_empty() {
            "-".to_string()
        } else {
            b.scrubbed_env.join(", ")
        }
    );
    if !b.notes.is_empty() {
        let _ = writeln!(out, "\nNotes:");
        for n in b.notes {
            let _ = writeln!(out, "  {}", sanitize(n));
        }
    }
    let _ = writeln!(out);
    match backend_plan {
        Ok(plan) => out.push_str(&sanitize(&plan)),
        Err(e) => {
            let _ = writeln!(out, "Backend: {}", sanitize(&e));
        }
    }
    out
}

/// Show an untrusted `.airlock.toml` and ask whether to trust it. Defaults to "no".
pub fn confirm_trust(path: &Path, content: &str) -> io::Result<bool> {
    let mut err = io::stderr().lock();
    writeln!(
        err,
        "airlock: {} is new or has changed since you last approved it.",
        sanitize(&path.display().to_string())
    )?;
    writeln!(err, "airlock: it can widen the sandbox. Contents:")?;
    writeln!(err, "----------------------------------------")?;
    for line in sanitize(content).lines() {
        writeln!(err, "  {line}")?;
    }
    writeln!(err, "----------------------------------------")?;
    write!(err, "airlock: trust and apply this file? [y/N] ")?;
    err.flush()?;
    drop(err);
    let mut answer = String::new();
    io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES" | "Yes"))
}

pub fn warn_unsandboxed(reason: &str) {
    eprintln!("airlock: WARNING: {}", sanitize(reason));
    eprintln!(
        "airlock: WARNING: --unsafe-fallback given: running the command WITHOUT ANY SANDBOX."
    );
    eprintln!(
        "airlock: WARNING: it can read your SSH keys, cloud credentials and every file you can."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_escape_sequences() {
        assert_eq!(sanitize("a\x1b[2Jb\nc\td\r"), "a?[2Jb\nc\td?");
    }

    #[test]
    fn tildify_home_paths() {
        let home = Path::new("/home/u");
        assert_eq!(tildify(Path::new("/home/u"), home), "~");
        assert_eq!(tildify(Path::new("/etc"), home), "/etc");
        assert!(tildify(Path::new("/home/u/.ssh"), home).starts_with("~/"));
    }
}
