//! Terminal output: pre-run banner, `--dry-run` report, trust prompt, post-run workspace
//! summary and the `[A]pply / [D]iff / [R]ollback / [K]eep` prompt.

use std::fmt::Write as _;
use std::io::{self, BufRead as _, Write as _};
use std::path::{Path, PathBuf};

use crate::detector::Detection;
use crate::proxy::AuditRecord;
use crate::sandbox::{NetworkMode, SandboxPolicy};
use crate::workspace::{Change, ChangeKind, EntryKind, Workspace};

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
    let net = &policy.network;
    match net.mode {
        NetworkMode::Blocked => "BLOCKED (--net none)".to_string(),
        NetworkMode::Unrestricted => {
            "UNRESTRICTED (--net unrestricted): any host is reachable".to_string()
        }
        NetworkMode::Proxied { port } => {
            let ports = net
                .allowed_ports
                .as_ref()
                .map(|p| p.iter().map(u16::to_string).collect::<Vec<_>>().join("/"))
                .unwrap_or_else(|| "any".into());
            let listen = if port == 0 {
                "port chosen at run time".to_string()
            } else {
                format!("127.0.0.1:{port}")
            };
            format!(
                "filtered by proxy ({listen}): {} allowed domain(s), ports {ports}{}",
                net.allowed_domains.len(),
                if net.local_ports.is_empty() {
                    String::new()
                } else {
                    format!(
                        "; direct local ports {}",
                        net.local_ports
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                }
            )
        }
    }
}

/// Post-run network audit from the proxy (stderr).
pub fn network_summary(audit: &[AuditRecord]) -> String {
    let mut out = String::new();
    let fmt = |records: &[&AuditRecord]| {
        records
            .iter()
            .map(|r| format!("{} ({})", sanitize(&r.host), r.count))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let (allowed, blocked): (Vec<&AuditRecord>, Vec<&AuditRecord>) =
        audit.iter().partition(|r| r.allowed);
    if !allowed.is_empty() {
        let _ = writeln!(out, "airlock: network allowed: {}", fmt(&allowed));
    }
    if !blocked.is_empty() {
        let _ = writeln!(out, "airlock: network BLOCKED:");
        for r in &blocked {
            let _ = writeln!(
                out,
                "  {} x{}  ({})",
                sanitize(&r.host),
                r.count,
                sanitize(&r.reason)
            );
        }
        let _ = writeln!(
            out,
            "airlock: if a blocked host is legitimate, re-run with --allow-domain <host>"
        );
    }
    out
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
    /// One-line description of the workspace mode (staging path or "direct").
    pub workspace: String,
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
    let _ = writeln!(out, "airlock: changes  {}", sanitize(&b.workspace));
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
    let _ = writeln!(out, "  changes:      {}", sanitize(&b.workspace));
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
        "Allowed domains: {}",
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

/// Post-run summary of the staging workspace (stderr).
pub fn workspace_summary(ws: &Workspace, changes: &[Change], exit_code: Option<i32>) -> String {
    const MAX_LISTED: usize = 100;
    let mut out = String::new();
    match exit_code {
        Some(code) => {
            let _ = writeln!(out, "\nairlock: command exited with code {code}");
        }
        None => {
            let _ = writeln!(
                out,
                "airlock: reviewing the workspace kept from a previous session"
            );
        }
    }
    if changes.is_empty() {
        let _ = writeln!(out, "airlock: no changes to the project");
        return out;
    }
    let (blocked, allowed): (Vec<&Change>, Vec<&Change>) =
        changes.iter().partition(|c| c.blocked.is_some());
    let is_git = |c: &&Change| c.rel.starts_with(".git");
    let (git, other): (Vec<&Change>, Vec<&Change>) = allowed.into_iter().partition(is_git);
    let count = |k: ChangeKind| other.iter().filter(|c| c.kind == k).count();
    let _ = writeln!(
        out,
        "airlock: {} created, {} modified, {} deleted{}",
        count(ChangeKind::Created),
        count(ChangeKind::Modified),
        count(ChangeKind::Deleted),
        if git.is_empty() {
            String::new()
        } else {
            format!(", plus {} git metadata changes", git.len())
        }
    );
    for c in other.iter().take(MAX_LISTED) {
        let _ = writeln!(out, "  {}", change_line(ws, c));
    }
    if other.len() > MAX_LISTED {
        let _ = writeln!(out, "  ... and {} more", other.len() - MAX_LISTED);
    }
    if !blocked.is_empty() {
        let _ = writeln!(out, "airlock: blocked, never applied ({}):", blocked.len());
        for c in blocked.iter().take(MAX_LISTED) {
            let why = c.blocked.map(|b| b.describe()).unwrap_or_default();
            let _ = writeln!(
                out,
                "  {} {}  ({why})",
                kind_letter(c.kind),
                sanitize(&c.rel.display().to_string())
            );
        }
    }
    if !ws.passthrough.is_empty() {
        let names: Vec<String> = ws
            .passthrough
            .iter()
            .filter_map(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        let _ = writeln!(
            out,
            "airlock: note: {} were modified in place (passthrough, not reviewed)",
            names.join(", ")
        );
    }
    out
}

fn kind_letter(k: ChangeKind) -> char {
    match k {
        ChangeKind::Created => 'A',
        ChangeKind::Modified => 'M',
        ChangeKind::Deleted => 'D',
    }
}

fn change_line(ws: &Workspace, c: &Change) -> String {
    let mut name = sanitize(&c.rel.display().to_string());
    match c.entry {
        EntryKind::Dir => name.push('/'),
        EntryKind::Symlink => name.push_str(" (symlink)"),
        EntryKind::File => {}
    }
    let detail = if c.bulk {
        "  (new dependency/build directory, applied as a whole)".to_string()
    } else {
        ws.line_stats(c)
            .map(|(ins, del)| format!("  +{ins} -{del}"))
            .unwrap_or_default()
    };
    format!("{} {name}{detail}", kind_letter(c.kind))
}

/// Answer to the post-run prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Review {
    Apply,
    Diff,
    Discard,
    Keep,
}

/// Ask what to do with the workspace. End of input means "keep" (the safe choice).
pub fn ask_review() -> io::Result<Review> {
    loop {
        let mut err = io::stderr().lock();
        write!(
            err,
            "airlock: [A]pply  [D]iff  [R]ollback (discard)  [K]eep for later > "
        )?;
        err.flush()?;
        drop(err);
        let mut answer = String::new();
        if io::stdin().lock().read_line(&mut answer)? == 0 {
            return Ok(Review::Keep);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "a" | "apply" => return Ok(Review::Apply),
            "d" | "diff" => return Ok(Review::Diff),
            "r" | "rollback" | "discard" => return Ok(Review::Discard),
            "k" | "keep" => return Ok(Review::Keep),
            _ => eprintln!("airlock: please answer a, d, r or k"),
        }
    }
}

/// Full diff of every change, blocked ones flagged (stdout).
pub fn workspace_diff(ws: &Workspace, changes: &[Change]) -> String {
    let mut out = String::new();
    for c in changes {
        if let Some(b) = c.blocked {
            let _ = writeln!(out, "### BLOCKED ({}) - will not be applied", b.describe());
        }
        out.push_str(&sanitize(&ws.diff(c)));
    }
    out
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
