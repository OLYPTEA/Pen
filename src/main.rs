//! Airlock: a fail-closed, OS-native sandbox for autonomous CLI coding agents.

// `unsafe` is only permitted in src/sandbox/{linux,macos}.rs, which opt back in explicitly.
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]

mod cli;
mod config;
mod detector;
mod policy;
mod proxy;
mod sandbox;
mod ui;
mod workspace;

use std::ffi::OsString;
use std::fs;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context as _};
use clap::Parser as _;

use crate::cli::{Cli, OnExit};
use crate::config::{ConfigFile, TrustStore, WorkspaceMode, GLOBAL_CONFIG_FILE, LOCAL_CONFIG_FILE};
use crate::policy::PolicyInput;
use crate::proxy::{Proxy, ProxyConfig};
use crate::sandbox::{LaunchSpec, NetworkMode, EXIT_AIRLOCK_ERROR};
use crate::ui::Review;
use crate::workspace::{LayoutKind, Workspace};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args
        .get(1)
        .is_some_and(|a| a == sandbox::linux::TRAMPOLINE_ARG)
    {
        return ExitCode::from(trampoline(args.get(2..).unwrap_or_default()));
    }
    #[cfg(target_os = "linux")]
    if args
        .get(1)
        .is_some_and(|a| a == sandbox::linux::OVERLAY_PROBE_ARG)
    {
        return ExitCode::from(sandbox::linux::overlay_probe_main(
            args.get(2..).unwrap_or_default(),
        ));
    }

    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(u8::try_from(code.rem_euclid(256)).unwrap_or(1)),
        Err(e) => {
            eprintln!("airlock: error: {}", ui::sanitize(&format!("{e:#}")));
            ExitCode::from(EXIT_AIRLOCK_ERROR)
        }
    }
}

#[cfg(target_os = "linux")]
fn trampoline(args: &[OsString]) -> u8 {
    sandbox::linux::trampoline_main(args)
}

#[cfg(not(target_os = "linux"))]
fn trampoline(_args: &[OsString]) -> u8 {
    eprintln!("airlock: the sandbox trampoline only exists on Linux");
    EXIT_AIRLOCK_ERROR
}

fn run(cli: Cli) -> anyhow::Result<i32> {
    let cwd = std::env::current_dir().context("cannot determine the current directory")?;
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .context("$HOME is not set")?;
    if !home.is_absolute() {
        bail!("$HOME ({}) is not an absolute path", home.display());
    }
    let project_arg = cli
        .project_dir
        .as_deref()
        .map(|p| cwd.join(p))
        .unwrap_or_else(|| cwd.clone());
    let mut project_dir = fs::canonicalize(&project_arg)
        .with_context(|| format!("cannot resolve project directory {}", project_arg.display()))?;
    if !project_dir.is_dir() {
        bail!("project path {} is not a directory", project_dir.display());
    }
    // Started inside a repository without --project-dir: the project is the repository root.
    // This widens access beyond the cwd, so say so (and how to narrow it).
    if cli.project_dir.is_none() {
        let canonical_home = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        if let Some(root) = detector::find_git_root(&project_dir, &canonical_home) {
            if root != project_dir {
                eprintln!(
                    "airlock: using the git repository root {} as the project \
                     (started in {}; pass --project-dir . to limit it to this directory)",
                    ui::tildify(&root, &canonical_home),
                    ui::tildify(&project_dir, &canonical_home)
                );
                project_dir = root;
            }
        }
    }
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let config_dir = config::config_dir(&home, xdg.as_deref());
    let trust = TrustStore::new(&config_dir);

    if cli.init {
        return init(&project_dir, &trust);
    }
    let xdg_cache = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
    let cache_dir = config::cache_dir(&home, xdg_cache.as_deref());
    if cli.review {
        let ws = Workspace::open(&project_dir, &cache_dir)?;
        finish_workspace(ws, cli.on_exit, None)?;
        return Ok(0);
    }

    let (cmd_name, cmd_args) = cli.command.split_first().context("no command given")?;
    let path_env = std::env::var_os("PATH");
    let program = policy::resolve_program(cmd_name, path_env.as_deref(), &cwd)?;
    let detection = detector::detect(&project_dir, Some(Path::new(cmd_name)));

    let global =
        ConfigFile::load_optional(&config_dir.join(GLOBAL_CONFIG_FILE))?.unwrap_or_default();
    let (local, local_status) = load_local_config(&project_dir, &trust, &cli)?;
    let config = global.merge(local.unwrap_or_default());

    let session_tmp = tempfile::Builder::new()
        .prefix("airlock-")
        .tempdir()
        .context("cannot create the session temp directory")?;
    let temp_dir = fs::canonicalize(session_tmp.path())
        .context("cannot resolve the session temp directory")?;

    let mut exec_grants = policy::program_grants(&program, &home, path_env.as_deref());
    exec_grants.extend(policy::path_env_grants(path_env.as_deref(), &home));

    let resolved = policy::resolve(&PolicyInput {
        project_dir: &project_dir,
        home: &home,
        config_dir: &config_dir,
        config: &config,
        cli: &cli,
        cwd: &cwd,
        detection: &detection,
        exec_grants: &exec_grants,
        temp_dir: &temp_dir,
        create_missing: !cli.dry_run,
    })?;
    let mut policy = resolved.policy;
    let (mut env, scrubbed) =
        policy::build_env(std::env::vars_os(), &config.env, &detection, &temp_dir);

    let backend = sandbox::host_backend();
    let backend_name = backend
        .as_ref()
        .map(|b| b.name())
        .unwrap_or("none (unsupported OS)");

    let passthrough: Vec<String> = config.workspace.passthrough.clone().unwrap_or_else(|| {
        workspace::DEFAULT_PASSTHROUGH
            .iter()
            .map(|s| s.to_string())
            .collect()
    });
    let workspace_mode = cli
        .workspace
        .or(config.workspace.mode)
        .unwrap_or(WorkspaceMode::Auto);
    let workspace_plan = if cli.direct {
        "DIRECT - the command modifies the project itself (--direct)".to_string()
    } else {
        format!(
            "staged ({}) in {}, reviewed on exit (passthrough, not reviewed: {})",
            match workspace_mode {
                WorkspaceMode::Auto => "overlay if available, else copy",
                WorkspaceMode::Copy => "copy",
                WorkspaceMode::Overlay => "overlay",
            },
            ui::tildify(&workspace::root_for(&cache_dir, &project_dir), &home),
            passthrough.join(", ")
        )
    };

    if cli.dry_run {
        let banner = ui::BannerInput {
            backend: backend_name,
            capabilities: &[],
            policy: &policy,
            detection: &detection,
            home: &home,
            scrubbed_env: &scrubbed,
            notes: &resolved.notes,
            verbose: cli.verbose,
            workspace: workspace_plan,
        };
        // The proxy port is only known at run time; show the plan with a placeholder.
        let mut shown = policy.clone();
        if let NetworkMode::Proxied { port: 0 } = shown.network.mode {
            shown.network.mode = NetworkMode::Proxied { port: u16::MAX };
        }
        let plan = match &backend {
            Some(b) => b.describe(&shown).map_err(|e| e.to_string()),
            None => Err(format!("no sandbox backend for {}", std::env::consts::OS)),
        };
        print!("{}", ui::dry_run_report(&banner, plan, &local_status));
        return Ok(0);
    }

    // Check the host can enforce the policy before touching the disk.
    let capabilities: Option<Vec<String>> = match &backend {
        Some(b) => match b.probe(&policy) {
            Ok(caps) => Some(caps),
            Err(e) if cli.unsafe_fallback => {
                ui::warn_unsandboxed(&e.to_string());
                None
            }
            Err(e) => {
                return Err(e).context(
                    "aborting (fail-closed); pass --unsafe-fallback to run without a sandbox",
                )
            }
        },
        None if cli.unsafe_fallback => {
            ui::warn_unsandboxed(&format!("no sandbox backend for {}", std::env::consts::OS));
            None
        }
        None => bail!(
            "no sandbox backend for {}; airlock supports Linux (Landlock) and macOS (Seatbelt). \
             Pass --unsafe-fallback to run without a sandbox",
            std::env::consts::OS
        ),
    };

    // Domain filtering: the sandbox only lets the command reach this proxy.
    let proxy = match policy.network.mode {
        NetworkMode::Proxied { .. } => {
            let proxy = Proxy::start(ProxyConfig {
                allowed_domains: policy.network.allowed_domains.clone(),
                allowed_ports: policy.network.allowed_ports.clone(),
                allow_private: policy.network.allow_private,
            })
            .context("cannot start the domain-filtering proxy")?;
            policy.network.mode = NetworkMode::Proxied { port: proxy.port };
            policy::set_proxy_env(&mut env, &proxy.url());
            Some(proxy)
        }
        NetworkMode::Blocked | NetworkMode::Unrestricted => None,
    };

    // Transactional mode: the command works on a staging view that never contains denied files.
    let workspace = if cli.direct {
        None
    } else {
        // The overlay is mounted by the sandbox trampoline, so it needs an active sandbox.
        let layout = match workspace_mode {
            WorkspaceMode::Copy => LayoutKind::Copy,
            WorkspaceMode::Overlay => {
                if capabilities.is_none() {
                    bail!("--workspace overlay needs the sandbox; it cannot run unsandboxed");
                }
                overlay_supported(&cache_dir, &project_dir).map_err(|reason| {
                    anyhow::anyhow!(
                        "overlay workspaces are unavailable here: {reason}. Use --workspace copy \
                         (on Ubuntu >= 23.10, unprivileged user namespaces may be restricted by \
                         AppArmor: kernel.apparmor_restrict_unprivileged_userns)"
                    )
                })?;
                LayoutKind::Overlay
            }
            WorkspaceMode::Auto => {
                if capabilities.is_some() && overlay_supported(&cache_dir, &project_dir).is_ok() {
                    LayoutKind::Overlay
                } else {
                    LayoutKind::Copy
                }
            }
        };
        let rules = workspace::Rules {
            deny: policy.deny.clone(),
            deny_patterns: policy.deny_patterns.clone(),
            protect: policy.protect.clone(),
            passthrough,
        };
        let ws = Workspace::create(&project_dir, &cache_dir, rules, cli.discard_pending, layout)?;
        policy.project_dir = ws.staging.clone();
        policy.read_write.extend(ws.passthrough.iter().cloned());
        if let workspace::Layout::Overlay { upper, work } = &ws.layout {
            let rel = cwd.strip_prefix(&project_dir).unwrap_or(Path::new(""));
            policy.overlay = Some(sandbox::OverlaySpec {
                lower: project_dir.clone(),
                upper: upper.clone(),
                work: work.clone(),
                merged: ws.staging.clone(),
                binds: ws.passthrough.clone(),
                cwd: ws.staging.join(rel),
            });
        }
        Some(ws)
    };
    let workspace_line = match &workspace {
        None => workspace_plan,
        Some(ws) => format!(
            "{} at {} ({} entries{}; hidden: {})",
            match ws.layout {
                workspace::Layout::Copy => "staged copy",
                workspace::Layout::Overlay { .. } => "overlay",
            },
            ui::tildify(&ws.staging, &home),
            ws.entries,
            if ws.bytes_copied > 0 {
                format!(", {} KiB copied", ws.bytes_copied / 1024)
            } else {
                String::new()
            },
            if ws.excluded.is_empty() {
                "-".to_string()
            } else {
                ws.excluded
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ),
    };

    // The child starts where the user is (mapped into the staging view), or at the project root.
    // An overlay is only mounted inside the sandbox, so the trampoline changes directory itself.
    let base = policy.project_dir.clone();
    let child_cwd = match cwd.strip_prefix(&project_dir) {
        Ok(rel) if policy.overlay.is_none() && base.join(rel).is_dir() => base.join(rel),
        _ => base,
    };
    let launch = LaunchSpec {
        program,
        argv0: cmd_name.clone(),
        args: cmd_args.to_vec(),
        env,
        cwd: child_cwd,
    };

    let run_result = match (&backend, &capabilities) {
        (Some(b), Some(caps)) => {
            let banner = ui::BannerInput {
                backend: backend_name,
                capabilities: caps,
                policy: &policy,
                detection: &detection,
                home: &home,
                scrubbed_env: &scrubbed,
                notes: &resolved.notes,
                verbose: cli.verbose,
                workspace: workspace_line,
            };
            eprint!("{}", ui::banner(&banner));
            b.run(&policy, &launch)
        }
        _ => sandbox::run_unsandboxed(&launch),
    };
    let code = match run_result {
        Ok(code) => code,
        Err(e) => {
            if let Some(ws) = workspace {
                let _ = ws.remove();
            }
            return Err(e.into());
        }
    };
    // Best effort: files the command made undeletable are left behind in the temp dir.
    let _ = session_tmp.close();
    if let Some(proxy) = proxy {
        eprint!("{}", ui::network_summary(&proxy.stop()));
    }
    if let Some(ws) = workspace {
        finish_workspace(ws, cli.on_exit, Some(code))?;
    }
    Ok(code)
}

/// Summarize the staging copy's changes and apply, discard or keep them.
fn finish_workspace(ws: Workspace, on_exit: OnExit, exit_code: Option<i32>) -> anyhow::Result<()> {
    let changes = ws.changes()?;
    eprint!("{}", ui::workspace_summary(&ws, &changes, exit_code));
    if changes.is_empty() {
        ws.remove()?;
        return Ok(());
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let decision = match on_exit {
        OnExit::Apply => Review::Apply,
        OnExit::Discard => Review::Discard,
        OnExit::Prompt if !interactive => Review::Keep,
        OnExit::Prompt => loop {
            match ui::ask_review().context("cannot read your answer")? {
                Review::Diff => print!("{}", ui::workspace_diff(&ws, &changes)),
                other => break other,
            }
        },
    };
    let staging = ws.staging.display().to_string();
    match decision {
        Review::Apply => {
            let report = ws
                .apply(&changes)
                .with_context(|| format!("the staging copy is kept at {staging}"))?;
            eprintln!(
                "airlock: applied {} change(s) to the project",
                report.applied
            );
            for (rel, why) in &report.skipped {
                eprintln!(
                    "airlock: not applied: {} ({})",
                    ui::sanitize(&rel.display().to_string()),
                    ui::sanitize(why)
                );
            }
            if report.conflicts > 0 {
                eprintln!(
                    "airlock: {} change(s) conflicted; the staging copy is kept at {staging}. \
                     Copy what you need, then start the next session with --discard-pending",
                    report.conflicts
                );
                return Ok(());
            }
            ws.remove()?;
        }
        Review::Discard => {
            ws.remove()?;
            eprintln!("airlock: discarded every change; the project is untouched");
        }
        Review::Keep | Review::Diff => eprintln!(
            "airlock: kept the staging copy at {staging}. The next session in this project \
             needs --discard-pending (salvage what you need first)"
        ),
    }
    Ok(())
}

/// Load `.airlock.toml`, applying it only if the user trusts its exact contents.
/// Returns the config (if applied) and a status string for `--dry-run`.
fn load_local_config(
    project_dir: &Path,
    trust: &TrustStore,
    cli: &Cli,
) -> anyhow::Result<(Option<ConfigFile>, String)> {
    let path = project_dir.join(LOCAL_CONFIG_FILE);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((None, "none".into())),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    if cli.ignore_local_config {
        return Ok((None, "ignored (--ignore-local-config)".into()));
    }
    let parsed = ConfigFile::parse(&content, &path)?;
    if trust.is_trusted(project_dir, &content) {
        return Ok((Some(parsed), "trusted".into()));
    }
    if cli.dry_run {
        return Ok((
            None,
            "UNTRUSTED - not applied (run without --dry-run to review it)".into(),
        ));
    }
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        bail!(
            "{} is not trusted and there is no terminal to ask on; run airlock interactively once \
             to approve it, or pass --ignore-local-config",
            path.display()
        );
    }
    if !ui::confirm_trust(&path, &content).context("cannot read your answer")? {
        bail!(
            "{} was not approved; re-run with --ignore-local-config to proceed without it",
            path.display()
        );
    }
    trust.trust(project_dir, &content)?;
    Ok((Some(parsed), "trusted (just approved)".into()))
}

fn init(project_dir: &Path, trust: &TrustStore) -> anyhow::Result<i32> {
    let detection = detector::detect(project_dir, None);
    let text = config::init_template(&detection.ecosystems);
    let path = project_dir.join(LOCAL_CONFIG_FILE);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("cannot create {} (does it already exist?)", path.display()))?;
    file.write_all(text.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    trust.trust(project_dir, &text)?;
    eprintln!("airlock: wrote {} and marked it trusted", path.display());
    Ok(0)
}

/// Can an overlay workspace be mounted for `project` on this host?
#[cfg(target_os = "linux")]
fn overlay_supported(cache_dir: &Path, project: &Path) -> Result<(), String> {
    let root = workspace::root_for(cache_dir, project);
    let internal = root.join(".airlock");
    sandbox::linux::overlay_options(project, &internal.join("upper"), &internal.join("work"))?;
    let parent = cache_dir.join("workspaces");
    fs::create_dir_all(&parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    sandbox::linux::overlay_available(&parent)
}

#[cfg(not(target_os = "linux"))]
fn overlay_supported(_cache_dir: &Path, _project: &Path) -> Result<(), String> {
    Err("overlay workspaces need Linux".into())
}
