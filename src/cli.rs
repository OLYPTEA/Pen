//! Command-line interface.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::config::{NetMode, WorkspaceMode};

/// What to do with the staging workspace when the command exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnExit {
    /// Show the summary and ask; without a terminal, keep the workspace for later.
    Prompt,
    /// Apply every non-blocked change without asking.
    Apply,
    /// Throw every change away.
    Discard,
}

/// Run an autonomous coding agent (or any command) inside a fail-closed, OS-native sandbox.
///
/// By default the command works on a staging copy of the project; when it exits you review the
/// changes and apply or discard them.
///
/// Examples:
///   airlock claude
///   airlock --no-net -- codex exec "fix the tests"
///   airlock --dry-run gemini
///   airlock --review
#[derive(Debug, Parser)]
#[command(name = "airlock", version, verbatim_doc_comment)]
pub struct Cli {
    /// Print the resolved sandbox policy and exit without running anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Review (apply, diff or discard) the workspace a previous session kept, then exit.
    #[arg(long, conflicts_with_all = ["command", "dry_run", "direct", "discard_pending"])]
    pub review: bool,

    /// Let the command modify the project directly instead of a staging copy.
    #[arg(long)]
    pub direct: bool,

    /// How to build the staging workspace: `auto` (overlay on Linux when possible, else copy),
    /// `copy`, or `overlay`.
    #[arg(long, value_enum, value_name = "MODE", conflicts_with = "direct")]
    pub workspace: Option<WorkspaceMode>,

    /// What to do with the staging copy's changes when the command exits.
    #[arg(long, value_enum, default_value_t = OnExit::Prompt, value_name = "ACTION")]
    pub on_exit: OnExit,

    /// Delete a staging workspace left behind by a previous session before starting.
    #[arg(long)]
    pub discard_pending: bool,

    /// Allow an extra outbound domain through the proxy (repeatable; `*.example.com` allowed).
    #[arg(long = "allow-domain", value_name = "DOMAIN")]
    pub allow_domains: Vec<String>,

    /// Block all network access for the sandboxed command (same as `--net none`).
    #[arg(long, conflicts_with = "net")]
    pub no_net: bool,

    /// Network mode: `proxied` (only allow-listed domains; default), `none`, or `unrestricted`.
    #[arg(long, value_enum, value_name = "MODE")]
    pub net: Option<NetMode>,

    /// Write a starter `.airlock.toml` for this project, trust it, and exit.
    #[arg(long, conflicts_with_all = ["command", "dry_run"])]
    pub init: bool,

    /// If the host cannot enforce the sandbox, run the command UNSANDBOXED instead of aborting.
    #[arg(long)]
    pub unsafe_fallback: bool,

    /// Grant extra read-only access to PATH (repeatable).
    #[arg(long = "allow-read", value_name = "PATH")]
    pub allow_read: Vec<PathBuf>,

    /// Grant extra read-write access to PATH (repeatable).
    #[arg(long = "allow-write", value_name = "PATH")]
    pub allow_write: Vec<PathBuf>,

    /// Project directory to sandbox around (default: current directory).
    #[arg(long, value_name = "DIR")]
    pub project_dir: Option<PathBuf>,

    /// Skip the project's `.airlock.toml` instead of asking whether to trust it.
    #[arg(long)]
    pub ignore_local_config: bool,

    /// Print more detail about the resolved policy before running.
    #[arg(short, long)]
    pub verbose: bool,

    /// The command to run, followed by its arguments.
    #[arg(
        value_name = "COMMAND",
        required_unless_present_any = ["init", "review"],
        trailing_var_arg = true,
        num_args = 1..
    )]
    pub command: Vec<OsString>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("airlock").chain(args.iter().copied()))
    }

    #[test]
    fn agent_flags_after_command_belong_to_the_agent() {
        let cli = parse(&["--no-net", "claude", "--resume", "-v"]).unwrap();
        assert!(cli.no_net);
        assert!(!cli.verbose);
        assert_eq!(cli.command, ["claude", "--resume", "-v"]);
    }

    #[test]
    fn double_dash_separator_is_accepted() {
        let cli = parse(&["--allow-domain", "example.com", "--", "codex", "exec", "x"]).unwrap();
        assert_eq!(cli.allow_domains, ["example.com"]);
        assert_eq!(cli.command, ["codex", "exec", "x"]);
    }

    #[test]
    fn command_is_required_unless_init() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["--init"]).unwrap().init);
        assert!(parse(&["--init", "claude"]).is_err());
    }

    #[test]
    fn review_needs_no_command_and_takes_on_exit() {
        let cli = parse(&["--review", "--on-exit", "apply"]).unwrap();
        assert!(cli.review);
        assert_eq!(cli.on_exit, OnExit::Apply);
        assert!(parse(&["--review", "claude"]).is_err());
        assert!(parse(&["--workspace", "overlay", "--direct", "claude"]).is_err());
        assert_eq!(
            parse(&["--workspace", "copy", "claude"]).unwrap().workspace,
            Some(WorkspaceMode::Copy)
        );
    }

    #[test]
    fn workspace_flags() {
        let cli = parse(&["claude"]).unwrap();
        assert!(!cli.direct);
        assert_eq!(cli.on_exit, OnExit::Prompt);
        let cli = parse(&["--on-exit", "apply", "--discard-pending", "claude"]).unwrap();
        assert_eq!(cli.on_exit, OnExit::Apply);
        assert!(cli.discard_pending);
        assert!(parse(&["--on-exit", "maybe", "claude"]).is_err());
    }

    #[test]
    fn misspelled_airlock_flag_is_an_error_not_a_command() {
        assert!(parse(&["--dryrun", "claude"]).is_err());
    }
}
