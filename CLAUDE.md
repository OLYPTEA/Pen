# Airlock — agent guide

Airlock (`airlock`) is a single-binary Rust CLI that wraps autonomous coding agents
(`claude`, `gemini`, `codex`, `opencode`, or any command) in an OS-native sandbox:

```
airlock [FLAGS] [--] <COMMAND> [ARGS...]
```

## Status

| Milestone | Scope | State |
|-----------|-------|-------|
| M1 | CLI, ecosystem detection, config merge + trust, filesystem sandbox (Landlock / Seatbelt), seccomp + rlimits, env scrubbing | implemented |
| M2a | Transactional workspace (`workspace.rs`): staging copy, diff, conflict-checked apply with rollback, `[A]pply / [D]iff / [R]ollback / [K]eep` prompt | implemented |
| M2b | Domain-filtering HTTP/CONNECT proxy (`proxy.rs`), kernel-enforced (Landlock `ConnectTcp` / Seatbelt), no UDP | implemented |
| M2c | Network audit in the post-run summary | implemented |

Network modes (`--net`): `proxied` (default: only allow-listed domains, through the embedded
proxy), `none` (`--no-net`), `unrestricted`.

## Build, check, test

```bash
cargo check                                      # host (any OS)
cargo check --target x86_64-unknown-linux-gnu    # type-check Linux backend from any host
cargo check --target aarch64-apple-darwin        # type-check macOS backend from any host
cargo test                                       # unit tests everywhere; sandbox integration tests on Linux/macOS only
cargo clippy --all-targets -- -D warnings
cargo build --release --target x86_64-unknown-linux-musl   # static Linux binary
```

The primary dev machine is **Windows**, which has no sandbox backend. On Windows, `cargo test`
runs only the platform-independent unit tests (detector, config, policy, Landlock rule
planner, Seatbelt profile generator). The enforcement tests in `tests/sandbox.rs` are
`cfg(linux|macos)` and must be run on a Linux (kernel ≥ 5.13 with Landlock enabled) or macOS
host — CI (`.github/workflows/ci.yml`) does this. Never claim the sandbox is verified from a
Windows-only run.

## Architecture

```
main.rs            entrypoint; dispatches the hidden Linux trampoline, maps errors → exit codes
cli.rs             clap derive: --dry-run, --allow-domain, --no-net, --init, --unsafe-fallback, ...
detector.rs        project ecosystem (Cargo/npm/Python/CMake/Go) + agent detection → caches, domains
config.rs          TOML schema; built-in defaults < ~/.config/airlock/config.toml < .airlock.toml < CLI;
                   trust-on-first-use for .airlock.toml
policy.rs          resolves everything into a concrete, canonicalized SandboxPolicy + child env
sandbox/mod.rs     SandboxPolicy types, SandboxBackend trait, host backend selection
sandbox/linux.rs   Landlock rule planner (pure, testable anywhere) + enforcement (cfg linux):
                   Landlock ABI v1 mandatory, best effort up to v10; seccomp filter (x32 syscalls
                   rejected on x86_64), setrlimit, self-exec trampoline
sandbox/macos.rs   Seatbelt profile generator (pure, testable anywhere) + sandbox-exec launcher (cfg macos)
ui.rs              pre-run banner, dry-run report, post-run summary and review prompt
proxy.rs           127.0.0.1 HTTP/CONNECT proxy (std::net + threads): domain + port allowlist,
                   refuses private/loopback resolutions, per-host audit for the summary
workspace.rs       staging copy (std::fs::copy = clonefile/reflink where available), baseline,
                   change detection, apply (conflicts skipped, backups, rollback), diffs
```

### Process model

- The `airlock` parent process **is never sandboxed**; it resolves policy, spawns the child,
  ignores SIGINT/SIGQUIT while waiting, and propagates the exit code. (M2 needs it alive for the
  proxy and the post-run summary.)
- **Linux:** the child is `airlock` re-executed as a trampoline (`argv[1] == "__airlock-sandbox-exec"`,
  policy passed in env var `AIRLOCK_SANDBOX_POLICY`, removed before the final exec). The trampoline is
  single-threaded, so it can allocate and report rich errors: it applies rlimits → Landlock →
  seccomp, then `execve`s the command. We deliberately avoid `pre_exec` hooks (fork-safety in a
  multi-threaded parent once tokio arrives in M2).
- **macOS:** the child is `/usr/bin/sandbox-exec -p <profile> -D P0=... <cmd>`. All paths enter the
  profile only through `-D` params, never by string interpolation (no SBPL injection).

### Landlock carve-outs (important, Linux only)

Landlock is allow-list only: a right granted on a directory applies to its entire subtree, and
there is no "deny" rule. To deny `.env` inside the project we **split** every granted directory
that has a denied/protected descendant: the directory itself gets `READ_DIR` only and each existing
child gets its own rule, recursively. Consequences:

- New entries cannot be created directly in a split directory (typically the project root, `.git/`,
  and any directory holding a `.env`). Subdirectories without protected descendants are fully writable.
- Symlinks are never granted during a split (access through them resolves to the target, which
  must be granted on its own).
- `.env`-style basename patterns are matched by walking the project tree (skipping `node_modules`,
  `target`, `.venv`, … — see `SKIP_PATTERN_WALK`).

These splits only matter in `--direct` mode. In the default transactional mode the sandboxed
project dir is the staging copy, which never contains denied files and is not split at all.

### Project root

Without `--project-dir`, the project is the nearest ancestor of the cwd containing `.git`
(directory or file), else the cwd itself. The search never returns `$HOME`, `/`, or anything
above `$HOME` (dotfiles repos). Widening beyond the cwd is announced on stderr;
`--project-dir .` restricts the project to the cwd.

### Transactional workspace (default; `--direct` disables it)

- Staging copy at a stable per-project path `~/.cache/airlock/workspaces/<fnv(project)>/<name>`
  (stable so agents keep per-directory memory). Its existence is the session lock: a leftover
  workspace blocks the next run until `--discard-pending`.
- Denied files are never copied in; changes to denied/protected paths are never applied back
  (protection is enforced at apply time, so the staging root needs no carve-outs).
- Passthrough dirs (`node_modules`, `target`, `.venv`, `venv`; `[workspace] passthrough`) are
  symlinked to the real dirs: fast, but writes to them are immediate and not reviewed.
- Apply: skips anything the user changed during the session (conflict) and never writes
  through a symlink in the real project; backs up before overwriting/deleting; any I/O failure
  rolls everything back. Conflicts keep the workspace so nothing is lost.
- `--on-exit prompt|apply|discard`; without a terminal, `prompt` keeps the workspace, and
  `airlock --review` (same `--on-exit` choices) resumes it later. State lives in
  `<workspace>/.airlock/{state.toml,baseline}`, outside the sandbox's reach.
- Layouts (`--workspace auto|copy|overlay`, `[workspace] mode`): `copy` everywhere; `overlay` on
  Linux: the trampoline enters a private user+mount namespace (uid/gid mapped to themselves),
  mounts overlayfs (`userxattr`; lower = real project, upper/work in `.airlock/`) at the
  staging path, bind-mounts passthrough dirs, then plans Landlock on the overlay. Denied files
  are hidden by whiteouts pre-created in `upper`; changes are read from `upper` (files,
  whiteouts, `user.overlay.opaque` dirs). `auto` probes overlay in a child process and falls
  back to `copy` (Ubuntu >= 23.10 restricts unprivileged userns via AppArmor). The fallback only
  costs speed, never isolation.

## Security invariants — do not break

1. **Fail-closed.** If sandbox setup fails, or the host cannot enforce the requested policy
   (no Landlock, proxied network on Landlock ABI < 4, unsupported OS), abort with a diagnostic
   and exit code 125. Only `--unsafe-fallback` may run the command unsandboxed, and it must print a
   loud warning.
2. **No panics in runtime paths.** No `.unwrap()`, `.expect()`, `panic!`, unchecked indexing, or
   `unreachable!` outside `#[cfg(test)]`. Use `Result` + `thiserror`/`anyhow`.
3. **`unsafe` and raw syscalls live only in `src/sandbox/linux.rs` and `src/sandbox/macos.rs`.**
   Every `unsafe` block carries a `// SAFETY:` comment.
4. **Deny always wins.** The built-in deny/protect lists (`config::BUILTIN_DENY`,
   `config::BUILTIN_PROTECT`, `config::BUILTIN_DENY_PATTERNS`) can be extended by config but never
   removed or overridden. An explicit allow of a denied path is dropped, not honoured.
5. **Local `.airlock.toml` is untrusted input** (it ships with cloned repos and the agent can edit
   files). It is only applied after the user trusts its exact contents (stored under
   `~/.config/airlock/trusted/`), and it is write-protected inside the sandbox.
6. **Secrets don't leak via side channels:** the child env is scrubbed (`SSH_AUTH_SOCK`, cloud
   tokens, …), Linux blocks `socket(AF_UNIX)` by default (ssh-agent, gpg-agent, D-Bus keyrings),
   `TIOCSTI`/`TIOCLINUX` are blocked (terminal keystroke injection), the child gets a private
   `TMPDIR`.
7. **Never widen the policy silently.** Anything that grants more access (local config, PATH-derived
   grants, agent state dirs) is visible in `--dry-run` output.

## Known limitations (M1)

- Proxied mode needs Landlock ABI >= 4 (Linux 6.7) to block direct TCP; on older kernels the
  user must choose `--net none` or `--net unrestricted` (fail-closed otherwise). `local_ports`
  are matched by port only, so those ports are reachable on any host.
- macOS proxied mode still allows the system DNS resolver (mDNSResponder), so DNS-based
  exfiltration is possible there. Linux blocks UDP and the resolver sockets.
- Clients that ignore `HTTPS_PROXY` fail to connect (by design) rather than bypass the filter.
- Linux: `RLIMIT_NPROC` is per-user, not per-sandbox.
- Linux: rename-over (atomic save) of files directly in a split directory fails, e.g. `~/.claude.json`.
- macOS: Seatbelt (`sandbox-exec`) is deprecated by Apple but still the only unprivileged option.
  Keychain mach services are blocked unless the agent needs them (`claude`) or config enables them —
  when allowed, anything stored in the login keychain via `/usr/bin/security` (e.g. `gh` tokens) is reachable.

## Conventions

- Rust 2021, MSRV = toolchain in use (1.95). `cargo fmt` + `cargo clippy -D warnings` clean.
- Platform-independent logic stays out of `cfg` blocks so it is unit-testable on Windows.
- Tests that touch the real sandbox go in `tests/sandbox.rs` and use a fake `$HOME` in a temp dir —
  never read or write the developer's real `~/.ssh` etc.
