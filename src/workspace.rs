//! Transactional workspace.
//!
//! The agent never touches the real project. Airlock copies it into a staging directory
//! (copy-on-write where the filesystem supports it: `std::fs::copy` uses `fclonefileat` on APFS
//! and `copy_file_range`, which reflinks on btrfs/XFS), leaving out every denied file, and
//! sandboxes the agent there. Afterwards the staging tree is compared with a baseline recorded
//! at copy time, and the user applies or discards the changes.
//!
//! Safety properties:
//! - Denied files are never copied in, and changes to denied or protected paths are never
//!   applied back; they are reported as blocked.
//! - Apply never writes through a symlink inside the real project, and skips any file the user
//!   changed while the session ran (conflict) instead of overwriting it.
//! - Every overwritten or deleted file is backed up first; if apply fails midway, everything it
//!   already did is rolled back.
//! - Top-level passthrough dirs (`node_modules`, `target`, …) are symlinked, not copied: writes
//!   to them are immediate and *not* transactional.
//!
//! The workspace lives at a stable per-project path, so agents that key their memory by
//! working directory keep it across sessions. Its existence doubles as a session lock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use similar::{ChangeTag, TextDiff};
use thiserror::Error;

use crate::config::{fnv1a, glob_match};

/// Top-level directories linked (not copied) into the staging workspace by default.
pub const DEFAULT_PASSTHROUGH: &[&str] = &["node_modules", "target", ".venv", "venv"];

/// Files larger than this are not diffed line by line.
const MAX_DIFF_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error(
        "a staging workspace from a previous session still exists at {0}; salvage anything you \
         need from it, then re-run with --discard-pending to delete it"
    )]
    Pending(PathBuf),
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
    #[error("apply failed and every change was rolled back: {0}")]
    RolledBack(String),
    #[error("apply failed and the rollback was incomplete ({0}); backups are kept in {1}")]
    RollbackFailed(String, PathBuf),
}

fn io_err(context: impl Into<String>) -> impl FnOnce(io::Error) -> WorkspaceError {
    let context = context.into();
    move |source| WorkspaceError::Io { context, source }
}

/// What may and may not cross between the real project and the staging copy.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// Absolute paths never copied in nor applied back.
    pub deny: Vec<PathBuf>,
    /// File-name globs never copied in nor applied back (any path component).
    pub deny_patterns: Vec<String>,
    /// Absolute paths copied in but never applied back.
    pub protect: Vec<PathBuf>,
    /// Top-level directory names linked instead of copied.
    pub passthrough: Vec<String>,
}

impl Rules {
    fn denied(&self, real: &Path, rel: &Path) -> bool {
        self.deny.iter().any(|d| real.starts_with(d))
            || rel.iter().any(|c| {
                let name = c.to_string_lossy();
                self.deny_patterns.iter().any(|p| glob_match(p, &name))
            })
    }

    fn protected(&self, real: &Path) -> bool {
        self.protect.iter().any(|q| real.starts_with(q))
    }

    fn is_passthrough(&self, rel: &Path) -> bool {
        rel.components().count() == 1
            && rel
                .to_str()
                .is_some_and(|name| self.passthrough.iter().any(|p| p == name))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

fn kind_of(ft: fs::FileType) -> Option<EntryKind> {
    if ft.is_symlink() {
        Some(EntryKind::Symlink)
    } else if ft.is_dir() {
        Some(EntryKind::Dir)
    } else if ft.is_file() {
        Some(EntryKind::File)
    } else {
        None
    }
}

/// Cheap identity of a file's state: if any of these differ, the file may have changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    mtime: Option<SystemTime>,
    mode: u32,
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Stamp {
        Stamp {
            len: meta.len(),
            mtime: meta.modified().ok(),
            mode: mode_of(meta),
        }
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(meta: &fs::Metadata) -> u32 {
    u32::from(meta.permissions().readonly())
}

#[cfg(unix)]
fn make_symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(not(unix))]
fn make_symlink(_target: &Path, _link: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symlinks are only supported on Unix",
    ))
}

#[derive(Debug, Clone)]
struct Entry {
    kind: EntryKind,
    /// State of the real file when the session started (conflict detection).
    real: Stamp,
    /// State of the staged copy right after copying (change detection).
    staged: Stamp,
    link: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Created,
    Modified,
    Deleted,
}

/// Why a change will never be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    Denied,
    Protected,
    TypeChange,
    InsideBlockedDir,
}

impl Blocked {
    pub fn describe(self) -> &'static str {
        match self {
            Blocked::Denied => "denied path",
            Blocked::Protected => "protected path",
            Blocked::TypeChange => "file type changed (apply by hand if intended)",
            Blocked::InsideBlockedDir => "inside a blocked directory",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Path relative to the project root.
    pub rel: PathBuf,
    pub kind: ChangeKind,
    pub entry: EntryKind,
    /// A new passthrough-named directory, applied as one unit and not itemized.
    pub bulk: bool,
    pub blocked: Option<Blocked>,
}

impl Change {
    fn new(rel: PathBuf, kind: ChangeKind, entry: EntryKind) -> Change {
        Change {
            rel,
            kind,
            entry,
            bulk: false,
            blocked: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct ApplyReport {
    pub applied: usize,
    /// Changes not applied, with the reason. Includes blocked changes and conflicts.
    pub skipped: Vec<(PathBuf, String)>,
    /// Number of skips caused by conflicts or unsafe paths (not by policy blocks).
    pub conflicts: usize,
}

/// Undo log entry for a partially applied change set.
enum Undo {
    Restore { real: PathBuf, backup: PathBuf },
    Remove(PathBuf),
    RemoveDir(PathBuf),
    RemoveTree(PathBuf),
    RecreateDir(PathBuf),
}

#[derive(Debug)]
pub struct Workspace {
    /// Per-project directory holding the staging copy and apply backups.
    pub root: PathBuf,
    /// The copy the agent works in.
    pub staging: PathBuf,
    /// The real project.
    pub project: PathBuf,
    rules: Rules,
    baseline: BTreeMap<PathBuf, Entry>,
    /// Project-relative paths left out because they are denied.
    pub excluded: Vec<PathBuf>,
    /// Real directories linked into the staging copy (writable, not transactional).
    pub passthrough: Vec<PathBuf>,
    /// Entries not copied: unreadable files, sockets, FIFOs, devices.
    pub skipped: Vec<PathBuf>,
    pub files_copied: u64,
    pub bytes_copied: u64,
}

/// Stable per-project workspace location under the cache dir.
pub fn root_for(cache_dir: &Path, project: &Path) -> PathBuf {
    cache_dir.join("workspaces").join(format!(
        "{:016x}",
        fnv1a(project.as_os_str().as_encoded_bytes())
    ))
}

impl Workspace {
    /// Create the staging copy of `project`. Fails with [`WorkspaceError::Pending`] if a previous
    /// session left its workspace behind, unless `discard_pending` is set.
    pub fn create(
        project: &Path,
        cache_dir: &Path,
        rules: Rules,
        discard_pending: bool,
    ) -> Result<Workspace, WorkspaceError> {
        let root = root_for(cache_dir, project);
        if fs::symlink_metadata(&root).is_ok() {
            if !discard_pending {
                return Err(WorkspaceError::Pending(root));
            }
            remove_tree(&root)?;
        }
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)
                .map_err(io_err(format!("cannot create {}", parent.display())))?;
        }
        // create_dir (not _all) is the session lock: it fails if another session got here first.
        match fs::create_dir(&root) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(WorkspaceError::Pending(root))
            }
            Err(e) => return Err(io_err(format!("cannot create {}", root.display()))(e)),
        }
        set_private(&root);
        // Seatbelt matches canonical paths; a symlinked $HOME or cache dir must not break it.
        let root = match fs::canonicalize(&root) {
            Ok(canon) => canon,
            Err(e) => {
                let _ = fs::remove_dir(&root);
                return Err(io_err(format!("cannot resolve {}", root.display()))(e));
            }
        };
        let name = project
            .file_name()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("project"));
        let staging = root.join(name);
        let mut ws = Workspace {
            root,
            staging,
            project: project.to_path_buf(),
            rules,
            baseline: BTreeMap::new(),
            excluded: Vec::new(),
            passthrough: Vec::new(),
            skipped: Vec::new(),
            files_copied: 0,
            bytes_copied: 0,
        };
        if let Err(e) = fs::create_dir(&ws.staging)
            .map_err(io_err(format!("cannot create {}", ws.staging.display())))
            .and_then(|()| ws.populate())
        {
            let _ = remove_tree(&ws.root);
            return Err(e);
        }
        Ok(ws)
    }

    fn populate(&mut self) -> Result<(), WorkspaceError> {
        let mut stack = vec![PathBuf::new()];
        while let Some(rel_dir) = stack.pop() {
            let src_dir = self.project.join(&rel_dir);
            let entries = match fs::read_dir(&src_dir) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.skipped.push(rel_dir);
                    continue;
                }
                Err(e) => return Err(io_err(format!("cannot list {}", src_dir.display()))(e)),
            };
            for entry in entries {
                let entry = entry.map_err(io_err(format!("cannot list {}", src_dir.display())))?;
                let rel = rel_dir.join(entry.file_name());
                let src = self.project.join(&rel);
                let dst = self.staging.join(&rel);
                let meta = fs::symlink_metadata(&src)
                    .map_err(io_err(format!("cannot stat {}", src.display())))?;

                if cfg!(unix) && self.rules.is_passthrough(&rel) && meta.is_dir() {
                    make_symlink(&src, &dst)
                        .map_err(io_err(format!("cannot link {}", dst.display())))?;
                    self.passthrough.push(src);
                    continue;
                }
                if self.rules.denied(&src, &rel) {
                    self.excluded.push(rel);
                    continue;
                }
                let Some(kind) = kind_of(meta.file_type()) else {
                    self.skipped.push(rel);
                    continue;
                };
                let link = match kind {
                    EntryKind::Dir => {
                        fs::create_dir(&dst)
                            .map_err(io_err(format!("cannot create {}", dst.display())))?;
                        stack.push(rel.clone());
                        None
                    }
                    EntryKind::File => match fs::copy(&src, &dst) {
                        Ok(n) => {
                            self.files_copied += 1;
                            self.bytes_copied += n;
                            None
                        }
                        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                            self.skipped.push(rel);
                            continue;
                        }
                        Err(e) => return Err(io_err(format!("cannot copy {}", src.display()))(e)),
                    },
                    EntryKind::Symlink => {
                        let target = fs::read_link(&src)
                            .map_err(io_err(format!("cannot read link {}", src.display())))?;
                        match make_symlink(&target, &dst) {
                            Ok(()) => Some(target),
                            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                                self.skipped.push(rel);
                                continue;
                            }
                            Err(e) => {
                                return Err(io_err(format!("cannot link {}", dst.display()))(e))
                            }
                        }
                    }
                };
                let staged = fs::symlink_metadata(&dst)
                    .map_err(io_err(format!("cannot stat {}", dst.display())))?;
                self.baseline.insert(
                    rel,
                    Entry {
                        kind,
                        real: Stamp::of(&meta),
                        staged: Stamp::of(&staged),
                        link,
                    },
                );
            }
        }
        self.excluded.sort();
        Ok(())
    }

    /// Compare the staging copy with the baseline.
    pub fn changes(&self) -> Result<Vec<Change>, WorkspaceError> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut stack = vec![PathBuf::new()];
        while let Some(rel_dir) = stack.pop() {
            let dir = self.staging.join(&rel_dir);
            let entries =
                fs::read_dir(&dir).map_err(io_err(format!("cannot list {}", dir.display())))?;
            for entry in entries {
                let entry = entry.map_err(io_err(format!("cannot list {}", dir.display())))?;
                let rel = rel_dir.join(entry.file_name());
                let path = self.staging.join(&rel);
                let meta = fs::symlink_metadata(&path)
                    .map_err(io_err(format!("cannot stat {}", path.display())))?;

                if self.rules.is_passthrough(&rel) && !self.baseline.contains_key(&rel) {
                    let real = self.project.join(&rel);
                    let untouched_link = meta.file_type().is_symlink()
                        && self.passthrough.contains(&real)
                        && fs::read_link(&path).ok().as_deref() == Some(real.as_path());
                    if untouched_link {
                        continue;
                    }
                    if meta.is_dir() {
                        let mut c = Change::new(rel, ChangeKind::Created, EntryKind::Dir);
                        c.bulk = true;
                        out.push(c);
                        continue;
                    }
                }

                // Sockets/FIFOs created by the agent are never applied.
                let Some(kind) = kind_of(meta.file_type()) else {
                    continue;
                };
                seen.insert(rel.clone());
                match self.baseline.get(&rel) {
                    None => {
                        if kind == EntryKind::Dir {
                            stack.push(rel.clone());
                        }
                        out.push(Change::new(rel, ChangeKind::Created, kind));
                    }
                    Some(base) if base.kind != kind => {
                        let mut c = Change::new(rel, ChangeKind::Modified, kind);
                        c.blocked = Some(Blocked::TypeChange);
                        out.push(c);
                    }
                    Some(base) => match kind {
                        EntryKind::Dir => stack.push(rel),
                        EntryKind::File => {
                            if self.file_changed(&rel, base, &meta)? {
                                out.push(Change::new(rel, ChangeKind::Modified, kind));
                            }
                        }
                        EntryKind::Symlink => {
                            if fs::read_link(&path).ok() != base.link {
                                out.push(Change::new(rel, ChangeKind::Modified, kind));
                            }
                        }
                    },
                }
            }
        }
        for (rel, base) in &self.baseline {
            if !seen.contains(rel) {
                out.push(Change::new(rel.clone(), ChangeKind::Deleted, base.kind));
            }
        }
        out.sort_by(|a, b| a.rel.cmp(&b.rel));
        self.annotate(&mut out);
        Ok(out)
    }

    fn file_changed(
        &self,
        rel: &Path,
        base: &Entry,
        meta: &fs::Metadata,
    ) -> Result<bool, WorkspaceError> {
        let now = Stamp::of(meta);
        if now == base.staged {
            return Ok(false);
        }
        if now.mode != base.real.mode {
            return Ok(true);
        }
        let staged = self.staging.join(rel);
        let real = self.project.join(rel);
        same_content(&staged, &real)
            .map(|same| !same)
            .map_err(io_err(format!("cannot compare {}", staged.display())))
    }

    /// Mark changes that must never be applied. `changes` is sorted, so parents precede children.
    fn annotate(&self, changes: &mut [Change]) {
        let mut blocked: Vec<PathBuf> = Vec::new();
        for c in changes.iter_mut() {
            let real = self.project.join(&c.rel);
            if c.blocked.is_none() {
                c.blocked = if blocked.iter().any(|b| c.rel.starts_with(b)) {
                    Some(Blocked::InsideBlockedDir)
                } else if self.rules.denied(&real, &c.rel) {
                    Some(Blocked::Denied)
                } else if self.rules.protected(&real) {
                    Some(Blocked::Protected)
                } else {
                    None
                };
            }
            if c.blocked.is_some() {
                blocked.push(c.rel.clone());
            }
        }
    }

    /// Apply every non-blocked change to the real project. Conflicting changes are skipped and
    /// reported; an I/O failure rolls back everything applied so far.
    pub fn apply(&self, changes: &[Change]) -> Result<ApplyReport, WorkspaceError> {
        let mut report = ApplyReport::default();
        let mut skipped_dirs: Vec<PathBuf> = Vec::new();
        let mut plan: Vec<&Change> = Vec::new();
        for c in changes {
            if let Some(b) = c.blocked {
                report.skipped.push((c.rel.clone(), b.describe().into()));
                continue;
            }
            if skipped_dirs.iter().any(|d| c.rel.starts_with(d)) {
                report
                    .skipped
                    .push((c.rel.clone(), "its parent directory was skipped".into()));
                report.conflicts += 1;
                continue;
            }
            if let Err(reason) = self.check(c) {
                report.skipped.push((c.rel.clone(), reason));
                report.conflicts += 1;
                skipped_dirs.push(c.rel.clone());
                continue;
            }
            plan.push(c);
        }

        // Directories first (parents before children), then files, then deletions with
        // directories last (children before parents).
        let rank = |c: &Change| match (c.kind, c.entry) {
            (ChangeKind::Created, EntryKind::Dir) => 0,
            (ChangeKind::Deleted, EntryKind::Dir) => 3,
            (ChangeKind::Deleted, _) => 2,
            _ => 1,
        };
        plan.sort_by(|a, b| {
            rank(a).cmp(&rank(b)).then_with(|| {
                if rank(a) == 3 {
                    b.rel.cmp(&a.rel)
                } else {
                    a.rel.cmp(&b.rel)
                }
            })
        });

        let backups = self.root.join("backup");
        let mut journal = Vec::new();
        for c in plan {
            if let Err(e) = self.apply_one(c, &backups, &mut journal) {
                let msg = format!("{}: {e}", c.rel.display());
                return Err(match rollback(journal) {
                    Ok(()) => WorkspaceError::RolledBack(msg),
                    Err(r) => WorkspaceError::RollbackFailed(format!("{msg}; {r}"), backups),
                });
            }
            report.applied += 1;
        }
        Ok(report)
    }

    /// Reason a change cannot be applied safely right now, if any.
    fn check(&self, c: &Change) -> Result<(), String> {
        let real = self.project.join(&c.rel);
        let mut cur = self.project.clone();
        if let Some(parent) = c.rel.parent() {
            for comp in parent.components() {
                cur.push(comp);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_symlink() => {
                        return Err(format!(
                            "{} is a symlink in the project; refusing to write through it",
                            cur.display()
                        ))
                    }
                    Ok(m) if !m.is_dir() => {
                        return Err(format!("{} is not a directory", cur.display()))
                    }
                    _ => {}
                }
            }
        }
        match c.kind {
            ChangeKind::Created => match fs::symlink_metadata(&real) {
                Ok(_) => Err("something with this name now exists in the project".into()),
                Err(_) => Ok(()),
            },
            ChangeKind::Modified | ChangeKind::Deleted => {
                let base = self
                    .baseline
                    .get(&c.rel)
                    .ok_or_else(|| "no baseline entry".to_string())?;
                let meta = fs::symlink_metadata(&real).map_err(|_| {
                    "it was removed from the project during the session".to_string()
                })?;
                if base.kind != EntryKind::Dir && Stamp::of(&meta) != base.real {
                    return Err("it was changed in the project during the session".into());
                }
                Ok(())
            }
        }
    }

    fn apply_one(&self, c: &Change, backups: &Path, journal: &mut Vec<Undo>) -> io::Result<()> {
        let real = self.project.join(&c.rel);
        let staged = self.staging.join(&c.rel);
        match (c.kind, c.entry) {
            (ChangeKind::Created, EntryKind::Dir) if c.bulk => {
                copy_tree(&staged, &real)?;
                journal.push(Undo::RemoveTree(real));
            }
            (ChangeKind::Created, EntryKind::Dir) => {
                fs::create_dir(&real)?;
                journal.push(Undo::RemoveDir(real));
            }
            (ChangeKind::Modified, EntryKind::Dir) => {}
            (kind @ (ChangeKind::Created | ChangeKind::Modified), entry) => {
                if kind == ChangeKind::Modified {
                    let backup = backup(&real, backups, &c.rel)?;
                    journal.push(Undo::Restore {
                        real: real.clone(),
                        backup,
                    });
                }
                let tmp = temp_sibling(&real);
                let staged_copy = if entry == EntryKind::Symlink {
                    fs::read_link(&staged).and_then(|t| make_symlink(&t, &tmp))
                } else {
                    fs::copy(&staged, &tmp).map(|_| ())
                };
                if let Err(e) = staged_copy.and_then(|()| fs::rename(&tmp, &real)) {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                if kind == ChangeKind::Created {
                    journal.push(Undo::Remove(real));
                }
            }
            (ChangeKind::Deleted, EntryKind::Dir) => {
                fs::remove_dir(&real)?;
                journal.push(Undo::RecreateDir(real));
            }
            (ChangeKind::Deleted, _) => {
                let backup = backup(&real, backups, &c.rel)?;
                fs::remove_file(&real)?;
                journal.push(Undo::Restore { real, backup });
            }
        }
        Ok(())
    }

    /// Unified diff (or a one-line description) of a single change.
    pub fn diff(&self, c: &Change) -> String {
        let rel = c.rel.display();
        let real = self.project.join(&c.rel);
        let staged = self.staging.join(&c.rel);
        let verb = match c.kind {
            ChangeKind::Created => "new",
            ChangeKind::Modified => "modified",
            ChangeKind::Deleted => "deleted",
        };
        match c.entry {
            EntryKind::Dir if c.bulk => format!("{verb} directory {rel}/ (contents not shown)\n"),
            EntryKind::Dir => format!("{verb} directory {rel}/\n"),
            EntryKind::Symlink => {
                let target = |p: &Path| {
                    fs::read_link(p)
                        .map(|t| t.display().to_string())
                        .unwrap_or_else(|_| "-".into())
                };
                let old = if c.kind == ChangeKind::Created {
                    "-".into()
                } else {
                    target(&real)
                };
                let new = if c.kind == ChangeKind::Deleted {
                    "-".into()
                } else {
                    target(&staged)
                };
                format!("{verb} symlink {rel}: {old} -> {new}\n")
            }
            EntryKind::File => {
                let old = (c.kind != ChangeKind::Created).then_some(real.as_path());
                let new = (c.kind != ChangeKind::Deleted).then_some(staged.as_path());
                let (old_text, new_text) = match (read_text(old), read_text(new)) {
                    (Ok(o), Ok(n)) => (o, n),
                    (Err(why), _) | (_, Err(why)) => return format!("{verb} file {rel} ({why})\n"),
                };
                let mut out = String::new();
                if let (Some(o), Some(n)) = (old, new) {
                    let mode = |p: &Path| fs::metadata(p).map(|m| mode_of(&m)).ok();
                    if let (Some(a), Some(b)) = (mode(o), mode(n)) {
                        if a != b {
                            let _ = writeln!(out, "mode {rel}: {a:o} -> {b:o}");
                        }
                    }
                }
                let diff = TextDiff::from_lines(&old_text, &new_text);
                let _ = write!(
                    out,
                    "{}",
                    diff.unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{rel}"), &format!("b/{rel}"))
                );
                out
            }
        }
    }

    /// `(insertions, deletions)` for a text file change.
    pub fn line_stats(&self, c: &Change) -> Option<(usize, usize)> {
        if c.entry != EntryKind::File {
            return None;
        }
        let old = (c.kind != ChangeKind::Created).then(|| self.project.join(&c.rel));
        let new = (c.kind != ChangeKind::Deleted).then(|| self.staging.join(&c.rel));
        let old_text = read_text(old.as_deref()).ok()?;
        let new_text = read_text(new.as_deref()).ok()?;
        let diff = TextDiff::from_lines(&old_text, &new_text);
        Some(
            diff.iter_all_changes()
                .fold((0, 0), |(ins, del), ch| match ch.tag() {
                    ChangeTag::Insert => (ins + 1, del),
                    ChangeTag::Delete => (ins, del + 1),
                    ChangeTag::Equal => (ins, del),
                }),
        )
    }

    /// Delete the workspace (staging copy and backups).
    pub fn remove(self) -> Result<(), WorkspaceError> {
        remove_tree(&self.root)
    }
}

/// Text of a file for diffing; `None` means "absent" (empty).
fn read_text(path: Option<&Path>) -> Result<String, &'static str> {
    let Some(path) = path else {
        return Ok(String::new());
    };
    let meta = fs::metadata(path).map_err(|_| "unreadable")?;
    if meta.len() > MAX_DIFF_BYTES {
        return Err("too large to diff");
    }
    let bytes = fs::read(path).map_err(|_| "unreadable")?;
    if bytes.contains(&0) {
        return Err("binary");
    }
    String::from_utf8(bytes).map_err(|_| "binary")
}

fn same_content(a: &Path, b: &Path) -> io::Result<bool> {
    let (ma, mb) = match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => (ma, mb),
        _ => return Ok(false),
    };
    if ma.len() != mb.len() {
        return Ok(false);
    }
    let (mut fa, mut fb) = (fs::File::open(a)?, fs::File::open(b)?);
    let (mut ba, mut bb) = (vec![0u8; 64 * 1024], vec![0u8; 64 * 1024]);
    loop {
        let n = fa.read(&mut ba)?;
        if n == 0 {
            return Ok(true);
        }
        let chunk_b = bb.get_mut(..n).ok_or_else(|| io::Error::other("buffer"))?;
        fb.read_exact(chunk_b)?;
        if ba.get(..n) != Some(&*chunk_b) {
            return Ok(false);
        }
    }
}

fn temp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.airlock-{}", std::process::id()))
}

fn backup(real: &Path, backups: &Path, rel: &Path) -> io::Result<PathBuf> {
    let dst = backups.join(rel);
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let meta = fs::symlink_metadata(real)?;
    if meta.file_type().is_symlink() {
        make_symlink(&fs::read_link(real)?, &dst)?;
    } else {
        fs::copy(real, &dst)?;
    }
    Ok(dst)
}

fn rollback(journal: Vec<Undo>) -> Result<(), String> {
    let mut failures = Vec::new();
    for undo in journal.into_iter().rev() {
        let result = match &undo {
            Undo::Restore { real, backup } => restore(real, backup),
            Undo::Remove(p) => fs::remove_file(p),
            Undo::RemoveDir(p) => fs::remove_dir(p),
            Undo::RemoveTree(p) => fs::remove_dir_all(p),
            Undo::RecreateDir(p) => fs::create_dir(p),
        };
        if let Err(e) = result {
            let path = match &undo {
                Undo::Restore { real, .. } => real,
                Undo::Remove(p)
                | Undo::RemoveDir(p)
                | Undo::RemoveTree(p)
                | Undo::RecreateDir(p) => p,
            };
            failures.push(format!("{}: {e}", path.display()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("could not undo {}", failures.join(", ")))
    }
}

fn restore(real: &Path, backup: &Path) -> io::Result<()> {
    match fs::symlink_metadata(real) {
        Ok(_) => fs::remove_file(real)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if fs::symlink_metadata(backup)?.file_type().is_symlink() {
        make_symlink(&fs::read_link(backup)?, real)
    } else {
        fs::copy(backup, real).map(|_| ())
    }
}

/// Recursively copy `src` to `dst` (which must not exist), preserving symlinks.
fn copy_tree(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir(dst)?;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel_dir) = stack.pop() {
        for entry in fs::read_dir(src.join(&rel_dir))? {
            let rel = rel_dir.join(entry?.file_name());
            let (from, to) = (src.join(&rel), dst.join(&rel));
            let ft = fs::symlink_metadata(&from)?.file_type();
            match kind_of(ft) {
                Some(EntryKind::Dir) => {
                    fs::create_dir(&to)?;
                    stack.push(rel);
                }
                Some(EntryKind::File) => {
                    fs::copy(&from, &to)?;
                }
                Some(EntryKind::Symlink) => make_symlink(&fs::read_link(&from)?, &to)?,
                None => {}
            }
        }
    }
    Ok(())
}

/// `remove_dir_all` that also copes with read-only directories (e.g. the Go module cache).
fn remove_tree(path: &Path) -> Result<(), WorkspaceError> {
    match fs::remove_dir_all(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {}
    }
    make_dirs_writable(path);
    fs::remove_dir_all(path).map_err(io_err(format!("cannot remove {}", path.display())))
}

#[cfg(unix)]
fn make_dirs_writable(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    stack.push(entry.path());
                }
            }
        }
    }
}

#[cfg(not(unix))]
fn make_dirs_writable(_root: &Path) {}

#[cfg(unix)]
fn set_private(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_private(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fx {
        _root: tempfile::TempDir,
        project: PathBuf,
        cache: PathBuf,
    }

    fn fixture() -> Fx {
        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap();
        let project = base.join("proj");
        let cache = base.join("cache");
        for d in ["src", "sub", ".git/hooks", "node_modules/pkg", "old"] {
            fs::create_dir_all(project.join(d)).unwrap();
        }
        for (f, body) in [
            ("README.md", "line 1\nline 2\n"),
            (".env", "SECRET"),
            ("sub/.env.local", "SECRET"),
            ("src/lib.rs", "pub fn f() {}\n"),
            ("src/keep.rs", "unchanged\n"),
            (".git/config", "[core]\n"),
            ("node_modules/pkg/index.js", "x"),
            ("old/gone.txt", "bye"),
        ] {
            fs::write(project.join(f), body).unwrap();
        }
        Fx {
            _root: root,
            project,
            cache,
        }
    }

    fn rules(fx: &Fx) -> Rules {
        Rules {
            deny: vec![],
            deny_patterns: vec![".env".into(), ".env.*".into()],
            protect: vec![
                fx.project.join(".git/hooks"),
                fx.project.join(".git/config"),
                fx.project.join(".airlock.toml"),
            ],
            passthrough: DEFAULT_PASSTHROUGH.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn create(fx: &Fx) -> Workspace {
        Workspace::create(&fx.project, &fx.cache, rules(fx), false).unwrap()
    }

    fn find<'a>(changes: &'a [Change], rel: &str) -> Option<&'a Change> {
        changes.iter().find(|c| c.rel == Path::new(rel))
    }

    #[test]
    fn staging_excludes_denied_files() {
        let fx = fixture();
        let ws = create(&fx);
        assert!(ws.staging.join("README.md").is_file());
        assert!(ws.staging.join("src/lib.rs").is_file());
        assert!(!ws.staging.join(".env").exists());
        assert!(!ws.staging.join("sub/.env.local").exists());
        assert!(ws.excluded.contains(&PathBuf::from(".env")));
        assert!(ws.excluded.contains(&PathBuf::from("sub/.env.local")));
        assert!(!ws.staging.starts_with(&fx.project));
    }

    #[test]
    fn untouched_staging_has_no_changes() {
        let fx = fixture();
        let ws = create(&fx);
        assert_eq!(ws.changes().unwrap(), vec![]);
    }

    #[test]
    fn detects_created_modified_deleted() {
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join("NEW.md"), "hello\n").unwrap();
        fs::write(ws.staging.join("README.md"), "line 1\nline two\n").unwrap();
        fs::remove_file(ws.staging.join("src/lib.rs")).unwrap();
        fs::remove_file(ws.staging.join("old/gone.txt")).unwrap();
        fs::remove_dir(ws.staging.join("old")).unwrap();
        fs::create_dir_all(ws.staging.join("d/e")).unwrap();
        fs::write(ws.staging.join("d/e/f.txt"), "f\n").unwrap();

        let ch = ws.changes().unwrap();
        let kind = |rel| find(&ch, rel).map(|c| c.kind);
        assert_eq!(kind("NEW.md"), Some(ChangeKind::Created));
        assert_eq!(kind("README.md"), Some(ChangeKind::Modified));
        assert_eq!(kind("src/lib.rs"), Some(ChangeKind::Deleted));
        assert_eq!(kind("old"), Some(ChangeKind::Deleted));
        assert_eq!(kind("d/e/f.txt"), Some(ChangeKind::Created));
        assert_eq!(kind("src/keep.rs"), None);
        assert!(ch.iter().all(|c| c.blocked.is_none()));
        assert_eq!(ws.line_stats(find(&ch, "README.md").unwrap()), Some((1, 1)));
        assert!(ws
            .diff(find(&ch, "README.md").unwrap())
            .contains("+line two"));
    }

    #[test]
    fn rewriting_identical_content_is_not_a_change() {
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join("src/keep.rs"), "unchanged\n").unwrap();
        assert_eq!(ws.changes().unwrap(), vec![]);
    }

    #[test]
    fn denied_and_protected_changes_are_blocked() {
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join(".env"), "AGENT=1").unwrap();
        fs::write(ws.staging.join(".git/hooks/pre-commit"), "evil").unwrap();
        fs::write(ws.staging.join(".git/config"), "[core]\nfsmonitor=evil\n").unwrap();
        fs::write(ws.staging.join(".airlock.toml"), "").unwrap();
        fs::write(ws.staging.join("ok.txt"), "ok").unwrap();

        let ch = ws.changes().unwrap();
        let blocked = |rel| find(&ch, rel).and_then(|c| c.blocked);
        assert_eq!(blocked(".env"), Some(Blocked::Denied));
        assert_eq!(blocked(".git/hooks/pre-commit"), Some(Blocked::Protected));
        assert_eq!(blocked(".git/config"), Some(Blocked::Protected));
        assert_eq!(blocked(".airlock.toml"), Some(Blocked::Protected));
        assert_eq!(blocked("ok.txt"), None);

        let report = ws.apply(&ch).unwrap();
        assert_eq!(report.applied, 1);
        assert_eq!(
            fs::read_to_string(fx.project.join(".env")).unwrap(),
            "SECRET"
        );
        assert!(!fx.project.join(".git/hooks/pre-commit").exists());
        assert_eq!(
            fs::read_to_string(fx.project.join(".git/config")).unwrap(),
            "[core]\n"
        );
        assert!(!fx.project.join(".airlock.toml").exists());
        assert!(fx.project.join("ok.txt").exists());
    }

    #[test]
    fn apply_brings_changes_back() {
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join("NEW.md"), "hello\n").unwrap();
        fs::write(ws.staging.join("README.md"), "rewritten\n").unwrap();
        fs::remove_file(ws.staging.join("src/lib.rs")).unwrap();
        fs::remove_file(ws.staging.join("old/gone.txt")).unwrap();
        fs::remove_dir(ws.staging.join("old")).unwrap();
        fs::create_dir_all(ws.staging.join("d/e")).unwrap();
        fs::write(ws.staging.join("d/e/f.txt"), "f\n").unwrap();

        let report = ws.apply(&ws.changes().unwrap()).unwrap();
        assert_eq!(report.conflicts, 0);
        assert_eq!(
            fs::read_to_string(fx.project.join("NEW.md")).unwrap(),
            "hello\n"
        );
        assert_eq!(
            fs::read_to_string(fx.project.join("README.md")).unwrap(),
            "rewritten\n"
        );
        assert!(!fx.project.join("src/lib.rs").exists());
        assert!(!fx.project.join("old").exists());
        assert_eq!(
            fs::read_to_string(fx.project.join("d/e/f.txt")).unwrap(),
            "f\n"
        );
        assert_eq!(
            fs::read_to_string(fx.project.join(".env")).unwrap(),
            "SECRET"
        );

        let root = ws.root.clone();
        ws.remove().unwrap();
        assert!(!root.exists());
    }

    #[test]
    fn concurrent_user_edits_are_conflicts_not_overwrites() {
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join("README.md"), "agent version\n").unwrap();
        fs::write(ws.staging.join("NEW.md"), "agent\n").unwrap();
        fs::write(ws.staging.join("ok.txt"), "ok\n").unwrap();
        // The user edits the same files in the real project meanwhile.
        fs::write(fx.project.join("README.md"), "user version, longer\n").unwrap();
        fs::write(fx.project.join("NEW.md"), "user\n").unwrap();

        let report = ws.apply(&ws.changes().unwrap()).unwrap();
        assert_eq!(report.conflicts, 2);
        assert_eq!(report.applied, 1);
        assert_eq!(
            fs::read_to_string(fx.project.join("README.md")).unwrap(),
            "user version, longer\n"
        );
        assert_eq!(
            fs::read_to_string(fx.project.join("NEW.md")).unwrap(),
            "user\n"
        );
        assert_eq!(
            fs::read_to_string(fx.project.join("ok.txt")).unwrap(),
            "ok\n"
        );
    }

    #[test]
    fn leftover_workspace_is_pending_until_discarded() {
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join("work.txt"), "unsaved").unwrap();
        let err = Workspace::create(&fx.project, &fx.cache, rules(&fx), false).unwrap_err();
        assert!(matches!(err, WorkspaceError::Pending(_)));
        let fresh = Workspace::create(&fx.project, &fx.cache, rules(&fx), true).unwrap();
        assert!(!fresh.staging.join("work.txt").exists());
    }

    #[test]
    fn workspace_path_is_stable_per_project() {
        let a = root_for(Path::new("/c"), Path::new("/p/one"));
        assert_eq!(a, root_for(Path::new("/c"), Path::new("/p/one")));
        assert_ne!(a, root_for(Path::new("/c"), Path::new("/p/two")));
    }

    #[cfg(unix)]
    #[test]
    fn passthrough_dirs_are_linked_and_new_ones_applied_in_bulk() {
        let fx = fixture();
        let ws = create(&fx);
        let nm = ws.staging.join("node_modules");
        assert!(fs::symlink_metadata(&nm).unwrap().file_type().is_symlink());
        assert_eq!(ws.passthrough, vec![fx.project.join("node_modules")]);
        // Writes through the link land in the real project immediately (not transactional).
        fs::write(nm.join("pkg/new.js"), "y").unwrap();
        assert!(fx.project.join("node_modules/pkg/new.js").exists());

        fs::create_dir_all(ws.staging.join("target/debug")).unwrap();
        fs::write(ws.staging.join("target/debug/app"), "bin").unwrap();
        let ch = ws.changes().unwrap();
        assert_eq!(ch.len(), 1, "{ch:?}");
        assert!(ch[0].bulk && ch[0].rel == Path::new("target"));
        ws.apply(&ch).unwrap();
        assert!(fx.project.join("target/debug/app").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn never_writes_through_a_project_symlink() {
        let fx = fixture();
        let outside = fx.cache.parent().unwrap().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let ws = create(&fx);
        fs::create_dir(ws.staging.join("docs")).unwrap();
        fs::write(ws.staging.join("docs/x.md"), "x").unwrap();
        // Between session start and apply, the real `docs` becomes a symlink out of the project.
        std::os::unix::fs::symlink(&outside, fx.project.join("docs")).unwrap();
        let report = ws.apply(&ws.changes().unwrap()).unwrap();
        assert_eq!(report.applied, 0);
        assert!(!outside.join("x.md").exists());
    }

    #[cfg(unix)]
    #[test]
    fn failed_apply_rolls_everything_back() {
        use std::os::unix::fs::PermissionsExt;
        let fx = fixture();
        let ws = create(&fx);
        fs::write(ws.staging.join("README.md"), "agent\n").unwrap();
        fs::write(ws.staging.join("src/new.rs"), "new\n").unwrap();
        // Make `src` unwritable so the second write fails after README.md was applied.
        let src = fx.project.join("src");
        fs::set_permissions(&src, fs::Permissions::from_mode(0o555)).unwrap();
        if fs::write(src.join("probe"), "").is_ok() {
            // Running as root: permissions are not enforced, nothing to test.
            fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let err = ws.apply(&ws.changes().unwrap()).unwrap_err();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(err, WorkspaceError::RolledBack(_)), "{err}");
        assert_eq!(
            fs::read_to_string(fx.project.join("README.md")).unwrap(),
            "line 1\nline 2\n"
        );
        assert!(!src.join("new.rs").exists());
    }
}
