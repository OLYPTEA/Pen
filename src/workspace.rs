//! Transactional workspace.
//!
//! The agent never touches the real project. It works on a staging view that never contains
//! denied files; afterwards that view is compared with a baseline recorded at session start, and
//! the user applies or discards the changes (now, or later with `airlock --review`).
//!
//! Two layouts produce the staging view:
//! - **copy**: a copy of the project (copy-on-write where the filesystem supports it:
//!   `std::fs::copy` uses `fclonefileat` on APFS and `copy_file_range`, which reflinks on
//!   btrfs/XFS). Works everywhere.
//! - **overlay** (Linux): the Linux trampoline mounts overlayfs in a private user+mount
//!   namespace, the real project as the read-only lower layer and `upper` taking every write.
//!   Nothing is copied up front; denied files are hidden by whiteouts pre-created in `upper`.
//!   Changes are read back from `upper` (files, whiteouts, opaque directories).
//!
//! Safety properties (both layouts):
//! - Denied files are never visible to the command, and changes to denied or protected paths are
//!   never applied back; they are reported as blocked.
//! - Apply never writes through a symlink inside the real project, and skips any file the user
//!   changed while the session ran (conflict) instead of overwriting it.
//! - Every overwritten or deleted file is backed up first; if apply fails midway, everything it
//!   already did is rolled back.
//! - Top-level passthrough dirs (`node_modules`, `target`, …) map to the real directories: writes
//!   to them are immediate and *not* transactional.
//!
//! On-disk layout (`root` is stable per project, so agents keyed by working directory keep their
//! memory, and its existence doubles as the session lock):
//!
//! ```text
//! root/<project-name>/     staging copy, or the overlay mount point
//! root/.airlock/state.toml workspace metadata (for --review)
//! root/.airlock/baseline   per-entry baseline (paths hex-encoded)
//! root/.airlock/upper|work overlay layers
//! root/.airlock/backup     files saved during apply
//! ```
//! None of `root/.airlock` is reachable from inside the sandbox.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use thiserror::Error;

use crate::config::{fnv1a, glob_match};
use crate::sandbox::linux::is_whiteout;

/// Top-level directories linked (not copied) into the staging workspace by default.
pub const DEFAULT_PASSTHROUGH: &[&str] = &["node_modules", "target", ".venv", "venv"];

/// Files larger than this are not diffed line by line.
const MAX_DIFF_BYTES: u64 = 2 * 1024 * 1024;

const INTERNAL_DIR: &str = ".airlock";
const STATE_FILE: &str = "state.toml";
const BASELINE_FILE: &str = "baseline";
const STATE_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error(
        "a staging workspace from a previous session still exists at {0}; review it with \
         `airlock --review`, or start over with --discard-pending"
    )]
    Pending(PathBuf),
    #[error("no pending workspace for this project (looked for {0})")]
    NoPending(PathBuf),
    #[error("workspace state is unreadable or corrupt: {0}")]
    State(String),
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

/// What may and may not cross between the real project and the staging view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    /// Absolute paths never made visible nor applied back.
    pub deny: Vec<PathBuf>,
    /// File-name globs never made visible nor applied back (any path component).
    pub deny_patterns: Vec<String>,
    /// Absolute paths visible but never applied back.
    pub protect: Vec<PathBuf>,
    /// Top-level directory names mapped to the real directories instead of staged.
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

/// Which layout to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutKind {
    Copy,
    Overlay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Layout {
    Copy,
    Overlay { upper: PathBuf, work: PathBuf },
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
    /// Nanoseconds since the Unix epoch (negative before it).
    mtime: Option<i128>,
    mode: u32,
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Stamp {
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| match t.duration_since(UNIX_EPOCH) {
                Ok(d) => i128::try_from(d.as_nanos()).ok(),
                Err(e) => i128::try_from(e.duration().as_nanos()).ok().map(|n| -n),
            });
        Stamp {
            len: meta.len(),
            mtime,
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

#[cfg(target_os = "linux")]
fn make_whiteout(path: &Path) -> io::Result<()> {
    crate::sandbox::linux::make_whiteout(path)
}

#[cfg(not(target_os = "linux"))]
fn make_whiteout(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "overlay workspaces are Linux-only",
    ))
}

#[cfg(target_os = "linux")]
fn is_opaque(dir: &Path) -> bool {
    crate::sandbox::linux::is_opaque_dir(dir)
}

#[cfg(not(target_os = "linux"))]
fn is_opaque(_dir: &Path) -> bool {
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    kind: EntryKind,
    /// State of the real file when the session started (conflict detection).
    real: Stamp,
    /// State of the staged copy right after copying (copy layout change detection).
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
    /// Per-project directory holding the staging view and Airlock's bookkeeping.
    pub root: PathBuf,
    /// What the command sees as its project: a copy, or the overlay mount point.
    pub staging: PathBuf,
    /// The real project.
    pub project: PathBuf,
    pub layout: Layout,
    rules: Rules,
    baseline: BTreeMap<PathBuf, Entry>,
    /// Project-relative paths hidden from the command because they are denied.
    pub excluded: Vec<PathBuf>,
    /// Real directories mapped into the staging view (writable, not transactional).
    pub passthrough: Vec<PathBuf>,
    /// Entries not staged: unreadable files, sockets, FIFOs, devices.
    pub skipped: Vec<PathBuf>,
    /// Entries recorded in the baseline.
    pub entries: u64,
    /// Bytes copied (copy layout only).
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
    /// Build the staging view of `project`. Fails with [`WorkspaceError::Pending`] if a previous
    /// session left its workspace behind, unless `discard_pending` is set.
    pub fn create(
        project: &Path,
        cache_dir: &Path,
        rules: Rules,
        discard_pending: bool,
        kind: LayoutKind,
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
        let mut ws = Workspace {
            staging: root.join(staging_name(project)),
            layout: match kind {
                LayoutKind::Copy => Layout::Copy,
                LayoutKind::Overlay => Layout::Overlay {
                    upper: root.join(INTERNAL_DIR).join("upper"),
                    work: root.join(INTERNAL_DIR).join("work"),
                },
            },
            root,
            project: project.to_path_buf(),
            rules,
            baseline: BTreeMap::new(),
            excluded: Vec::new(),
            passthrough: Vec::new(),
            skipped: Vec::new(),
            entries: 0,
            bytes_copied: 0,
        };
        if let Err(e) = ws.build() {
            let _ = remove_tree(&ws.root);
            return Err(e);
        }
        Ok(ws)
    }

    fn build(&mut self) -> Result<(), WorkspaceError> {
        let internal = self.root.join(INTERNAL_DIR);
        for dir in [&internal, &self.staging] {
            fs::create_dir(dir).map_err(io_err(format!("cannot create {}", dir.display())))?;
        }
        if let Layout::Overlay { upper, work } = &self.layout {
            for dir in [upper, work] {
                fs::create_dir(dir).map_err(io_err(format!("cannot create {}", dir.display())))?;
            }
        }
        self.populate()?;
        self.save()
    }

    /// Walk the real project: record the baseline and stage (copy layout) or hide (overlay).
    fn populate(&mut self) -> Result<(), WorkspaceError> {
        let overlay_upper = match &self.layout {
            Layout::Copy => None,
            Layout::Overlay { upper, .. } => Some(upper.clone()),
        };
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

                if self.rules.is_passthrough(&rel) && meta.is_dir() {
                    match overlay_upper {
                        // Bind-mounted by the trampoline.
                        Some(_) => {
                            self.passthrough.push(src);
                            continue;
                        }
                        None if cfg!(unix) => {
                            make_symlink(&src, &dst)
                                .map_err(io_err(format!("cannot link {}", dst.display())))?;
                            self.passthrough.push(src);
                            continue;
                        }
                        None => {}
                    }
                }
                if self.rules.denied(&src, &rel) {
                    if let Some(upper) = &overlay_upper {
                        let hide = upper.join(&rel);
                        if let Some(parent) = hide.parent() {
                            fs::create_dir_all(parent)
                                .map_err(io_err(format!("cannot create {}", parent.display())))?;
                        }
                        make_whiteout(&hide)
                            .map_err(io_err(format!("cannot hide {}", rel.display())))?;
                    }
                    self.excluded.push(rel);
                    continue;
                }
                let Some(kind) = kind_of(meta.file_type()) else {
                    self.skipped.push(rel);
                    continue;
                };
                let real = Stamp::of(&meta);
                let mut staged = real;
                let mut link = None;
                match kind {
                    EntryKind::Dir => {
                        if overlay_upper.is_none() {
                            fs::create_dir(&dst)
                                .map_err(io_err(format!("cannot create {}", dst.display())))?;
                        }
                        stack.push(rel.clone());
                    }
                    EntryKind::File => {
                        if overlay_upper.is_none() {
                            match fs::copy(&src, &dst) {
                                Ok(n) => self.bytes_copied += n,
                                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                                    self.skipped.push(rel);
                                    continue;
                                }
                                Err(e) => {
                                    return Err(io_err(format!("cannot copy {}", src.display()))(e))
                                }
                            }
                        }
                    }
                    EntryKind::Symlink => {
                        let target = fs::read_link(&src)
                            .map_err(io_err(format!("cannot read link {}", src.display())))?;
                        if overlay_upper.is_none() {
                            match make_symlink(&target, &dst) {
                                Ok(()) => {}
                                Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                                    self.skipped.push(rel);
                                    continue;
                                }
                                Err(e) => {
                                    return Err(io_err(format!("cannot link {}", dst.display()))(e))
                                }
                            }
                        }
                        link = Some(target);
                    }
                }
                if overlay_upper.is_none() {
                    staged = Stamp::of(
                        &fs::symlink_metadata(&dst)
                            .map_err(io_err(format!("cannot stat {}", dst.display())))?,
                    );
                }
                self.baseline.insert(
                    rel,
                    Entry {
                        kind,
                        real,
                        staged,
                        link,
                    },
                );
            }
        }
        self.excluded.sort();
        self.entries = self.baseline.len() as u64;
        Ok(())
    }

    /// Where the staged version of `rel` lives on disk (outside any namespace).
    fn staged_path(&self, rel: &Path) -> PathBuf {
        match &self.layout {
            Layout::Copy => self.staging.join(rel),
            Layout::Overlay { upper, .. } => upper.join(rel),
        }
    }

    /// Compare the staging view with the baseline.
    pub fn changes(&self) -> Result<Vec<Change>, WorkspaceError> {
        let mut out = match &self.layout {
            Layout::Copy => self.copy_changes()?,
            Layout::Overlay { upper, .. } => self.overlay_changes(upper)?,
        };
        out.sort_by(|a, b| a.rel.cmp(&b.rel));
        out.dedup_by(|a, b| a.rel == b.rel);
        self.annotate(&mut out);
        Ok(out)
    }

    fn copy_changes(&self) -> Result<Vec<Change>, WorkspaceError> {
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
                        out.push(bulk_dir(rel));
                        continue;
                    }
                }

                // Sockets/FIFOs created by the command are never applied.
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
                    Some(base) if base.kind != kind => out.push(type_change(rel, kind)),
                    Some(base) => match kind {
                        EntryKind::Dir => stack.push(rel),
                        EntryKind::File => {
                            let now = Stamp::of(&meta);
                            if now != base.staged && self.content_changed(&rel, base, &meta)? {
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
        Ok(out)
    }

    /// Read changes from the overlay's upper layer: regular entries are creations or
    /// modifications, whiteouts are deletions, opaque directories replace their lower contents.
    fn overlay_changes(&self, upper: &Path) -> Result<Vec<Change>, WorkspaceError> {
        let excluded: BTreeSet<&PathBuf> = self.excluded.iter().collect();
        let mut out = Vec::new();
        let mut stack = vec![PathBuf::new()];
        while let Some(rel_dir) = stack.pop() {
            let dir = upper.join(&rel_dir);
            if self.baseline.contains_key(&rel_dir) && is_opaque(&dir) {
                // Everything the lower layer had below here is gone unless re-created.
                for (rel, base) in self.descendants(&rel_dir) {
                    if fs::symlink_metadata(upper.join(rel)).is_err() {
                        out.push(Change::new(rel.clone(), ChangeKind::Deleted, base.kind));
                    }
                }
            }
            let entries =
                fs::read_dir(&dir).map_err(io_err(format!("cannot list {}", dir.display())))?;
            for entry in entries {
                let entry = entry.map_err(io_err(format!("cannot list {}", dir.display())))?;
                let rel = rel_dir.join(entry.file_name());
                let path = upper.join(&rel);
                let meta = fs::symlink_metadata(&path)
                    .map_err(io_err(format!("cannot stat {}", path.display())))?;

                if is_whiteout(&meta) {
                    if excluded.contains(&rel) {
                        continue; // our own hiding of a denied file
                    }
                    if let Some(base) = self.baseline.get(&rel) {
                        out.push(Change::new(rel.clone(), ChangeKind::Deleted, base.kind));
                        for (child, child_base) in self.descendants(&rel) {
                            out.push(Change::new(
                                child.clone(),
                                ChangeKind::Deleted,
                                child_base.kind,
                            ));
                        }
                    }
                    continue;
                }
                if self.rules.is_passthrough(&rel)
                    && !self.baseline.contains_key(&rel)
                    && meta.is_dir()
                {
                    out.push(bulk_dir(rel));
                    continue;
                }
                let Some(kind) = kind_of(meta.file_type()) else {
                    continue;
                };
                match self.baseline.get(&rel) {
                    None => {
                        if kind == EntryKind::Dir {
                            stack.push(rel.clone());
                        }
                        out.push(Change::new(rel, ChangeKind::Created, kind));
                    }
                    Some(base) if base.kind != kind => out.push(type_change(rel, kind)),
                    Some(base) => match kind {
                        // Copied up only because something below changed.
                        EntryKind::Dir => stack.push(rel),
                        EntryKind::File => {
                            if self.content_changed(&rel, base, &meta)? {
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
        Ok(out)
    }

    /// Baseline entries strictly below `rel` (BTreeMap order keeps them contiguous).
    fn descendants<'a>(&'a self, rel: &'a Path) -> impl Iterator<Item = (&'a PathBuf, &'a Entry)> {
        self.baseline
            .range(rel.to_path_buf()..)
            .skip_while(move |(k, _)| k.as_path() == rel)
            .take_while(move |(k, _)| k.starts_with(rel))
    }

    /// Does the staged file differ from the real one (mode or content)?
    fn content_changed(
        &self,
        rel: &Path,
        base: &Entry,
        meta: &fs::Metadata,
    ) -> Result<bool, WorkspaceError> {
        if mode_of(meta) != base.real.mode {
            return Ok(true);
        }
        let staged = self.staged_path(rel);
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

        let backups = self.root.join(INTERNAL_DIR).join("backup");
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
        let staged = self.staged_path(&c.rel);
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
        let staged = self.staged_path(&c.rel);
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
        let new = (c.kind != ChangeKind::Deleted).then(|| self.staged_path(&c.rel));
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

    /// Delete the workspace (staging view, layers, state and backups).
    pub fn remove(self) -> Result<(), WorkspaceError> {
        remove_tree(&self.root)
    }

    // -----------------------------------------------------------------------------------------
    // Persistence (for --review)
    // -----------------------------------------------------------------------------------------

    fn save(&self) -> Result<(), WorkspaceError> {
        let internal = self.root.join(INTERNAL_DIR);
        let state = StateFile {
            version: STATE_VERSION,
            project: self.project.clone(),
            staging: self.staging.clone(),
            entries: self.entries,
            bytes_copied: self.bytes_copied,
            excluded: self.excluded.clone(),
            passthrough: self.passthrough.clone(),
            skipped: self.skipped.clone(),
            rules: self.rules.clone(),
            layout: self.layout.clone(),
        };
        let text = toml::to_string(&state)
            .map_err(|e| WorkspaceError::State(format!("cannot encode state: {e}")))?;
        write_atomic(&internal.join(STATE_FILE), text.as_bytes())?;

        let mut lines = String::new();
        for (rel, e) in &self.baseline {
            let _ = writeln!(
                lines,
                "{}\t{}\t{}\t{}",
                match e.kind {
                    EntryKind::File => 'F',
                    EntryKind::Dir => 'D',
                    EntryKind::Symlink => 'L',
                },
                encode_stamp(&e.real),
                encode_stamp(&e.staged),
                hex_path(rel),
            );
            if let Some(link) = &e.link {
                let _ = writeln!(lines, ">\t{}", hex_path(link));
            }
        }
        write_atomic(&internal.join(BASELINE_FILE), lines.as_bytes())
    }

    /// Re-open the workspace a previous session left for review.
    pub fn open(project: &Path, cache_dir: &Path) -> Result<Workspace, WorkspaceError> {
        let root = root_for(cache_dir, project);
        if fs::symlink_metadata(&root).is_err() {
            return Err(WorkspaceError::NoPending(root));
        }
        let root = fs::canonicalize(&root)
            .map_err(io_err(format!("cannot resolve {}", root.display())))?;
        let internal = root.join(INTERNAL_DIR);
        let bad = |what: &str| WorkspaceError::State(format!("{what} in {}", internal.display()));
        let text = fs::read_to_string(internal.join(STATE_FILE))
            .map_err(|_| bad("missing state file (interrupted before setup finished?)"))?;
        let state: StateFile =
            toml::from_str(&text).map_err(|e| bad(&format!("invalid state file ({e})")))?;
        if state.version != STATE_VERSION {
            return Err(bad("unsupported state version"));
        }
        if state.project != project {
            return Err(bad("state for a different project"));
        }
        let lines = fs::read_to_string(internal.join(BASELINE_FILE))
            .map_err(|_| bad("missing baseline"))?;
        let mut baseline: BTreeMap<PathBuf, Entry> = BTreeMap::new();
        let mut last: Option<PathBuf> = None;
        for line in lines.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                [">", link] => {
                    let link = unhex_path(link).ok_or_else(|| bad("invalid link"))?;
                    let entry = last
                        .as_ref()
                        .and_then(|k| baseline.get_mut(k))
                        .ok_or_else(|| bad("orphan link record"))?;
                    entry.link = Some(link);
                }
                [kind, real, staged, path] => {
                    let kind = match *kind {
                        "F" => EntryKind::File,
                        "D" => EntryKind::Dir,
                        "L" => EntryKind::Symlink,
                        _ => return Err(bad("invalid entry kind")),
                    };
                    let rel = unhex_path(path).ok_or_else(|| bad("invalid path"))?;
                    let entry = Entry {
                        kind,
                        real: decode_stamp(real).ok_or_else(|| bad("invalid stamp"))?,
                        staged: decode_stamp(staged).ok_or_else(|| bad("invalid stamp"))?,
                        link: None,
                    };
                    baseline.insert(rel.clone(), entry);
                    last = Some(rel);
                }
                _ => return Err(bad("malformed baseline line")),
            }
        }
        Ok(Workspace {
            root,
            staging: state.staging,
            project: state.project,
            layout: state.layout,
            rules: state.rules,
            baseline,
            excluded: state.excluded,
            passthrough: state.passthrough,
            skipped: state.skipped,
            entries: state.entries,
            bytes_copied: state.bytes_copied,
        })
    }
}

/// Persisted workspace metadata. Plain values first, tables last (TOML ordering).
#[derive(Debug, Serialize, Deserialize)]
struct StateFile {
    version: u32,
    project: PathBuf,
    staging: PathBuf,
    entries: u64,
    bytes_copied: u64,
    excluded: Vec<PathBuf>,
    passthrough: Vec<PathBuf>,
    skipped: Vec<PathBuf>,
    rules: Rules,
    layout: Layout,
}

fn staging_name(project: &Path) -> PathBuf {
    match project.file_name() {
        Some(name) if name != INTERNAL_DIR => PathBuf::from(name),
        _ => PathBuf::from("project"),
    }
}

fn bulk_dir(rel: PathBuf) -> Change {
    let mut c = Change::new(rel, ChangeKind::Created, EntryKind::Dir);
    c.bulk = true;
    c
}

fn type_change(rel: PathBuf, kind: EntryKind) -> Change {
    let mut c = Change::new(rel, ChangeKind::Modified, kind);
    c.blocked = Some(Blocked::TypeChange);
    c
}

fn encode_stamp(s: &Stamp) -> String {
    let mtime = s.mtime.map_or_else(|| "-".to_string(), |m| m.to_string());
    format!("{},{mtime},{}", s.len, s.mode)
}

fn decode_stamp(text: &str) -> Option<Stamp> {
    let mut parts = text.split(',');
    let len = parts.next()?.parse().ok()?;
    let mtime = match parts.next()? {
        "-" => None,
        m => Some(m.parse().ok()?),
    };
    let mode = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some(Stamp { len, mtime, mode })
}

/// Hex-encode a path's raw bytes (file names need not be UTF-8).
fn hex_path(path: &Path) -> String {
    path.as_os_str()
        .as_encoded_bytes()
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex_path(hex: &str) -> Option<PathBuf> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(OsString::from_vec(bytes)))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes)
            .ok()
            .map(|s| PathBuf::from(OsString::from(s)))
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), WorkspaceError> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)
        .and_then(|()| fs::rename(&tmp, path))
        .map_err(io_err(format!("cannot write {}", path.display())))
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

/// `remove_dir_all` that also copes with read-only directories (the Go module cache, overlay's
/// mode-000 `work/work`).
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
        Workspace::create(&fx.project, &fx.cache, rules(fx), false, LayoutKind::Copy).unwrap()
    }

    fn find<'a>(changes: &'a [Change], rel: &str) -> Option<&'a Change> {
        changes.iter().find(|c| c.rel == Path::new(rel))
    }

    /// Simulate the agent's work on the copy layout.
    fn edit_copy(ws: &Workspace) {
        fs::write(ws.staging.join("NEW.md"), "hello\n").unwrap();
        fs::write(ws.staging.join("README.md"), "line 1\nline two\n").unwrap();
        fs::remove_file(ws.staging.join("src/lib.rs")).unwrap();
        fs::remove_file(ws.staging.join("old/gone.txt")).unwrap();
        fs::remove_dir(ws.staging.join("old")).unwrap();
        fs::create_dir_all(ws.staging.join("d/e")).unwrap();
        fs::write(ws.staging.join("d/e/f.txt"), "f\n").unwrap();
    }

    fn assert_standard_changes(ch: &[Change]) {
        let kind = |rel| find(ch, rel).map(|c| c.kind);
        assert_eq!(kind("NEW.md"), Some(ChangeKind::Created));
        assert_eq!(kind("README.md"), Some(ChangeKind::Modified));
        assert_eq!(kind("src/lib.rs"), Some(ChangeKind::Deleted));
        assert_eq!(kind("old"), Some(ChangeKind::Deleted));
        assert_eq!(kind("old/gone.txt"), Some(ChangeKind::Deleted));
        assert_eq!(kind("d/e/f.txt"), Some(ChangeKind::Created));
        assert_eq!(kind("src/keep.rs"), None);
        assert!(ch.iter().all(|c| c.blocked.is_none()), "{ch:?}");
    }

    fn assert_standard_applied(fx: &Fx) {
        assert_eq!(
            fs::read_to_string(fx.project.join("NEW.md")).unwrap(),
            "hello\n"
        );
        assert_eq!(
            fs::read_to_string(fx.project.join("README.md")).unwrap(),
            "line 1\nline two\n"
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
        // Bookkeeping lives outside the staging view.
        assert!(!ws.root.join(INTERNAL_DIR).starts_with(&ws.staging));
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
        edit_copy(&ws);
        let ch = ws.changes().unwrap();
        assert_standard_changes(&ch);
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
        edit_copy(&ws);
        let report = ws.apply(&ws.changes().unwrap()).unwrap();
        assert_eq!(report.conflicts, 0);
        assert_standard_applied(&fx);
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
        let err = Workspace::create(&fx.project, &fx.cache, rules(&fx), false, LayoutKind::Copy)
            .unwrap_err();
        assert!(matches!(err, WorkspaceError::Pending(_)));
        let fresh =
            Workspace::create(&fx.project, &fx.cache, rules(&fx), true, LayoutKind::Copy).unwrap();
        assert!(!fresh.staging.join("work.txt").exists());
    }

    #[test]
    fn reopened_workspace_sees_the_same_changes() {
        let fx = fixture();
        let ws = create(&fx);
        edit_copy(&ws);
        let before = ws.changes().unwrap();
        drop(ws); // the session ends without a decision

        let reopened = Workspace::open(&fx.project, &fx.cache).unwrap();
        assert_eq!(reopened.changes().unwrap(), before);
        reopened.apply(&before).unwrap();
        assert_standard_applied(&fx);
    }

    #[test]
    fn open_without_pending_workspace_fails() {
        let fx = fixture();
        assert!(matches!(
            Workspace::open(&fx.project, &fx.cache),
            Err(WorkspaceError::NoPending(_))
        ));
    }

    #[test]
    fn stamps_and_paths_roundtrip() {
        for s in [
            Stamp {
                len: 0,
                mtime: None,
                mode: 0,
            },
            Stamp {
                len: u64::MAX,
                mtime: Some(-5),
                mode: 0o755,
            },
            Stamp {
                len: 7,
                mtime: Some(1_700_000_000_123_456_789),
                mode: 0o644,
            },
        ] {
            assert_eq!(decode_stamp(&encode_stamp(&s)), Some(s));
        }
        for p in ["a/b c/ünï.txt", ".env", "x\ty"] {
            assert_eq!(unhex_path(&hex_path(Path::new(p))), Some(PathBuf::from(p)));
        }
        assert_eq!(unhex_path("zz"), None);
        assert_eq!(decode_stamp("1,2"), None);
    }

    #[test]
    fn state_file_roundtrips_for_both_layouts() {
        for layout in [
            Layout::Copy,
            Layout::Overlay {
                upper: "/r/.airlock/upper".into(),
                work: "/r/.airlock/work".into(),
            },
        ] {
            let state = StateFile {
                version: STATE_VERSION,
                project: "/p".into(),
                staging: "/r/p".into(),
                entries: 3,
                bytes_copied: 10,
                excluded: vec![".env".into()],
                passthrough: vec!["/p/node_modules".into()],
                skipped: vec![],
                rules: Rules {
                    deny: vec!["/h/.ssh".into()],
                    deny_patterns: vec![".env".into()],
                    protect: vec!["/p/.git/hooks".into()],
                    passthrough: vec!["node_modules".into()],
                },
                layout: layout.clone(),
            };
            let text = toml::to_string(&state).unwrap();
            let back: StateFile = toml::from_str(&text).unwrap();
            assert_eq!(back.layout, layout, "{text}");
            assert_eq!(back.rules, state.rules);
        }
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

    /// The overlay layout is exercised without mounting anything: the test writes the upper
    /// layer exactly as overlayfs would (copy-ups, whiteouts, opaque directories).
    #[cfg(target_os = "linux")]
    mod overlay {
        use super::*;
        use crate::sandbox::linux::{make_whiteout, mark_opaque};

        fn create_overlay(fx: &Fx) -> Option<(Workspace, PathBuf)> {
            match Workspace::create(
                &fx.project,
                &fx.cache,
                rules(fx),
                false,
                LayoutKind::Overlay,
            ) {
                Ok(ws) => {
                    let Layout::Overlay { upper, .. } = &ws.layout else {
                        panic!("not an overlay layout")
                    };
                    let upper = upper.clone();
                    Some((ws, upper))
                }
                // Kernels before 5.8 cannot create whiteouts unprivileged.
                Err(e) => {
                    eprintln!("skipping overlay test: {e}");
                    None
                }
            }
        }

        #[test]
        fn denied_files_are_hidden_by_whiteouts_and_nothing_is_copied() {
            let fx = fixture();
            let Some((ws, upper)) = create_overlay(&fx) else {
                return;
            };
            assert_eq!(ws.bytes_copied, 0);
            assert!(fs::read_dir(&ws.staging).unwrap().next().is_none());
            for rel in [".env", "sub/.env.local"] {
                assert!(is_whiteout(&fs::symlink_metadata(upper.join(rel)).unwrap()));
            }
            assert_eq!(ws.changes().unwrap(), vec![]);
        }

        #[test]
        fn upper_layer_changes_are_detected_and_applied() {
            let fx = fixture();
            let Some((ws, upper)) = create_overlay(&fx) else {
                return;
            };
            fs::write(upper.join("NEW.md"), "hello\n").unwrap();
            fs::write(upper.join("README.md"), "line 1\nline two\n").unwrap();
            fs::create_dir(upper.join("src")).unwrap();
            make_whiteout(&upper.join("src/lib.rs")).unwrap();
            fs::write(upper.join("src/keep.rs"), "unchanged\n").unwrap(); // copy-up, same content
            make_whiteout(&upper.join("old")).unwrap();
            fs::create_dir_all(upper.join("d/e")).unwrap();
            fs::write(upper.join("d/e/f.txt"), "f\n").unwrap();
            // The command creates its own .env, replacing our whiteout.
            fs::remove_file(upper.join(".env")).unwrap();
            fs::write(upper.join(".env"), "AGENT").unwrap();

            let ch = ws.changes().unwrap();
            assert_eq!(
                find(&ch, ".env").and_then(|c| c.blocked),
                Some(Blocked::Denied)
            );
            let allowed: Vec<Change> = ch.iter().filter(|c| c.blocked.is_none()).cloned().collect();
            assert_standard_changes(&allowed);
            ws.apply(&ch).unwrap();
            assert_standard_applied(&fx);
        }

        #[test]
        fn opaque_directory_deletes_lower_contents() {
            let fx = fixture();
            let Some((ws, upper)) = create_overlay(&fx) else {
                return;
            };
            // `rm -rf old && mkdir old && echo n > old/new.txt` inside the overlay.
            fs::create_dir(upper.join("old")).unwrap();
            if mark_opaque(&upper.join("old")).is_err() {
                eprintln!("skipping: filesystem without user xattrs");
                return;
            }
            fs::write(upper.join("old/new.txt"), "n").unwrap();
            let ch = ws.changes().unwrap();
            assert_eq!(
                find(&ch, "old/gone.txt").map(|c| c.kind),
                Some(ChangeKind::Deleted)
            );
            assert_eq!(
                find(&ch, "old/new.txt").map(|c| c.kind),
                Some(ChangeKind::Created)
            );
            assert_eq!(find(&ch, "old").map(|c| c.kind), None);
        }

        #[test]
        fn overlay_workspace_can_be_reopened() {
            let fx = fixture();
            let Some((ws, upper)) = create_overlay(&fx) else {
                return;
            };
            fs::write(upper.join("NEW.md"), "hello\n").unwrap();
            drop(ws);
            let reopened = Workspace::open(&fx.project, &fx.cache).unwrap();
            assert!(matches!(reopened.layout, Layout::Overlay { .. }));
            let ch = reopened.changes().unwrap();
            assert_eq!(ch.len(), 1);
            assert_eq!(ch[0].rel, Path::new("NEW.md"));
        }
    }
}
