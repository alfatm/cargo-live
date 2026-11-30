//! Workspace directories on disk: locking, removal and garbage collection.
//!
//! Every user of `<data_dir>/workspaces/<token>/<workspace-id>/` holds an
//! exclusive flock on its `lock` file: sessions while they build, removal
//! and the GC (possibly in another process, `cargo-live-agent gc`) while
//! they delete. Sessions set the mtime of `last_used` when they open and
//! close the workspace. A workspace is removed by renaming it to
//! `<token>/.trash-<id>-<random>` while holding its lock and deleting the
//! trash afterwards; a session that waited for the lock of a removed
//! workspace notices that `lock` was replaced and starts over with a new
//! workspace.

use std::fs::{self, File, TryLockError};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cargo_live_proto::{human_bytes, is_token_name, is_workspace_id};

use crate::tokens::TokenFile;

const TRASH_PREFIX: &str = ".trash-";
/// Its mtime is the workspace's last use.
const STAMP: &str = "last_used";

pub fn root(data_dir: &Path) -> PathBuf {
    data_dir.join("workspaces")
}

/// Creates `dir` if needed and checks that it is a real directory.
pub fn real_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(md) if md.file_type().is_dir() => Ok(()),
        Ok(_) => Err(io::Error::other(format!(
            "{} is not a real directory (symlink?)",
            dir.display()
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir(dir)?;
            real_dir(dir)
        }
        Err(e) => Err(e),
    }
}

fn open_nofollow(path: &Path, create: bool) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
}

/// Opens `<dir>/lock` without following symlinks.
pub fn open_lock(dir: &Path, create: bool) -> io::Result<File> {
    open_nofollow(&dir.join("lock"), create)
}

/// Whether the (locked) `lock` is still `<dir>/lock`, i.e. the workspace was
/// not removed while we waited for it.
pub fn is_current(lock: &File, dir: &Path) -> io::Result<bool> {
    let held = lock.metadata()?;
    match fs::symlink_metadata(dir.join("lock")) {
        Ok(md) => Ok((md.dev(), md.ino()) == (held.dev(), held.ino())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Records a use of workspace `dir`.
pub fn touch(dir: &Path) -> io::Result<()> {
    open_nofollow(&dir.join(STAMP), true)?.set_modified(SystemTime::now())
}

/// When workspace `dir` was last used. A workspace without a stamp (made
/// before stamps existed) counts as used now; a real pass (not `dry_run`)
/// creates its stamp, which gives it one full TTL.
fn last_used(dir: &Path, dry_run: bool) -> io::Result<SystemTime> {
    match fs::symlink_metadata(dir.join(STAMP)) {
        Ok(md) => md.modified(),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if !dry_run {
                touch(dir)?;
            }
            Ok(SystemTime::now())
        }
        Err(e) => Err(e),
    }
}

/// Creates workspace `dir` (and `parents`, outermost first) if needed and
/// opens its lock. After locking it, check [`is_current`] and start over if
/// the workspace was removed while waiting.
pub fn create(parents: &[&Path], dir: &Path) -> io::Result<File> {
    let mut vanished = 0;
    loop {
        let opened = parents
            .iter()
            .chain([&dir])
            .try_for_each(|d| real_dir(d))
            .and_then(|()| open_lock(dir, true));
        match opened {
            // Removed between creating the directories and opening the lock.
            Err(e) if e.kind() == ErrorKind::NotFound && vanished < 10 => vanished += 1,
            other => return other,
        }
    }
}

/// Disk usage of `path` (st_blocks), without following symlinks.
pub fn disk_usage(path: &Path) -> u64 {
    let Ok(md) = fs::symlink_metadata(path) else {
        return 0;
    };
    let mut total = md.blocks() * 512;
    if md.is_dir() {
        for entry in fs::read_dir(path).into_iter().flatten().flatten() {
            total += disk_usage(&entry.path());
        }
    }
    total
}

/// Deletes a file or directory tree without following symlinks. Fine if
/// someone else deletes it at the same time.
fn remove_tree(path: &Path) -> io::Result<()> {
    let result = match fs::symlink_metadata(path) {
        Ok(md) if md.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) => Err(e),
    };
    match result {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Removes everything inside `dir` (a real directory, not followed if it
/// is a symlink). Returns the number of entries and, if `measure`, their
/// disk usage.
pub fn empty_dir(dir: &Path, dry_run: bool, measure: bool) -> io::Result<(usize, u64)> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::other(format!(
            "{} is not a real directory",
            dir.display()
        )));
    }
    let (mut count, mut bytes) = (0, 0);
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        count += 1;
        if measure {
            bytes += disk_usage(&path);
        }
        if !dry_run {
            remove_tree(&path)?;
        }
    }
    Ok((count, bytes))
}

/// Removes workspace `dir` while the caller holds its `lock`: renames it into
/// the trash, releases the lock, then measures and deletes the trash.
/// Returns the disk usage freed.
fn remove_locked(dir: &Path, lock: File) -> io::Result<u64> {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    let random = getrandom::u64().map_err(io::Error::other)?;
    let trash = dir.with_file_name(format!("{TRASH_PREFIX}{name}-{random:016x}"));
    fs::rename(dir, &trash)?;
    drop(lock);
    let bytes = disk_usage(&trash);
    remove_tree(&trash)?;
    Ok(bytes)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Removed, or measured in a dry run; the disk usage.
    Removed(u64),
    /// A build holds it.
    Busy,
    /// Gone, or no longer due for removal.
    Skipped,
}

/// "Is the workspace still due for removal", given its last use; checked
/// again once nobody uses it.
pub type Due<'a> = &'a dyn Fn(SystemTime) -> bool;

/// Removes workspace `dir` (`dry_run`: only measures it) unless it is in
/// use; never waits for its lock.
pub fn try_remove(dir: &Path, dry_run: bool, due: Due) -> io::Result<Outcome> {
    // A dry run creates nothing; without a lock file the workspace is not in
    // use then.
    let lock = match open_lock(dir, !dry_run) {
        Ok(lock) => Some(lock),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            match dry_run && fs::symlink_metadata(dir).is_ok_and(|md| md.is_dir()) {
                true => None,
                false => return Ok(Outcome::Skipped),
            }
        }
        Err(e) => return Err(e),
    };
    if let Some(lock) = &lock {
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(Outcome::Busy),
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    finish_remove(dir, lock, dry_run, due)
}

/// The rest of a removal once the caller holds `lock` (`None` only in a dry
/// run, for a workspace without a lock file): checks that the workspace is
/// still there and `due`, then removes it, or releases the lock and
/// measures it in a dry run.
pub fn finish_remove(
    dir: &Path,
    lock: Option<File>,
    dry_run: bool,
    due: Due,
) -> io::Result<Outcome> {
    if let Some(lock) = &lock {
        if !is_current(lock, dir)? {
            return Ok(Outcome::Skipped);
        }
    }
    if !due(last_used(dir, dry_run)?) {
        return Ok(Outcome::Skipped);
    }
    match lock {
        Some(lock) if !dry_run => remove_locked(dir, lock).map(Outcome::Removed),
        _ => {
            drop(lock);
            Ok(Outcome::Removed(disk_usage(dir)))
        }
    }
}

/// One removal (or would-be removal) of a GC pass.
#[derive(Debug)]
pub struct Removal {
    /// `<token>/<id prefix>`, or a path relative to `workspaces/`.
    pub what: String,
    pub why: &'static str,
    pub bytes: u64,
    /// The id of a whole workspace; `None` for leftovers.
    pub id: Option<String>,
}

#[derive(Debug, Default)]
pub struct GcReport {
    pub removed: Vec<Removal>,
    /// Workspaces that were due for removal but are in use.
    pub busy: Vec<String>,
    /// Entries left alone and steps skipped, with the reason.
    pub notes: Vec<String>,
    pub errors: Vec<String>,
}

impl GcReport {
    pub fn ids(&self) -> Vec<String> {
        self.removed.iter().filter_map(|r| r.id.clone()).collect()
    }

    pub fn workspaces(&self) -> u64 {
        self.removed.iter().filter(|r| r.id.is_some()).count() as u64
    }

    pub fn bytes(&self) -> u64 {
        self.removed.iter().map(|r| r.bytes).sum()
    }

    pub fn summary(&self, dry_run: bool) -> String {
        let workspaces = self.workspaces();
        let mut text = format!(
            "{} {workspaces} workspaces and {} leftovers, {} {}",
            if dry_run { "would remove" } else { "removed" },
            self.removed.len() as u64 - workspaces,
            human_bytes(self.bytes()),
            if dry_run { "would be freed" } else { "freed" },
        );
        if !self.busy.is_empty() {
            text += &format!(", {} in use skipped", self.busy.len());
        }
        if !self.errors.is_empty() {
            text += &format!(", {} errors", self.errors.len());
        }
        text
    }
}

/// The token names in `tokens_file`. An existing file without tokens means
/// every token was revoked; a missing or broken file is an error, so that
/// no token is taken for revoked by accident.
fn token_names(tokens_file: &Path) -> Result<Vec<String>, String> {
    match TokenFile::load_existing(tokens_file) {
        Ok(Some(file)) => Ok(file.tokens.into_iter().map(|t| t.name).collect()),
        Ok(None) => Err(format!("{} does not exist", tokens_file.display())),
        Err(e) => Err(e.to_string()),
    }
}

/// One GC pass over all workspaces: removes trash leftovers, the workspaces
/// of tokens no longer in `tokens_file` and workspaces unused for longer
/// than `ttl`, skipping busy ones, and empties `tmp/` of the remaining
/// workspaces that are not in use.
pub fn gc(data_dir: &Path, tokens_file: &Path, ttl: Option<Duration>, dry_run: bool) -> GcReport {
    let mut report = GcReport::default();
    let known = token_names(tokens_file)
        .map_err(|e| {
            let note = format!("{e}; not removing workspaces of revoked tokens");
            report.notes.push(note)
        })
        .ok();
    gc_pass(data_dir, tokens_file, known, ttl, dry_run, &mut report);
    report
}

/// [`gc`] with the token names `known` read at the start of the pass.
fn gc_pass(
    data_dir: &Path,
    tokens_file: &Path,
    known: Option<Vec<String>>,
    ttl: Option<Duration>,
    dry_run: bool,
    report: &mut GcReport,
) {
    let root = root(data_dir);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => return report.errors.push(format!("{}: {e}", root.display())),
    };
    let now = SystemTime::now();
    let expired =
        |used: SystemTime| ttl.is_some_and(|ttl| now.duration_since(used).is_ok_and(|a| a > ttl));
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                report.errors.push(format!("{}: {e}", root.display()));
                continue;
            }
        };
        let name = entry.file_name();
        let token = name.to_str().filter(|n| is_token_name(n));
        let (Some(token), true) = (token, entry.file_type().is_ok_and(|t| t.is_dir())) else {
            let path = entry.path();
            report
                .notes
                .push(format!("ignoring unknown entry {}", path.display()));
            continue;
        };
        let revoked = known
            .as_ref()
            .is_some_and(|k| !k.iter().any(|n| n == token));
        // Once a workspace is locked, the token is looked up again: it may
        // have been created since the pass started.
        let still_revoked =
            || token_names(tokens_file).is_ok_and(|k| !k.iter().any(|n| n == token));
        sweep(&entry.path(), token, dry_run, report, &|used, locked| {
            if revoked && (!locked || still_revoked()) {
                Some("token revoked")
            } else if expired(used) {
                Some("unused")
            } else {
                None
            }
        });
        if revoked && !dry_run {
            // Only succeeds once it is empty.
            let _ = fs::remove_dir(entry.path());
        }
    }
}

/// Removes all workspaces of one token (and its trash leftovers), skipping
/// busy ones.
pub fn remove_all(data_dir: &Path, token: &str, dry_run: bool) -> GcReport {
    let mut report = GcReport::default();
    let dir = root(data_dir).join(token);
    if fs::symlink_metadata(&dir).is_ok_and(|md| md.is_dir()) {
        sweep(&dir, token, dry_run, &mut report, &|_, _| Some("removed"));
    }
    report
}

/// Why a workspace should be removed, given its last use and whether its
/// lock is held (the decision is made again then); `None` to keep it.
type Select<'a> = &'a dyn Fn(SystemTime, bool) -> Option<&'static str>;

/// Goes through one token's directory: removes trash leftovers and the
/// workspaces `select` picks (skipping busy ones), and empties `tmp/` of the
/// others that are not in use. Entries that vanish meanwhile (removed by
/// someone else) are skipped.
fn sweep(token_dir: &Path, token: &str, dry_run: bool, report: &mut GcReport, select: Select) {
    let entries = match fs::read_dir(token_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return,
        Err(e) => return report.errors.push(format!("{}: {e}", token_dir.display())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                report.errors.push(format!("{}: {e}", token_dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let result = if name.starts_with(TRASH_PREFIX) {
            sweep_trash(&path, &format!("{token}/{name}"), dry_run, report)
        } else if is_workspace_id(&name) && entry.file_type().is_ok_and(|t| t.is_dir()) {
            let label = format!("{token}/{}", &name[..12]);
            sweep_workspace(&path, &name, &label, dry_run, report, select)
        } else {
            report
                .notes
                .push(format!("ignoring unknown entry {}", path.display()));
            Ok(())
        };
        match result {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                report.errors.push(format!("{}: {e}", path.display()))
            }
            _ => {}
        }
    }
}

fn sweep_trash(path: &Path, what: &str, dry_run: bool, report: &mut GcReport) -> io::Result<()> {
    // Another sweep may be deleting it too.
    fs::symlink_metadata(path)?;
    let bytes = disk_usage(path);
    if !dry_run {
        remove_tree(path)?;
    }
    report.removed.push(Removal {
        what: what.to_owned(),
        why: "leftover trash",
        bytes,
        id: None,
    });
    Ok(())
}

fn sweep_workspace(
    dir: &Path,
    id: &str,
    label: &str,
    dry_run: bool,
    report: &mut GcReport,
    select: Select,
) -> io::Result<()> {
    let Some(why) = select(last_used(dir, dry_run)?, false) else {
        return clean_tmp(dir, label, dry_run, report);
    };
    match try_remove(dir, dry_run, &|used| select(used, true).is_some())? {
        Outcome::Removed(bytes) => report.removed.push(Removal {
            what: label.to_owned(),
            why,
            bytes,
            id: Some(id.to_owned()),
        }),
        Outcome::Busy => report.busy.push(label.to_owned()),
        Outcome::Skipped => {}
    }
    Ok(())
}

/// Empties `tmp/` of a workspace that is not in use (crash leftovers).
fn clean_tmp(dir: &Path, label: &str, dry_run: bool, report: &mut GcReport) -> io::Result<()> {
    let lock = match open_lock(dir, false) {
        Ok(lock) => lock,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match lock.try_lock() {
        Ok(()) if is_current(&lock, dir)? => {}
        Ok(()) | Err(TryLockError::WouldBlock) => return Ok(()),
        Err(TryLockError::Error(e)) => return Err(e),
    }
    let (count, bytes) = empty_dir(&dir.join("tmp"), dry_run, true)?;
    if count > 0 {
        report.removed.push(Removal {
            what: format!("{label}/tmp"),
            why: "leftover temporary files",
            bytes,
            id: None,
        });
    }
    Ok(())
}

pub struct WorkspaceInfo {
    pub token: String,
    pub id: String,
    pub bytes: u64,
    /// Unix seconds; `None` if not recorded yet.
    pub last_used: Option<i64>,
    pub busy: bool,
}

/// All workspaces, sorted by token and id. Changes nothing.
pub fn list(data_dir: &Path) -> io::Result<Vec<WorkspaceInfo>> {
    let mut out = Vec::new();
    // Entries may vanish while we look (removed concurrently).
    let real_dirs = |dir: &Path| -> io::Result<Vec<(String, PathBuf)>> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut dirs = Vec::new();
        for entry in entries.flatten() {
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if let (Ok(name), true) = (entry.file_name().into_string(), is_dir) {
                dirs.push((name, entry.path()));
            }
        }
        Ok(dirs)
    };
    for (token, token_dir) in real_dirs(&root(data_dir))? {
        if !is_token_name(&token) {
            continue;
        }
        for (id, dir) in real_dirs(&token_dir)? {
            if !is_workspace_id(&id) {
                continue;
            }
            let busy = open_lock(&dir, false)
                .is_ok_and(|lock| matches!(lock.try_lock(), Err(TryLockError::WouldBlock)));
            let last_used = fs::symlink_metadata(dir.join(STAMP))
                .and_then(|md| md.modified())
                .ok()
                .map(|t| {
                    t.duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs() as i64)
                });
            out.push(WorkspaceInfo {
                token: token.clone(),
                bytes: disk_usage(&dir),
                id,
                last_used,
                busy,
            });
        }
    }
    out.sort_by(|a, b| (&a.token, &a.id).cmp(&(&b.token, &b.id)));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const DAY: Duration = Duration::from_secs(86400);

    struct Data {
        temp: tempfile::TempDir,
    }

    impl Data {
        /// A data dir whose tokens file lists `tokens`.
        fn new(tokens: &[&str]) -> Self {
            let data = Self {
                temp: tempfile::tempdir().unwrap(),
            };
            let mut file = TokenFile::default();
            for token in tokens {
                file.create(token, "t".into()).unwrap();
            }
            file.save(&data.tokens()).unwrap();
            data
        }

        fn path(&self) -> &Path {
            self.temp.path()
        }

        fn tokens(&self) -> PathBuf {
            self.path().join("tokens.toml")
        }

        /// Creates a workspace last used `age` ago, with a 1 MiB file.
        fn workspace(&self, token: &str, n: u8, age: Duration) -> PathBuf {
            let dir = root(self.path()).join(token).join(id(n));
            fs::create_dir_all(dir.join("source")).unwrap();
            fs::create_dir_all(dir.join("tmp")).unwrap();
            fs::write(dir.join("source/big"), vec![1u8; 1 << 20]).unwrap();
            open_lock(&dir, true).unwrap();
            touch(&dir).unwrap();
            set_mtime(&dir.join(STAMP), SystemTime::now() - age);
            dir
        }

        fn gc(&self, ttl: Option<Duration>, dry_run: bool) -> GcReport {
            let report = gc(self.path(), &self.tokens(), ttl, dry_run);
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            report
        }
    }

    fn id(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn set_mtime(path: &Path, t: SystemTime) {
        File::open(path).unwrap().set_modified(t).unwrap();
    }

    fn mtime(path: &Path) -> SystemTime {
        fs::metadata(path).unwrap().modified().unwrap()
    }

    #[test]
    fn expires_unused_workspaces() {
        let data = Data::new(&["alice"]);
        let old = data.workspace("alice", 1, 31 * DAY);
        let fresh = data.workspace("alice", 2, DAY);
        let report = data.gc(Some(30 * DAY), false);
        assert!(!old.exists());
        assert!(fresh.join("source/big").exists());
        assert_eq!(report.workspaces(), 1);
        assert_eq!(report.ids(), [id(1)]);
        assert_eq!(report.removed[0].why, "unused");
        assert!(report.bytes() >= 1 << 20, "{}", report.bytes());
        // No TTL: nothing expires.
        data.workspace("alice", 1, 365 * DAY);
        assert_eq!(data.gc(None, false).workspaces(), 0);
    }

    #[test]
    fn workspaces_without_a_stamp_get_a_full_ttl() {
        // Made before stamps existed: only the lock file, created long ago.
        let data = Data::new(&["alice"]);
        let dir = data.workspace("alice", 1, DAY);
        fs::remove_file(dir.join(STAMP)).unwrap();
        set_mtime(&dir.join("lock"), SystemTime::now() - 365 * DAY);
        set_mtime(&dir, SystemTime::now() - 365 * DAY);
        // A dry run agrees with the real run and creates nothing.
        assert!(data.gc(Some(30 * DAY), true).removed.is_empty());
        assert!(!dir.join(STAMP).exists());
        assert!(data.gc(Some(30 * DAY), false).removed.is_empty());
        assert!(dir.join("source/big").exists());
        let stamped = mtime(&dir.join(STAMP));
        assert!(SystemTime::now().duration_since(stamped).unwrap() < DAY);
    }

    #[test]
    fn removes_workspaces_of_revoked_tokens() {
        let data = Data::new(&["alice"]);
        let kept = data.workspace("alice", 1, DAY);
        data.workspace("bob", 1, DAY);
        data.workspace("bob", 2, DAY);
        let report = data.gc(None, false);
        assert_eq!(report.workspaces(), 2);
        assert!(report.removed.iter().all(|r| r.why == "token revoked"));
        assert!(!root(data.path()).join("bob").exists());
        assert!(kept.exists());
    }

    #[test]
    fn a_token_created_during_the_pass_is_not_taken_for_revoked() {
        let data = Data::new(&["alice", "bob"]);
        let dir = data.workspace("bob", 1, DAY);
        // The pass read the tokens before bob was created.
        let mut report = GcReport::default();
        let stale = Some(vec!["alice".to_owned()]);
        gc_pass(data.path(), &data.tokens(), stale, None, false, &mut report);
        assert!(report.removed.is_empty(), "{:?}", report.removed);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(dir.join("source/big").exists());
    }

    #[test]
    fn skips_busy_workspaces() {
        let data = Data::new(&["alice"]);
        let dir = data.workspace("bob", 1, DAY);
        let held = open_lock(&dir, false).unwrap();
        held.lock().unwrap();
        for dry_run in [true, false] {
            let report = data.gc(None, dry_run);
            assert_eq!(report.workspaces(), 0);
            assert_eq!(report.busy, [format!("bob/{}", &id(1)[..12])]);
        }
        assert!(dir.join("source/big").exists());
        drop(held);
        assert_eq!(data.gc(None, false).workspaces(), 1);
        assert!(!dir.exists());
    }

    #[test]
    fn removes_trash_and_tmp_leftovers() {
        let data = Data::new(&["alice"]);
        let dir = data.workspace("alice", 1, DAY);
        fs::write(dir.join("tmp/upload-0"), "x").unwrap();
        let trash = root(data.path()).join("alice/.trash-xyz");
        fs::create_dir_all(trash.join("deep")).unwrap();
        fs::write(trash.join("deep/file"), "x").unwrap();
        let report = data.gc(Some(30 * DAY), false);
        assert_eq!(report.workspaces(), 0);
        assert_eq!(report.removed.len(), 2, "{:?}", report.removed);
        assert!(!trash.exists());
        assert!(!dir.join("tmp/upload-0").exists());
        assert!(dir.join("tmp").is_dir());
        assert!(dir.join("source/big").exists());

        // Not while the workspace is in use.
        fs::write(dir.join("tmp/cred-1.sock"), "x").unwrap();
        let held = open_lock(&dir, false).unwrap();
        held.lock().unwrap();
        assert!(data.gc(None, false).removed.is_empty());
        assert!(dir.join("tmp/cred-1.sock").exists());
    }

    #[test]
    fn vanished_entries_are_skipped_silently() {
        // As if another sweep deleted them first.
        let data = Data::new(&["alice"]);
        let dir = root(data.path()).join("alice");
        fs::create_dir_all(&dir).unwrap();
        let mut report = GcReport::default();
        let trash = dir.join(".trash-gone");
        assert_eq!(
            sweep_trash(&trash, "x", false, &mut report)
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        let gone = dir.join(id(1));
        let select: Select = &|_, _| Some("removed");
        let result = sweep_workspace(&gone, &id(1), "x", false, &mut report, select);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::NotFound);
        assert!(report.removed.is_empty());
        assert_eq!(
            try_remove(&gone, true, &|_| true).unwrap(),
            Outcome::Skipped
        );
        assert_eq!(
            try_remove(&gone, false, &|_| true).unwrap(),
            Outcome::Skipped
        );
        assert!(!gone.exists());
    }

    #[test]
    fn an_empty_tokens_file_means_every_token_was_revoked() {
        let data = Data::new(&[]);
        let dir = data.workspace("alice", 1, DAY);
        let report = data.gc(None, false);
        assert_eq!(report.workspaces(), 1);
        assert!(!dir.exists());
    }

    #[test]
    fn missing_or_broken_tokens_file_removes_no_token_dirs() {
        let data = Data::new(&[]);
        let dir = data.workspace("alice", 1, DAY);
        fs::remove_file(data.tokens()).unwrap();
        let report = data.gc(None, false);
        assert!(report.removed.is_empty());
        assert!(
            report.notes[0].contains("does not exist"),
            "{:?}",
            report.notes
        );
        fs::write(data.tokens(), "not toml [").unwrap();
        let report = data.gc(None, false);
        assert!(report.removed.is_empty());
        assert!(report.notes[0].contains("invalid"), "{:?}", report.notes);
        assert!(dir.join("source/big").exists());
        // Age-based expiry still applies.
        assert_eq!(data.gc(Some(DAY / 2), false).workspaces(), 1);
    }

    #[test]
    fn dry_run_changes_nothing() {
        let data = Data::new(&["alice"]);
        let old = data.workspace("alice", 1, 31 * DAY);
        let revoked = data.workspace("bob", 1, DAY);
        fs::remove_file(revoked.join("lock")).unwrap();
        fs::remove_file(revoked.join(STAMP)).unwrap();
        fs::write(old.join("tmp/upload-0"), "x").unwrap();
        let trash = root(data.path()).join("alice/.trash-xyz");
        fs::create_dir(&trash).unwrap();
        let before = mtime(&old.join(STAMP));
        let report = data.gc(Some(30 * DAY), true);
        assert_eq!(report.workspaces(), 2);
        assert!(report.bytes() >= 2 << 20);
        assert!(report
            .summary(true)
            .starts_with("would remove 2 workspaces"));
        assert!(old.join("source/big").exists() && old.join("tmp/upload-0").exists());
        assert!(revoked.exists());
        assert!(!revoked.join("lock").exists() && !revoked.join(STAMP).exists());
        assert!(trash.exists());
        assert_eq!(before, mtime(&old.join(STAMP)));
    }

    #[test]
    fn symlinks_are_neither_measured_nor_followed() {
        let data = Data::new(&["alice"]);
        let outside = data.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("precious"), vec![1u8; 1 << 20]).unwrap();
        let dir = data.workspace("bob", 1, DAY);
        symlink(&outside, dir.join("source/link")).unwrap();
        symlink(outside.join("precious"), dir.join("source/file-link")).unwrap();
        let usage = disk_usage(&dir);
        assert!((1 << 20..2 << 20).contains(&usage), "{usage}");
        // A symlinked tmp/ of a kept workspace is not emptied either.
        let kept = data.workspace("alice", 1, DAY);
        fs::remove_dir(kept.join("tmp")).unwrap();
        symlink(&outside, kept.join("tmp")).unwrap();
        let report = gc(data.path(), &data.tokens(), None, false);
        assert_eq!(report.workspaces(), 1);
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert!(!dir.exists());
        assert!(outside.join("precious").exists());
    }

    #[test]
    fn unknown_entries_are_left_alone() {
        let data = Data::new(&["alice"]);
        let stray = root(data.path()).join("alice/notes.txt");
        fs::create_dir_all(stray.parent().unwrap()).unwrap();
        fs::write(&stray, "x").unwrap();
        fs::write(root(data.path()).join(".hidden"), "x").unwrap();
        let report = data.gc(Some(DAY), false);
        assert!(report.removed.is_empty());
        assert_eq!(report.notes.len(), 2, "{:?}", report.notes);
        assert!(stray.exists());
    }

    #[test]
    fn remove_all_skips_busy_workspaces() {
        let data = Data::new(&["alice"]);
        let busy = data.workspace("alice", 1, DAY);
        let free = data.workspace("alice", 2, DAY);
        let other = data.workspace("bob", 1, DAY);
        let held = open_lock(&busy, false).unwrap();
        held.lock().unwrap();
        let report = remove_all(data.path(), "alice", false);
        assert_eq!((report.workspaces(), report.busy.len()), (1, 1));
        assert_eq!(report.ids(), [id(2)]);
        assert!(busy.exists() && !free.exists() && other.exists());
        assert_eq!(remove_all(data.path(), "carol", false).workspaces(), 0);
    }

    #[test]
    fn dry_runs_neither_wait_nor_keep_the_lock() {
        let data = Data::new(&["alice"]);
        let dir = data.workspace("alice", 1, DAY);
        let held = open_lock(&dir, false).unwrap();
        held.lock().unwrap();
        assert_eq!(try_remove(&dir, true, &|_| true).unwrap(), Outcome::Busy);
        drop(held);
        let outcome = try_remove(&dir, true, &|_| true).unwrap();
        assert!(matches!(outcome, Outcome::Removed(b) if b >= 1 << 20));
        let lock = open_lock(&dir, false).unwrap();
        lock.try_lock().unwrap();
        assert!(dir.join("source/big").exists());
    }

    #[test]
    fn opening_notices_a_workspace_removed_while_waiting() {
        let data = Data::new(&["alice"]);
        let parent = root(data.path()).join("alice");
        let dir = data.workspace("alice", 1, DAY);
        let remover = open_lock(&dir, false).unwrap();
        remover.lock().unwrap();
        let removing = {
            let dir = dir.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                remove_locked(&dir, remover).unwrap();
            })
        };
        let stale = create(&[&parent], &dir).unwrap();
        // Blocks until the remover has renamed the workspace away.
        stale.lock().unwrap();
        removing.join().unwrap();
        assert!(!is_current(&stale, &dir).unwrap());
        assert!(!dir.exists());
        drop(stale);
        let lock = create(&[&parent], &dir).unwrap();
        lock.lock().unwrap();
        assert!(is_current(&lock, &dir).unwrap());
        // Replaced by a new workspace with a new lock: also not current.
        let other = open_lock(&dir, false).unwrap();
        fs::rename(dir.join("lock"), dir.join("old-lock")).unwrap();
        open_lock(&dir, true).unwrap();
        assert!(!is_current(&other, &dir).unwrap());
    }

    #[test]
    fn real_dir_refuses_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let elsewhere = temp.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        symlink(&elsewhere, temp.path().join("link")).unwrap();
        assert!(real_dir(&temp.path().join("link")).is_err());
        assert!(real_dir(&temp.path().join("new")).is_ok());
        assert!(temp.path().join("new").is_dir());
    }
}
