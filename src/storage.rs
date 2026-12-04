//! Private state storage: 0700 directories, 0600 files, atomic O_EXCL temp +
//! rename + directory fsync, no symlink following, an exclusive lock for
//! writers, schema-versioned records and retention.

use crate::config::Retention;
use crate::model::{parse_snapshot, Snapshot};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const EVENTS_SCHEMA_VERSION: u32 = 1;

/// Create `dir` (and parents) and force mode 0700 on it. Refuses a symlink.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("{} is a symlink; refusing to use it", dir.display())
        }
        Ok(m) if !m.is_dir() => bail!("{} exists and is not a directory", dir.display()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
        Err(e) => return Err(e).with_context(|| format!("stat {}", dir.display())),
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("chmod 700 {}", dir.display()))?;
    Ok(())
}

/// Atomically write `data` to `path` with mode 0600. With `overwrite=false`
/// an existing target is refused. Symlinks at the target are never followed
/// (rename replaces the link itself, and we refuse it up front anyway).
pub fn atomic_write(path: &Path, data: &[u8], overwrite: bool) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!(
                "{} is a symlink; refusing to write through it",
                path.display()
            )
        }
        Ok(m) if !m.is_file() => bail!("{} is not a regular file", path.display()),
        Ok(_) if !overwrite => bail!("{} already exists (use --force to replace)", path.display()),
        _ => {}
    }
    let name = path
        .file_name()
        .context("target has no file name")?
        .to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        let res = f.write_all(data).and_then(|_| f.sync_all());
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("write {}", tmp.display()));
        }
    }
    if !overwrite && path.exists() {
        let _ = fs::remove_file(&tmp);
        bail!("{} appeared while writing; not replaced", path.display());
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("rename into {}", path.display()));
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("fsync {}", dir.display()))?;
    Ok(())
}

/// Read a regular file without following a symlink at the final component.
pub fn read_private(path: &Path) -> Result<String> {
    let m = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !m.file_type().is_file() {
        bail!(
            "{} is not a regular file; refusing to read it",
            path.display()
        );
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let mut s = String::new();
    std::io::Read::read_to_string(&mut f, &mut s)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(s)
}

pub struct StoreLock {
    _file: File,
}

#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotMeta {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub label: Option<String>,
    pub schema_version: u32,
    pub migrated_from: Option<u32>,
    pub path: PathBuf,
    pub legacy_location: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListError {
    pub path: PathBuf,
    pub error: String,
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

impl Store {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
    pub fn open_default() -> Result<Self> {
        Ok(Self::new(crate::config::state_dir()?))
    }
    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }
    pub fn baselines_dir(&self) -> PathBuf {
        self.root.join("baselines")
    }
    pub fn events_path(&self) -> PathBuf {
        self.root.join("events.json")
    }

    /// Exclusive writer lock (waits up to 10 s).
    pub fn lock(&self) -> Result<StoreLock> {
        ensure_private_dir(&self.root)?;
        let path = self.root.join("netidentity.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("open lock {}", path.display()))?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(StoreLock { _file: file }),
                Err(fs::TryLockError::WouldBlock) if start.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(fs::TryLockError::WouldBlock) => {
                    bail!("another netidentity process holds {}", path.display())
                }
                Err(fs::TryLockError::Error(e)) => {
                    return Err(e).with_context(|| format!("lock {}", path.display()))
                }
            }
        }
    }

    pub fn save_snapshot(&self, _l: &StoreLock, s: &Snapshot) -> Result<PathBuf> {
        if !valid_name(&s.id) {
            bail!("invalid snapshot id {}", s.id);
        }
        ensure_private_dir(&self.root)?;
        let dir = self.snapshots_dir();
        ensure_private_dir(&dir)?;
        let path = dir.join(format!("{}.json", s.id));
        atomic_write(&path, &serde_json::to_vec_pretty(s)?, false)?;
        Ok(path)
    }

    fn list_dir(dir: &Path, legacy: bool) -> (Vec<(SnapshotMeta, Snapshot)>, Vec<ListError>) {
        let mut ok = Vec::new();
        let mut errs = Vec::new();
        let Ok(entries) = fs::read_dir(dir) else {
            return (ok, errs);
        };
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !name.ends_with(".json") {
                continue;
            }
            match read_private(&path).and_then(|t| parse_snapshot(&t).map_err(Into::into)) {
                Ok(s) => ok.push((
                    SnapshotMeta {
                        id: s.id.clone(),
                        created_at: s.created_at,
                        label: s.label.clone(),
                        schema_version: s.schema_version,
                        migrated_from: s.migrated_from,
                        path: path.clone(),
                        legacy_location: legacy,
                    },
                    s,
                )),
                Err(err) => errs.push(ListError {
                    path,
                    error: format!("{err:#}"),
                }),
            }
        }
        ok.sort_by_key(|(m, _)| m.created_at);
        (ok, errs)
    }

    /// Saved snapshots, oldest first, plus files that could not be read.
    pub fn list_snapshots(&self) -> (Vec<(SnapshotMeta, Snapshot)>, Vec<ListError>) {
        Self::list_dir(&self.snapshots_dir(), false)
    }

    pub fn list_legacy(
        legacy_dir: Option<&Path>,
    ) -> (Vec<(SnapshotMeta, Snapshot)>, Vec<ListError>) {
        match legacy_dir {
            Some(d) => Self::list_dir(d, true),
            None => (vec![], vec![]),
        }
    }

    pub fn save_baseline(
        &self,
        _l: &StoreLock,
        name: &str,
        s: &Snapshot,
        force: bool,
    ) -> Result<PathBuf> {
        if !valid_name(name) {
            bail!(
                "baseline name must be 1-64 characters of A-Z a-z 0-9 . _ - and not start with '.'"
            );
        }
        ensure_private_dir(&self.root)?;
        let dir = self.baselines_dir();
        ensure_private_dir(&dir)?;
        let mut s = s.clone();
        s.label = Some(name.to_string());
        let path = dir.join(format!("{name}.json"));
        atomic_write(&path, &serde_json::to_vec_pretty(&s)?, force)?;
        Ok(path)
    }

    pub fn load_baseline(&self, name: &str) -> Result<Option<Snapshot>> {
        if !valid_name(name) {
            bail!("invalid baseline name '{name}'");
        }
        let path = self.baselines_dir().join(format!("{name}.json"));
        if fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        let t = read_private(&path)?;
        Ok(Some(
            parse_snapshot(&t).with_context(|| format!("baseline {}", path.display()))?,
        ))
    }

    pub fn list_baselines(&self) -> (Vec<(SnapshotMeta, Snapshot)>, Vec<ListError>) {
        Self::list_dir(&self.baselines_dir(), false)
    }

    pub fn delete_baseline(&self, _l: &StoreLock, name: &str) -> Result<bool> {
        if !valid_name(name) {
            bail!("invalid baseline name '{name}'");
        }
        let path = self.baselines_dir().join(format!("{name}.json"));
        match fs::symlink_metadata(&path) {
            Err(_) => Ok(false),
            Ok(m) if !m.is_file() => bail!("{} is not a regular file", path.display()),
            Ok(_) => {
                fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
                Ok(true)
            }
        }
    }

    /// Snapshots that retention would remove (never baselines).
    pub fn prune_plan(&self, r: &Retention, now: DateTime<Utc>) -> Vec<SnapshotMeta> {
        let (list, _) = self.list_snapshots();
        let mut doomed = Vec::new();
        let n = list.len();
        for (i, (m, _)) in list.into_iter().enumerate() {
            let over_count = r.max_snapshots > 0 && n - i > r.max_snapshots;
            let too_old = r.max_age_days > 0
                && now - m.created_at > ChronoDuration::days(r.max_age_days as i64);
            if over_count || too_old {
                doomed.push(m);
            }
        }
        doomed
    }

    pub fn prune(&self, _l: &StoreLock, doomed: &[SnapshotMeta]) -> Result<usize> {
        let mut n = 0;
        for m in doomed {
            if m.legacy_location || m.path.parent() != Some(self.snapshots_dir().as_path()) {
                continue;
            }
            match fs::symlink_metadata(&m.path) {
                Ok(md) if md.is_file() => {
                    fs::remove_file(&m.path)
                        .with_context(|| format!("remove {}", m.path.display()))?;
                    n += 1;
                }
                _ => {}
            }
        }
        Ok(n)
    }

    pub fn load_events(&self) -> Result<EventLog> {
        let p = self.events_path();
        if fs::symlink_metadata(&p).is_err() {
            return Ok(EventLog::default());
        }
        let t = read_private(&p)?;
        let v: serde_json::Value = serde_json::from_str(&t).context("events.json")?;
        match v.get("schema_version").and_then(|x| x.as_u64()) {
            Some(1) => Ok(serde_json::from_value(v)?),
            Some(n) => bail!("events.json schema_version {n} is not supported (expects 1)"),
            None => bail!("events.json has no schema_version"),
        }
    }

    pub fn append_events(
        &self,
        _l: &StoreLock,
        new: Vec<serde_json::Value>,
        max: usize,
    ) -> Result<()> {
        ensure_private_dir(&self.root)?;
        let mut log = self.load_events()?;
        log.events.extend(new);
        let max = max.max(1);
        if log.events.len() > max {
            let drop = log.events.len() - max;
            log.events.drain(..drop);
        }
        atomic_write(&self.events_path(), &serde_json::to_vec_pretty(&log)?, true)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EventLog {
    pub schema_version: u32,
    pub events: Vec<serde_json::Value>,
}

impl Default for EventLog {
    fn default() -> Self {
        Self {
            schema_version: EVENTS_SCHEMA_VERSION,
            events: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::tests::LEGACY_V1;

    fn snap(id: &str, age_days: i64) -> Snapshot {
        let mut s = parse_snapshot(LEGACY_V1).unwrap();
        s.id = id.into();
        s.created_at = Utc::now() - ChronoDuration::days(age_days);
        s
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn save_is_private_and_atomic() {
        let d = tempfile::tempdir().unwrap();
        let st = Store::new(d.path().join("state"));
        let l = st.lock().unwrap();
        let p = st.save_snapshot(&l, &snap("a1", 0)).unwrap();
        assert_eq!(mode(&p), 0o600);
        assert_eq!(mode(&st.root), 0o700);
        assert_eq!(mode(&st.snapshots_dir()), 0o700);
        // no temp files left behind
        assert_eq!(fs::read_dir(st.snapshots_dir()).unwrap().count(), 1);
        // refuses to overwrite an existing id
        assert!(st.save_snapshot(&l, &snap("a1", 0)).is_err());
    }

    #[test]
    fn refuses_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        fs::write(&target, "x").unwrap();
        let link = d.path().join("link.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(atomic_write(&link, b"y", true).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "x");
        assert!(read_private(&link).is_err());
        let dlink = d.path().join("dirlink");
        std::os::unix::fs::symlink(d.path(), &dlink).unwrap();
        assert!(ensure_private_dir(&dlink).is_err());
    }

    #[test]
    fn retention_by_count_and_age() {
        let d = tempfile::tempdir().unwrap();
        let st = Store::new(d.path().to_path_buf());
        let l = st.lock().unwrap();
        for (i, age) in [100, 5, 4, 3, 2].iter().enumerate() {
            st.save_snapshot(&l, &snap(&format!("s{i}"), *age)).unwrap();
        }
        let r = Retention {
            max_snapshots: 3,
            max_age_days: 90,
            max_events: 10,
        };
        let plan = st.prune_plan(&r, Utc::now());
        let ids: Vec<_> = plan.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["s0", "s1"]);
        assert_eq!(st.prune(&l, &plan).unwrap(), 2);
        assert_eq!(st.list_snapshots().0.len(), 3);
    }

    #[test]
    fn baselines_and_events() {
        let d = tempfile::tempdir().unwrap();
        let st = Store::new(d.path().to_path_buf());
        let l = st.lock().unwrap();
        st.save_baseline(&l, "home", &snap("b", 0), false).unwrap();
        assert!(st.save_baseline(&l, "home", &snap("b", 0), false).is_err());
        st.save_baseline(&l, "home", &snap("b", 0), true).unwrap();
        assert!(st.save_baseline(&l, "../x", &snap("b", 0), true).is_err());
        assert_eq!(
            st.load_baseline("home").unwrap().unwrap().label.as_deref(),
            Some("home")
        );
        assert!(st.delete_baseline(&l, "home").unwrap());
        assert!(st.load_baseline("home").unwrap().is_none());
        st.append_events(&l, (0..5).map(|i| serde_json::json!({"n": i})).collect(), 3)
            .unwrap();
        let log = st.load_events().unwrap();
        assert_eq!(log.events.len(), 3);
        assert_eq!(log.events[0]["n"], 2);
    }

    #[test]
    fn unreadable_files_are_reported_not_hidden() {
        let d = tempfile::tempdir().unwrap();
        let st = Store::new(d.path().to_path_buf());
        ensure_private_dir(&st.snapshots_dir()).unwrap();
        fs::write(st.snapshots_dir().join("bad.json"), "{").unwrap();
        fs::write(
            st.snapshots_dir().join("new.json"),
            r#"{"schema_version":7}"#,
        )
        .unwrap();
        let (ok, errs) = st.list_snapshots();
        assert!(ok.is_empty());
        assert_eq!(errs.len(), 2);
    }
}
