//! Daemon state shared between the D-Bus service and the workers.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::json;

use crate::config::{feeds_dir, Config, Scope};
use crate::guard::{Guard, Notice};
use crate::realtime::Realtime;
use crate::scanner::Scanner;
use crate::schedule::{Depth, Frequency};
use crate::store::{now, FileFinding};
use crate::updater::{FeedState, Progress, PROGRESS_FILE, STATE_FILE};

pub struct Daemon {
    /// Development instance on the session bus: no real-time protection.
    pub session: bool,
    pub started_at: i64,
    cfg: Mutex<Config>,
    pub guard: Arc<Guard>,
    pub scanner: Arc<Scanner>,
    realtime: Mutex<Option<Realtime>>,
    realtime_error: Mutex<String>,
}

/// Runtime overrides persisted in the settings table.
const BOOL_SETTINGS: &[&str] = &["realtime", "block_exec", "auto_quarantine", "behavior_monitor"];

impl Daemon {
    pub fn new(mut cfg: Config, guard: Arc<Guard>, session: bool) -> Arc<Daemon> {
        for key in BOOL_SETTINGS {
            if let Some(v) = guard.store.setting(key).and_then(|v| v.parse::<bool>().ok()) {
                set_cfg_bool(&mut cfg, key, v);
            }
        }
        if let Some(f) = guard.store.setting("scheduled_scan").and_then(|v| Frequency::parse(&v)) {
            cfg.scheduled_scan = f;
        }
        if let Some(d) = guard.store.setting("scheduled_scan_depth").and_then(|v| Depth::parse(&v)) {
            cfg.scheduled_scan_depth = d;
        }
        if session {
            cfg.realtime = false;
        }
        guard.auto_quarantine.store(cfg.auto_quarantine, Ordering::Relaxed);
        Arc::new(Daemon {
            session,
            started_at: now(),
            scanner: Arc::new(Scanner::new(guard.clone())),
            guard,
            cfg: Mutex::new(cfg),
            realtime: Mutex::new(None),
            realtime_error: Mutex::new(String::new()),
        })
    }

    pub fn config(&self) -> Config {
        self.cfg.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn scope(&self) -> Scope {
        Scope::new(&self.config())
    }

    /// Start or stop on-access protection to match the configuration.
    pub fn apply_realtime(&self) {
        let cfg = self.config();
        let mut rt = self.realtime.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(r) = rt.take() {
            r.stop();
        }
        let mut err = self.realtime_error.lock().unwrap_or_else(|p| p.into_inner());
        err.clear();
        if cfg.realtime {
            match Realtime::start(&cfg, self.guard.clone()) {
                Ok(r) => *rt = Some(r),
                Err(e) => {
                    log::error!("real-time protection failed to start: {e}");
                    *err = e.to_string();
                }
            }
        }
        drop((rt, err));
        self.guard.notify(Notice::StatusChanged);
    }

    pub fn set_option(&self, key: &str, value: bool) -> Result<(), String> {
        if !BOOL_SETTINGS.contains(&key) {
            return Err(format!("unknown option {key}"));
        }
        if self.session && key == "realtime" && value {
            return Err("real-time protection needs the system service".into());
        }
        {
            let mut cfg = self.cfg.lock().unwrap_or_else(|p| p.into_inner());
            set_cfg_bool(&mut cfg, key, value);
        }
        self.guard.store.set_setting(key, &value.to_string());
        log::info!("option {key} = {value}");
        match key {
            "auto_quarantine" => {
                self.guard.auto_quarantine.store(value, Ordering::Relaxed);
                self.guard.notify(Notice::StatusChanged);
            }
            // The monitor reads the setting on every pass.
            "behavior_monitor" => self.guard.notify(Notice::StatusChanged),
            _ => self.apply_realtime(),
        }
        Ok(())
    }

    pub fn set_schedule(&self, frequency: &str, depth: &str) -> Result<(), String> {
        let f = Frequency::parse(frequency).ok_or_else(|| format!("unknown frequency {frequency}"))?;
        let d = Depth::parse(depth).ok_or_else(|| format!("unknown scan kind {depth}"))?;
        {
            let mut cfg = self.cfg.lock().unwrap_or_else(|p| p.into_inner());
            cfg.scheduled_scan = f;
            cfg.scheduled_scan_depth = d;
        }
        self.guard.store.set_setting("scheduled_scan", f.as_str());
        self.guard.store.set_setting("scheduled_scan_depth", d.as_str());
        log::info!("scheduled scan: {} {}", f.as_str(), d.as_str());
        self.guard.notify(Notice::StatusChanged);
        Ok(())
    }

    pub fn stop(&self) {
        if let Some(r) = self.realtime.lock().unwrap_or_else(|p| p.into_inner()).take() {
            r.stop();
        }
    }

    /// Close findings whose file no longer exists: a temporary file that was
    /// deleted, a download the user removed. Nothing is left to decide about,
    /// and keeping them "open" would only nag. Cheap: one open per open
    /// finding, and there are few.
    ///
    /// A flagged file that was only *moved* is not gone: its findings follow
    /// it to the new path (found by file handle). Going by the path alone, a
    /// program could make its own warning disappear with one rename, and a
    /// rename is not rescanned (audit QL-F6).
    pub fn sweep_gone(&self) {
        let store = &self.guard.store;
        // Persistence entries and findings recorded without an identity.
        for path in store.open_paths() {
            let gone = matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
            if gone {
                store.resolve_path(&path, "gone");
            }
        }
        let mut seen = std::collections::HashSet::new();
        for f in store.open_content_findings() {
            if f.dev == 0 || !seen.insert((f.path.clone(), f.dev, f.ino)) {
                continue;
            }
            match locate(&f) {
                Located::Here(_) | Located::Unknown => {}
                Located::Moved(_, to) => self.follow(&f, &to),
                Located::Gone => store.resolve_file(&f.path, f.dev, f.ino, "gone"),
            }
        }
    }

    fn follow(&self, f: &FileFinding, to: &Path) {
        log::info!("{}: flagged file moved to {}; its findings follow it", f.path, to.display());
        self.guard.store.move_findings(&f.path, f.dev, f.ino, &to.to_string_lossy());
        self.guard.notify(Notice::StatusChanged);
    }

    pub fn status_json(&self, uid: u32) -> String {
        self.sweep_gone();
        let cfg = self.config();
        let user = (uid != 0).then_some(uid);
        let store = &self.guard.store;
        let sigs = self.guard.engine.signatures();
        let rt = self.realtime.lock().unwrap_or_else(|p| p.into_inner());
        let stats = rt.as_ref().map(|r| {
            json!({
                "exec_checked": r.stats.exec_checked.load(Ordering::Relaxed),
                "exec_blocked": r.stats.exec_blocked.load(Ordering::Relaxed),
                "exec_overflow": r.stats.exec_overflow.load(Ordering::Relaxed),
                "writes_scanned": r.stats.writes_scanned.load(Ordering::Relaxed),
                "writes_dropped": r.stats.dropped.load(Ordering::Relaxed),
                "writes_skipped": r.stats.writes_skipped.load(Ordering::Relaxed),
                "writes_moved": r.stats.writes_moved.load(Ordering::Relaxed),
            })
        });
        let last_scan = store.scans(user, 1).into_iter().next();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "session": self.session,
            "realtime": {
                "enabled": cfg.realtime,
                "active": rt.is_some(),
                "error": *self.realtime_error.lock().unwrap_or_else(|p| p.into_inner()),
                "block_exec": cfg.block_exec,
                "auto_quarantine": cfg.auto_quarantine,
                "behavior_monitor": cfg.behavior_monitor && !self.session,
                "actions_paused": self.guard.actions_paused(),
                "stats": stats,
            },
            "engines": {
                "hashes": sigs.hashes.len(),
                "urls": sigs.urls.len(),
                "yara_rules": sigs.yara.len(),
                "clamav": self.guard.engine.clamd_available(),
            },
            "feeds": FeedState::load(),
            // A signature update running right now, and how far it got.
            "update": Progress::load(),
            "abusech_key_set": crate::config::abusech_key().is_some(),
            "user": {
                "uid": uid,
                "threats_30d": store.threat_count(user, now() - 30 * 24 * 3600),
                "open_findings": store.open_count(user),
                "quarantined": store.quarantine_list(user).len(),
                "last_scan": last_scan,
                "running_scans": self.scanner.running_for(uid),
            },
            "scope": cfg.scope,
            "schedule": crate::schedule::status(self),
        })
        .to_string()
    }

    /// Scan the files of open findings again with the current signatures and
    /// settle the ones that are no longer flagged as "cleared". This is how a
    /// fix to a rule that raised false alarms also withdraws the alarms it
    /// already raised, instead of leaving them for the user to dismiss. Runs
    /// at startup and after every signature reload; there are few findings.
    pub fn recheck_open_findings(&self) {
        use std::os::fd::AsFd;
        let store = &self.guard.store;
        let mut buf = Vec::new();
        let mut cleared = 0;
        for finding in store.open_content_findings() {
            // The flagged file itself, wherever it is now — never whatever
            // took its place at the old path, or replacing a flagged file
            // with a clean one would "clear" the finding (audit QL-F6).
            let (f, path) = match locate(&finding) {
                Located::Here(f) => (f, finding.path.clone()),
                Located::Moved(f, to) => {
                    self.follow(&finding, &to);
                    (f, to.to_string_lossy().into_owned())
                }
                // Gone or unreadable: sweep_gone handles the former.
                Located::Gone | Located::Unknown => continue,
            };
            let detection = &finding.detection;
            let verdict = self.guard.engine.scan_fd(
                f.as_fd(),
                Path::new(&path),
                RECHECK_MAX_SIZE,
                Some(&crate::engine::archive::Limits::ON_DEMAND),
                &mut buf,
            );
            crate::fsutil::trim_buffer(&mut buf);
            if verdict.is_ok_and(|v| v.severity == crate::engine::Severity::Clean) {
                let file = (finding.dev != 0).then_some((finding.dev, finding.ino));
                store.resolve_detection(&path, detection, file, "cleared");
                cleared += 1;
            }
        }
        if cleared > 0 {
            log::info!("{cleared} earlier finding(s) no longer flagged by the current signatures; cleared");
            self.guard.notify(Notice::StatusChanged);
        }
    }

    fn recheck_in_background(self: &Arc<Self>) {
        let me = self.clone();
        let _ = std::thread::Builder::new().name("recheck".into()).spawn(move || {
            crate::fsutil::lower_priority(crate::fsutil::IoPriority::Idle, 19);
            me.recheck_open_findings();
        });
    }

    /// Reload signatures whenever the updater publishes a new state.json, and
    /// tell the app while an update makes progress, so it can show it.
    pub fn watch_feeds(self: &Arc<Self>) {
        self.recheck_in_background();
        let me = self.clone();
        std::thread::Builder::new()
            .name("feed-watch".into())
            .spawn(move || {
                let path = feeds_dir().join(STATE_FILE);
                let progress = feeds_dir().join(PROGRESS_FILE);
                let mut last = mtime(&path);
                let mut last_progress = mtime(&progress);
                let mut last_prune = std::time::Instant::now();
                loop {
                    if last_prune.elapsed() >= Duration::from_secs(6 * 3600) {
                        last_prune = std::time::Instant::now();
                        me.guard.store.prune();
                    }
                    // Two stats every 2 s: cheap, and progress shows promptly.
                    std::thread::sleep(Duration::from_secs(2));
                    let p = mtime(&progress);
                    if p != last_progress {
                        last_progress = p;
                        me.guard.notify(Notice::StatusChanged);
                    }
                    let m = mtime(&path);
                    if m != last {
                        last = m;
                        log::info!("feeds changed; reloading signatures");
                        me.guard.engine.reload();
                        me.guard.notify(Notice::StatusChanged);
                        me.recheck_open_findings();
                    }
                }
            })
            .expect("spawn feed watcher");
    }
}

/// Where the flagged file of a finding is now.
enum Located {
    /// At its recorded path (opened).
    Here(File),
    /// Elsewhere: opened, with its current path.
    Moved(File, PathBuf),
    /// No longer exists (or, without a handle, can no longer be found: the
    /// path holds some other file now).
    Gone,
    /// Can't tell (unreadable, odd file type): leave the finding alone.
    Unknown,
}

fn locate(f: &FileFinding) -> Located {
    use std::os::fd::AsFd;
    use std::os::unix::fs::OpenOptionsExt;
    let at_path = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&f.path);
    let missing = match &at_path {
        Ok(file) => match crate::fsutil::fstat(file.as_fd()) {
            Ok(st) if (st.st_mode & libc::S_IFMT) != libc::S_IFREG => return Located::Unknown,
            Ok(st) if f.dev == 0 || (st.st_dev, st.st_ino) == (f.dev, f.ino) => {
                return Located::Here(at_path.unwrap());
            }
            Ok(_) => true, // another file at that path now
            Err(_) => return Located::Unknown,
        },
        Err(e) => match e.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR) => true,
            // ELOOP: a symlink now — the flagged file is not at the path.
            Some(libc::ELOOP) => f.dev != 0,
            _ => return Located::Unknown,
        },
    };
    if !missing || f.dev == 0 {
        return if missing { Located::Gone } else { Located::Unknown };
    }
    let Some(h) = crate::fhandle::Handle::decode(&f.fh) else { return Located::Gone };
    let Some(file) = crate::fhandle::open(&h, f.dev) else { return Located::Gone };
    let Ok(st) = crate::fsutil::fstat(file.as_fd()) else { return Located::Unknown };
    if st.st_ino != f.ino || (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Located::Gone;
    }
    match crate::fsutil::fd_path(file.as_fd()) {
        Some(to) if to.is_absolute() && to != Path::new(&f.path) => Located::Moved(file, to),
        Some(_) => Located::Here(file),
        None => Located::Unknown,
    }
}

/// Files of findings are rechecked up to this size.
const RECHECK_MAX_SIZE: u64 = 100 * 1024 * 1024;

fn set_cfg_bool(cfg: &mut Config, key: &str, v: bool) {
    match key {
        "realtime" => cfg.realtime = v,
        "block_exec" => cfg.block_exec = v,
        "auto_quarantine" => cfg.auto_quarantine = v,
        "behavior_monitor" => cfg.behavior_monitor = v,
        _ => {}
    }
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// The uid owning the home directory `path` lies in (/home/<name>/... or
/// /root/...), if it lies in one.
pub fn home_owner(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut comps = path.components();
    comps.next()?; // "/"
    let top = comps.next()?.as_os_str().to_str()?;
    let home: PathBuf = match top {
        "root" => PathBuf::from("/root"),
        "home" => Path::new("/home").join(comps.next()?.as_os_str()),
        // Each user's runtime directory is as private as their home.
        "run" if comps.next()?.as_os_str() == "user" => Path::new("/run/user").join(comps.next()?.as_os_str()),
        _ => return None,
    };
    std::fs::metadata(home).ok().map(|m| m.uid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    fn identify(path: &Path, detection: &str) -> FileFinding {
        let f = File::open(path).unwrap();
        let st = crate::fsutil::fstat(f.as_fd()).unwrap();
        FileFinding {
            path: path.to_string_lossy().into_owned(),
            detection: detection.into(),
            dev: st.st_dev,
            ino: st.st_ino,
            fh: crate::fhandle::handle_of(f.as_fd()).map(|h| h.encode()).unwrap_or_default(),
        }
    }

    #[test]
    fn findings_locate_the_flagged_file_not_whatever_is_at_its_path() {
        let dir = std::env::temp_dir().join(format!("qlam-locate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("flagged");
        std::fs::write(&p, b"bad").unwrap();
        let f = identify(&p, "R");
        assert!(matches!(locate(&f), Located::Here(_)), "in place");

        // Moved away and a clean file put in its place: the clean file must
        // not stand in for it (it would be "cleared" on recheck).
        let moved = dir.join(".hidden");
        std::fs::rename(&p, &moved).unwrap();
        std::fs::write(&p, b"clean").unwrap();
        let root = unsafe { libc::geteuid() } == 0;
        match locate(&f) {
            Located::Moved(_, to) => {
                assert!(root);
                assert_eq!(to, std::fs::canonicalize(&moved).unwrap());
            }
            // Unprivileged, the handle can't be opened: the flagged file
            // is not found, but the replacement is still not taken for it.
            Located::Gone => assert!(!root || f.fh.is_empty(), "root should follow the move"),
            Located::Here(_) => panic!("the replacement was taken for the flagged file"),
            Located::Unknown => panic!("unknown"),
        }

        // Really deleted.
        std::fs::remove_file(&moved).unwrap();
        std::fs::remove_file(&p).unwrap();
        assert!(matches!(locate(&f), Located::Gone));

        // A finding with no identity (recorded before 2.2.6) is by path.
        std::fs::write(&p, b"x").unwrap();
        let legacy = FileFinding { dev: 0, ino: 0, fh: String::new(), ..f.clone() };
        assert!(matches!(locate(&legacy), Located::Here(_)));
        std::fs::remove_file(&p).unwrap();
        assert!(matches!(locate(&legacy), Located::Gone));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
