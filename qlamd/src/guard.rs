//! What happens after a detection, shared by on-access and on-demand scanning.
//!
//! Qlam's policy is warn first. The only automatic actions are:
//!   - denying execution of a *confirmed* detection (an exact known-malware
//!     hash), which changes nothing on disk;
//!   - quarantining confirmed detections, only if the admin turned
//!     auto-quarantine on (off by default).
//!
//! Everything else — pattern matches, heuristics, persistence findings — is a
//! warning, and the user decides: quarantine it, or trust it.
//!
//! On top of that, a safety brake: if automatic actions suddenly spike (a bad
//! signature update is the likely cause, not an outbreak on a desktop), they
//! pause and the user is told, instead of Qlam blocking half the system.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::Sender;

use crate::engine::{Engine, Severity, Verdict};
use crate::fsutil;
use crate::quarantine;
use crate::store::{now, Event, Store};

/// More automatic actions than this within `BRAKE_WINDOW` pauses them.
const BRAKE_LIMIT: usize = 10;
const BRAKE_WINDOW: Duration = Duration::from_secs(10 * 60);
const BRAKE_PAUSE: Duration = Duration::from_secs(60 * 60);

/// Messages for the D-Bus side to turn into signals.
#[derive(Debug, Clone)]
pub enum Notice {
    Threat(Event),
    StatusChanged,
    ScanProgress { id: String, files: u64, detections: u64 },
    ScanFinished { id: String },
}

#[derive(Debug, Clone, Copy)]
pub enum Trigger {
    /// Execution was attempted; `blocked` says whether we denied it.
    Exec { pid: i32, blocked: bool },
    /// File was just written.
    Write { pid: i32 },
    /// On-demand scan.
    Scan,
}

#[derive(Default)]
struct Brake {
    recent: VecDeque<Instant>,
    paused_until: Option<Instant>,
}

pub struct Guard {
    pub engine: Engine,
    pub store: Arc<Store>,
    pub notices: Sender<Notice>,
    pub auto_quarantine: AtomicBool,
    brake: Mutex<Brake>,
    /// Files already reported by on-access scanning, so a file that is run
    /// or rewritten repeatedly produces one alert, not one per access.
    reported: Mutex<Reported>,
    /// Caps how fast findings reach the database and the desktop.
    flood: Mutex<Flood>,
}

impl Guard {
    pub fn new(engine: Engine, store: Arc<Store>, notices: Sender<Notice>, auto_quarantine: bool) -> Guard {
        Guard {
            engine,
            store,
            notices,
            auto_quarantine: AtomicBool::new(auto_quarantine),
            brake: Mutex::new(Brake::default()),
            reported: Mutex::new(Reported::default()),
            flood: Mutex::new(Flood::default()),
        }
    }

    pub fn notify(&self, n: Notice) {
        let _ = self.notices.try_send(n);
    }

    // ── Safety brake ─────────────────────────────────────────────────────

    /// Whether automatic actions are currently allowed.
    pub fn may_act(&self) -> bool {
        let mut b = self.brake.lock().unwrap_or_else(|p| p.into_inner());
        match b.paused_until {
            Some(t) if Instant::now() < t => false,
            Some(_) => {
                b.paused_until = None;
                b.recent.clear();
                true
            }
            None => true,
        }
    }

    pub fn actions_paused(&self) -> bool {
        !self.may_act()
    }

    /// Count an automatic action; trips the brake when they spike.
    pub fn record_action(&self) {
        let tripped = {
            let mut b = self.brake.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            b.recent.push_back(now);
            while b.recent.front().is_some_and(|t| now.duration_since(*t) > BRAKE_WINDOW) {
                b.recent.pop_front();
            }
            if b.recent.len() > BRAKE_LIMIT && b.paused_until.is_none() {
                b.paused_until = Some(now + BRAKE_PAUSE);
                true
            } else {
                false
            }
        };
        if tripped {
            log::error!("unusually many automatic actions; pausing them for an hour");
            let mut ev = Event {
                ts: now(),
                kind: "safety-pause".into(),
                severity: "info".into(),
                detection: "Qlam.SafetyPause".into(),
                action: "Automatic blocking paused for 1 hour after an unusual number of detections. \
                         Detections are still reported. This usually means a faulty signature update."
                    .into(),
                ..Default::default()
            };
            ev.id = self.store.add_event(&ev);
            self.notify(Notice::Threat(ev));
            self.notify(Notice::StatusChanged);
        }
    }

    // ── Detections ───────────────────────────────────────────────────────

    /// Record (and, for confirmed detections, act on) a non-clean verdict for
    /// the file open on `fd`.
    pub fn handle(&self, fd: BorrowedFd<'_>, path: &Path, verdict: &Verdict, trigger: Trigger) -> Option<Event> {
        if verdict.severity == Severity::Clean {
            return None;
        }
        if !matches!(trigger, Trigger::Scan) && !self.first_report(fd, &verdict.sha256) {
            return None;
        }

        let (pid, blocked) = match trigger {
            Trigger::Exec { pid, blocked } => (pid, blocked),
            Trigger::Write { pid } => (pid, false),
            Trigger::Scan => (0, false),
        };
        let mut ev = Event {
            ts: now(),
            path: path.to_string_lossy().into_owned(),
            uid: fsutil::fstat(fd).map(|s| s.st_uid).unwrap_or(0),
            // Who the file is, not just where it was: see Daemon::sweep_gone.
            dev: fsutil::fstat(fd).map(|s| s.st_dev).unwrap_or(0),
            ino: fsutil::fstat(fd).map(|s| s.st_ino).unwrap_or(0),
            fh: crate::fhandle::handle_of(fd).map(|h| h.encode()).unwrap_or_default(),
            severity: if verdict.is_malicious() { "malicious" } else { "suspicious" }.into(),
            confirmed: verdict.is_confirmed(),
            detection: verdict.name.clone(),
            engine: verdict.engine.clone(),
            sha256: verdict.sha256.clone(),
            process: fsutil::process_label(pid),
            ..Default::default()
        };
        // Attribute exec attempts to the user who ran it, when that's not root.
        if let Trigger::Exec { pid, .. } = trigger {
            if let Some(uid) = fsutil::process_uid(pid).filter(|u| *u != 0) {
                ev.uid = uid;
            }
        }

        let mut action = Vec::new();
        if blocked {
            action.push("execution blocked".to_string());
        }
        let system_file = fsutil::is_system_file(fd, path);
        let auto_q = verdict.is_confirmed() && self.auto_quarantine.load(Ordering::Relaxed)
            && self.may_act() && !system_file;
        if auto_q {
            self.record_action();
            match quarantine::quarantine(&self.store, fd, path, verdict, &verdict.sha256) {
                Ok(_) => {
                    action.push("moved to quarantine".into());
                    ev.kind = "quarantined".into();
                    ev.resolution = "quarantined".into();
                }
                Err(e) => {
                    action.push(format!("could not be quarantined ({e}); the file was left as it was"));
                    ev.kind = "warning".into();
                }
            }
        } else {
            if system_file && verdict.is_confirmed() {
                action.push("a root-owned system file: never blocked or quarantined automatically \
                             (a wrong signature update is the likelier cause)".into());
            }
            action.push("no changes made; review in Qlam".into());
            ev.kind = if blocked {
                "blocked"
            } else if verdict.is_malicious() {
                "warning"
            } else {
                "suspicious"
            }
            .into();
        }
        if blocked && ev.kind == "quarantined" {
            ev.kind = "blocked".into();
        }
        ev.action = action.join(", ");

        log::warn!("{}: {} [{}] -> {}", ev.path, ev.detection, ev.engine, ev.action);
        // A detection about a file is always recorded (each is one file,
        // and the user must be able to act on it), but past the flood limit
        // it no longer pops up a notification.
        let loud = self.flood.lock().unwrap_or_else(|p| p.into_inner()).admit(ev.uid, Instant::now());
        ev.id = self.store.add_event(&ev);
        if loud {
            self.notify(Notice::Threat(ev.clone()));
        } else {
            self.notify(Notice::StatusChanged);
        }
        Some(ev)
    }

    /// Record a finding that isn't about a file's content, e.g. a persistence
    /// entry in a config file. Always a warning; skipped if the user already
    /// said to trust it.
    pub fn report_finding(&self, path: &Path, uid: u32, name: &str, detail: &str) -> Option<Event> {
        self.report_observation(Observation {
            path: path.to_path_buf(),
            uid,
            pid: 0,
            kind: "persistence",
            engine: "persistence",
            name,
            detail,
            severity: "suspicious",
        })
    }

    /// Record something seen rather than scanned: a startup entry, a
    /// process's behaviour, a sign of a rootkit. Never acted on; skipped if
    /// the user already said to trust it.
    pub fn report_observation(&self, o: Observation<'_>) -> Option<Event> {
        let path_s = o.path.to_string_lossy().into_owned();
        if self.store.is_allowlisted_for(Some(o.uid), &finding_key(&path_s, o.name)) {
            return None;
        }
        // Observations cost the observed nothing to produce: a loop starting
        // a program from a hidden temp folder made one event (and one
        // desktop notification) per process (audit QL-F8). The same thing
        // about the same program is reported once an hour, and past the
        // flood limit observations are dropped (and logged) instead of
        // filling the database.
        {
            let mut flood = self.flood.lock().unwrap_or_else(|p| p.into_inner());
            let now = Instant::now();
            if !flood.fresh(o.uid, o.name, &path_s, now) {
                return None;
            }
            // Signs of a rootkit are never dropped: flooding first must not
            // hide one.
            if !flood.admit(o.uid, now) && o.kind != "rootkit" {
                return None;
            }
        }
        let mut ev = Event {
            ts: now(),
            kind: o.kind.into(),
            path: path_s,
            uid: o.uid,
            severity: o.severity.into(),
            detection: o.name.into(),
            engine: o.engine.into(),
            process: fsutil::process_label(o.pid),
            action: format!("no changes made: {}", o.detail),
            ..Default::default()
        };
        log::warn!("{}: {} ({})", ev.path, ev.detection, o.detail);
        ev.id = self.store.add_event(&ev);
        self.notify(Notice::Threat(ev.clone()));
        Some(ev)
    }

    // ── User decisions ───────────────────────────────────────────────────

    /// Quarantine the file an event is about, at the user's request. The file
    /// must still have the content that was detected: whatever sits at that
    /// path now may be something else entirely.
    ///
    /// `owner`: the file must belong to this uid (None: anyone's, for root
    /// or an admin-authorised call). Checked on the opened file itself: an
    /// event's uid is who *ran* a file for exec events, so going by the
    /// event let any user who ran someone else's flagged file remove it
    /// without that user or an admin agreeing (audit QL-F5).
    pub fn quarantine_event(&self, ev: &Event, owner: Option<u32>) -> io::Result<()> {
        if ev.sha256.is_empty() {
            return Err(io::Error::other("this finding is not about a file's content"));
        }
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(&ev.path)?;
        if let Some(owner) = owner {
            if fsutil::fstat(file.as_fd())?.st_uid != owner {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, NOT_OWNER));
            }
        }
        // Content is checked against ev.sha256 by quarantine() itself, on the
        // very bytes it stores.
        let verdict = Verdict {
            severity: if ev.severity == "malicious" { Severity::Malicious } else { Severity::Suspicious },
            confirmed: ev.confirmed,
            name: ev.detection.clone(),
            engine: ev.engine.clone(),
            sha256: ev.sha256.clone(),
        };
        quarantine::quarantine(&self.store, file.as_fd(), Path::new(&ev.path), &verdict, &ev.sha256)?;
        self.store.resolve(ev, "quarantined");
        let mut done = ev.clone();
        done.ts = now();
        done.kind = "quarantined".into();
        done.resolution = "quarantined".into();
        done.action = "moved to quarantine at the user's request".into();
        done.id = self.store.add_event(&done);
        self.notify(Notice::Threat(done));
        Ok(())
    }

    /// "I trust this": never flag this content (or this persistence entry)
    /// again.
    pub fn trust_event(&self, ev: &Event, caller: u32) {
        let key = if ev.sha256.is_empty() { finding_key(&ev.path, &ev.detection) } else { ev.sha256.clone() };
        // Scoped to the caller: a non-admin's trust covers their own files
        // only (see Store::user_key); root's stays system-wide.
        self.store.allowlist_add(&Store::user_key(caller, &key),
                                 &format!("trusted by uid {caller}: {} ({})", ev.path, ev.detection));
        self.store.resolve_scoped(ev, "trusted", (caller != 0).then_some(caller));
        self.notify(Notice::StatusChanged);
        self.reported.lock().unwrap_or_else(|p| p.into_inner()).forget(&ev.sha256);
    }

    fn first_report(&self, fd: BorrowedFd<'_>, sha256: &str) -> bool {
        let generation = self.engine.signatures().generation;
        let (dev, ino) = fsutil::fstat(fd).map(|st| (st.st_dev, st.st_ino)).unwrap_or((0, 0));
        self.reported.lock().unwrap_or_else(|p| p.into_inner()).first(sha256, dev, ino, generation)
    }
}

/// Which files on-access scanning has already reported, per signature
/// generation.
///
/// Keyed by the content AND the file (device, inode). Keyed by the hash
/// alone, one alert silenced every later copy of the same malware until the
/// next signature update: downloading it again after quarantining it,
/// another user downloading it, or a second copy elsewhere raised nothing
/// at all, and auto-quarantine never ran for them (audit QL-F2). The same
/// file run or rewritten over and over is still reported once.
#[derive(Default)]
struct Reported {
    seen: HashMap<(String, u64, u64), u64>,
}

impl Reported {
    const MAX: usize = 10_000;

    /// True the first time this file with this content is seen under
    /// `generation`.
    fn first(&mut self, sha256: &str, dev: u64, ino: u64, generation: u64) -> bool {
        if self.seen.len() > Self::MAX {
            self.seen.clear();
        }
        self.seen.insert((sha256.to_string(), dev, ino), generation) != Some(generation)
    }

    /// The user trusted this content: report it afresh if it is ever
    /// flagged again (the allowlist decides whether it is).
    fn forget(&mut self, sha256: &str) {
        self.seen.retain(|(s, _, _), _| s != sha256);
    }
}

#[cfg(test)]
mod tests {
    use super::Reported;
    use super::*;

    #[test]
    fn only_the_owner_may_quarantine_without_an_admin() {
        let dir = std::env::temp_dir().join(format!("qlam-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("theirs");
        std::fs::write(&p, b"flagged").unwrap();
        let store = Arc::new(Store::in_memory());
        let (tx, _rx) = crossbeam_channel::bounded(16);
        let engine = Engine::new("/nonexistent/clamd.ctl", store.clone());
        let guard = Guard::new(engine, store, tx, false);
        let me = unsafe { libc::geteuid() };
        // An exec event is recorded for whoever ran the file: another uid.
        let ev = Event { path: p.to_string_lossy().into_owned(), uid: me + 1, sha256: "ab".into(),
                         ..Default::default() };
        let e = guard.quarantine_event(&ev, Some(me + 1)).unwrap_err();
        assert_eq!((e.kind(), e.to_string()), (io::ErrorKind::PermissionDenied, NOT_OWNER.to_string()));
        assert_eq!(std::fs::read(&p).unwrap(), b"flagged", "left as it was");
        // The owner passes the check (and then fails on the hash, harmlessly).
        let e = guard.quarantine_event(&ev, Some(me)).unwrap_err();
        assert_ne!(e.to_string(), NOT_OWNER);
        assert!(p.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn floods_are_capped_per_user() {
        let mut f = Flood::default();
        let t0 = Instant::now();
        for _ in 0..FLOOD_LIMIT {
            assert!(f.admit(1000, t0));
        }
        assert!(!f.admit(1000, t0), "over the limit");
        assert!(f.admit(1001, t0), "other users are not affected");
        assert!(f.admit(1000, t0 + FLOOD_WINDOW + Duration::from_secs(1)), "the window moves on");
    }

    #[test]
    fn the_same_observation_repeats_at_most_hourly() {
        let mut f = Flood::default();
        let t0 = Instant::now();
        assert!(f.fresh(1000, "Qlam.Behavior.HiddenTemp", "/tmp/.x/a", t0));
        assert!(!f.fresh(1000, "Qlam.Behavior.HiddenTemp", "/tmp/.x/a", t0 + Duration::from_secs(5)), "next pid");
        assert!(f.fresh(1000, "Qlam.Behavior.HiddenTemp", "/tmp/.x/b", t0), "another program");
        assert!(f.fresh(1001, "Qlam.Behavior.HiddenTemp", "/tmp/.x/a", t0), "another user");
        assert!(f.fresh(1000, "Qlam.Behavior.HiddenTemp", "/tmp/.x/a", t0 + REPEAT_EVERY), "an hour later");
    }

    #[test]
    fn each_copy_is_reported_once_per_generation() {
        let mut r = Reported::default();
        assert!(r.first("aa", 1, 10, 1));
        assert!(!r.first("aa", 1, 10, 1), "same file again: no second alert");
        assert!(r.first("aa", 1, 11, 1), "another copy (a new download) is reported");
        assert!(r.first("aa", 2, 10, 1), "same inode number on another disk is another file");
        assert!(r.first("aa", 1, 10, 2), "reported again after a signature update");
        assert!(r.first("bb", 1, 10, 2), "the same file with new content");
        r.forget("aa");
        assert!(r.first("aa", 1, 10, 2));
        assert!(!r.first("bb", 1, 10, 2), "forgetting one hash keeps the others");
    }
}

/// Something seen rather than scanned; see `Guard::report_observation`.
pub struct Observation<'a> {
    pub path: std::path::PathBuf,
    pub uid: u32,
    /// The process it's about, or 0.
    pub pid: i32,
    /// Event kind: "persistence", "behavior" or "rootkit".
    pub kind: &'a str,
    pub engine: &'a str,
    pub name: &'a str,
    pub detail: &'a str,
    /// "malicious" or "suspicious".
    pub severity: &'a str,
}

/// Findings for one uid within [`FLOOD_WINDOW`] beyond which they stop
/// notifying (file detections) or are dropped (observations).
const FLOOD_LIMIT: usize = 50;
const FLOOD_WINDOW: Duration = Duration::from_secs(10 * 60);
/// The same observation about the same program is repeated at most this often.
const REPEAT_EVERY: Duration = Duration::from_secs(60 * 60);

#[derive(Default)]
struct Flood {
    per_uid: HashMap<u32, VecDeque<Instant>>,
    warned: HashMap<u32, Instant>,
    seen: HashMap<(u32, String, String), Instant>,
}

impl Flood {
    /// Count a finding for `uid`; false once the uid is over the limit.
    fn admit(&mut self, uid: u32, now: Instant) -> bool {
        let q = self.per_uid.entry(uid).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) > FLOOD_WINDOW) {
            q.pop_front();
        }
        if q.len() >= FLOOD_LIMIT {
            let warn = self.warned.get(&uid).is_none_or(|t| now.duration_since(*t) > FLOOD_WINDOW);
            if warn {
                self.warned.insert(uid, now);
                log::warn!("uid {uid}: more than {FLOOD_LIMIT} findings in {} minutes; \
                            notifications paused and further observations dropped for now",
                           FLOOD_WINDOW.as_secs() / 60);
            }
            return false;
        }
        q.push_back(now);
        true
    }

    /// False if this observation about this program was reported within
    /// [`REPEAT_EVERY`].
    fn fresh(&mut self, uid: u32, name: &str, path: &str, now: Instant) -> bool {
        if self.seen.len() > 10_000 {
            self.seen.retain(|_, t| now.duration_since(*t) < REPEAT_EVERY);
        }
        let key = (uid, name.to_string(), path.to_string());
        match self.seen.get(&key) {
            Some(t) if now.duration_since(*t) < REPEAT_EVERY => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }
}

/// Error text of [`Guard::quarantine_event`] for another user's file.
pub const NOT_OWNER: &str = "this file belongs to another user";

/// Allowlist key for a content-less finding.
fn finding_key(path: &str, name: &str) -> String {
    format!("finding:{name}:{path}")
}
