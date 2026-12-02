//! Persistent state: detection events, quarantine index, scan history,
//! allowlist and runtime settings, in one SQLite database under
//! /var/lib/qlam (root-only, so none of it is user-editable input).

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Event {
    pub id: i64,
    pub ts: i64,
    /// "blocked", "quarantined", "warning", "suspicious", "persistence",
    /// "behavior", "rootkit",
    /// "safety-pause".
    pub kind: String,
    pub path: String,
    /// Owner of the file (or of the process, for exec events).
    pub uid: u32,
    pub severity: String,
    /// Exact identification (hash match), not a pattern match.
    pub confirmed: bool,
    pub detection: String,
    pub engine: String,
    pub sha256: String,
    /// Process that triggered it, when known ("firefox[1234]").
    pub process: String,
    /// What was done, in words, e.g. "execution blocked, moved to quarantine".
    pub action: String,
    /// How it was settled: "" (open), "quarantined" or "trusted" by the
    /// user, "gone" when the file no longer exists, or "cleared" when the
    /// current signatures no longer flag it.
    pub resolution: String,
    /// Identity of the flagged file (0/""): device, inode and kernel file
    /// handle (see fhandle.rs), so the finding can follow the file when it
    /// is moved instead of closing as "gone". Never sent to clients.
    #[serde(skip)]
    pub dev: u64,
    #[serde(skip)]
    pub ino: u64,
    #[serde(skip)]
    pub fh: String,
}

/// An open finding about a file's content, with the file's identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileFinding {
    pub path: String,
    pub detection: String,
    /// 0 when unknown (findings from before 2.2.6): path-only.
    pub dev: u64,
    pub ino: u64,
    pub fh: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantineItem {
    pub id: String,
    pub ts: i64,
    pub original_path: String,
    pub sha256: String,
    pub size: i64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub detection: String,
    pub engine: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanRecord {
    pub id: String,
    pub uid: u32,
    pub kind: String,
    pub targets: Vec<String>,
    pub started: i64,
    pub finished: i64,
    pub files: i64,
    pub detections: i64,
    pub suspicious: i64,
    pub errors: i64,
    /// "running", "finished", "cancelled", "failed".
    pub status: String,
}

pub struct Store {
    db: Mutex<Connection>,
    allow: RwLock<HashSet<String>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL, uid INTEGER NOT NULL,
    severity TEXT NOT NULL, confirmed INTEGER NOT NULL, detection TEXT NOT NULL, engine TEXT NOT NULL,
    sha256 TEXT NOT NULL, process TEXT NOT NULL, action TEXT NOT NULL,
    resolution TEXT NOT NULL DEFAULT '',
    dev INTEGER NOT NULL DEFAULT 0, ino INTEGER NOT NULL DEFAULT 0, fh TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS events_uid_ts ON events(uid, ts);
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY, ts INTEGER NOT NULL, original_path TEXT NOT NULL,
    sha256 TEXT NOT NULL, size INTEGER NOT NULL, uid INTEGER NOT NULL,
    gid INTEGER NOT NULL, mode INTEGER NOT NULL, detection TEXT NOT NULL, engine TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY, uid INTEGER NOT NULL, kind TEXT NOT NULL, targets TEXT NOT NULL,
    started INTEGER NOT NULL, finished INTEGER NOT NULL, files INTEGER NOT NULL,
    detections INTEGER NOT NULL, suspicious INTEGER NOT NULL, errors INTEGER NOT NULL,
    status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS allowlist (sha256 TEXT PRIMARY KEY, ts INTEGER NOT NULL, note TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
";

/// Events older than this are pruned at startup.
const EVENT_RETENTION_SECS: i64 = 180 * 24 * 3600;

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Store> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        db.execute_batch(SCHEMA)?;
        // Databases created before the resolution column existed.
        let _ = db.execute("ALTER TABLE events ADD COLUMN resolution TEXT NOT NULL DEFAULT ''", []);
        // ... and before file identities were recorded (2.2.6).
        let _ = db.execute("ALTER TABLE events ADD COLUMN dev INTEGER NOT NULL DEFAULT 0", []);
        let _ = db.execute("ALTER TABLE events ADD COLUMN ino INTEGER NOT NULL DEFAULT 0", []);
        let _ = db.execute("ALTER TABLE events ADD COLUMN fh TEXT NOT NULL DEFAULT ''", []);
        db.execute("DELETE FROM events WHERE ts < ?1", params![now() - EVENT_RETENTION_SECS])?;
        // (and every few hours while running: see Store::prune)
        // A scan still "running" at startup died with the previous process.
        db.execute("UPDATE scans SET status = 'failed' WHERE status = 'running'", [])?;
        let allow = {
            let mut stmt = db.prepare("SELECT sha256 FROM allowlist")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<HashSet<_>, _>>()?
        };
        Ok(Store { db: Mutex::new(db), allow: RwLock::new(allow) })
    }

    /// Drop events past the retention period. At startup and periodically:
    /// a daemon that runs for months must not keep them all.
    pub fn prune(&self) {
        if let Err(e) = self.conn().execute("DELETE FROM events WHERE ts < ?1", params![now() - EVENT_RETENTION_SECS]) {
            log::error!("prune: {e}");
        }
    }

    pub fn in_memory() -> Store {
        let db = Connection::open_in_memory().expect("sqlite in memory");
        db.execute_batch(SCHEMA).expect("schema");
        Store { db: Mutex::new(db), allow: RwLock::new(HashSet::new()) }
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ── Allowlist ────────────────────────────────────────────────────────

    pub fn is_allowlisted(&self, sha256: &str) -> bool {
        self.allow.read().unwrap_or_else(|p| p.into_inner()).contains(sha256)
    }

    /// Allowlist key for a decision made by `uid`. Root's decisions are
    /// system-wide (bare key); anyone else's only cover files that user owns.
    /// A per-user "trust" used to write the bare hash, which every later scan
    /// of every user — and the realtime exec check — consulted first.
    pub fn user_key(uid: u32, key: &str) -> String {
        if uid == 0 { key.to_string() } else { format!("u{uid}:{key}") }
    }

    /// True if `key` is allowlisted system-wide or by `owner` (the uid that
    /// owns the file or finding being judged).
    pub fn is_allowlisted_for(&self, owner: Option<u32>, key: &str) -> bool {
        self.is_allowlisted(key)
            || owner.is_some_and(|u| u != 0 && self.is_allowlisted(&Self::user_key(u, key)))
    }

    pub fn allowlist_add(&self, sha256: &str, note: &str) {
        let r = self.conn().execute(
            "INSERT OR REPLACE INTO allowlist (sha256, ts, note) VALUES (?1, ?2, ?3)",
            params![sha256, now(), note],
        );
        if let Err(e) = r {
            log::error!("allowlist: {e}");
        }
        self.allow.write().unwrap_or_else(|p| p.into_inner()).insert(sha256.to_string());
    }

    // ── Events ───────────────────────────────────────────────────────────

    pub fn add_event(&self, e: &Event) -> i64 {
        let db = self.conn();
        let r = db.execute(
            "INSERT INTO events (ts, kind, path, uid, severity, confirmed, detection, engine, sha256, process, action,
                                 dev, ino, fh)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![e.ts, e.kind, e.path, e.uid, e.severity, e.confirmed, e.detection, e.engine, e.sha256, e.process, e.action,
                    e.dev as i64, e.ino as i64, e.fh],
        );
        match r {
            Ok(_) => db.last_insert_rowid(),
            Err(err) => {
                log::error!("event insert: {err}");
                0
            }
        }
    }

    /// `uid = None` lists everyone's events (admin view).
    pub fn events(&self, uid: Option<u32>, limit: u32) -> Vec<Event> {
        let db = self.conn();
        let sql = format!("SELECT {EVENT_COLS} FROM events WHERE (?1 IS NULL OR uid = ?1) ORDER BY id DESC LIMIT ?2");
        let Ok(mut stmt) = db.prepare(&sql) else { return Vec::new() };
        let rows = stmt.query_map(params![uid, limit], row_to_event);
        rows.map(|it| it.flatten().collect()).unwrap_or_default()
    }

    pub fn event(&self, id: i64) -> Option<Event> {
        let sql = format!("SELECT {EVENT_COLS} FROM events WHERE id = ?1");
        self.conn().query_row(&sql, params![id], row_to_event).optional().ok().flatten()
    }

    pub fn threat_count(&self, uid: Option<u32>, since: i64) -> i64 {
        self.conn()
            .query_row(
                "SELECT COUNT(*) FROM events WHERE (?1 IS NULL OR uid = ?1) AND ts >= ?2
                 AND severity = 'malicious'",
                params![uid, since],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    /// Findings the user hasn't settled yet (one per file and detection).
    pub fn open_count(&self, uid: Option<u32>) -> i64 {
        self.conn()
            .query_row(
                "SELECT COUNT(*) FROM (SELECT DISTINCT path, detection FROM events
                 WHERE (?1 IS NULL OR uid = ?1) AND resolution = ''
                 AND kind IN ('blocked', 'warning', 'suspicious', 'persistence', 'behavior', 'rootkit'))",
                params![uid],
                |r| r.get(0),
            )
            .unwrap_or(0)
    }

    /// Settle every open finding about the same content (or, for content-less
    /// findings, the same path and detection) as `ev`.
    pub fn resolve(&self, ev: &Event, resolution: &str) {
        self.resolve_scoped(ev, resolution, None)
    }

    /// Like [`resolve`], but limited to `uid`'s own events when given. A user
    /// settling their finding must not mark other users' open findings with
    /// the same hash as handled.
    pub fn resolve_scoped(&self, ev: &Event, resolution: &str, uid: Option<u32>) {
        if let Some(uid) = uid {
            let r = if ev.sha256.is_empty() {
                self.conn().execute(
                    "UPDATE events SET resolution = ?1 WHERE resolution = '' AND path = ?2 AND detection = ?3 AND uid = ?4",
                    params![resolution, ev.path, ev.detection, uid],
                )
            } else {
                self.conn().execute(
                    "UPDATE events SET resolution = ?1 WHERE resolution = '' AND sha256 = ?2 AND uid = ?3",
                    params![resolution, ev.sha256, uid],
                )
            };
            if let Err(e) = r {
                log::error!("resolve: {e}");
            }
            return;
        }
        let r = if ev.sha256.is_empty() {
            self.conn().execute(
                "UPDATE events SET resolution = ?1 WHERE resolution = '' AND path = ?2 AND detection = ?3",
                params![resolution, ev.path, ev.detection],
            )
        } else {
            self.conn().execute(
                "UPDATE events SET resolution = ?1 WHERE resolution = '' AND sha256 = ?2",
                params![resolution, ev.sha256],
            )
        };
        if let Err(e) = r {
            log::error!("resolve: {e}");
        }
    }

    /// Paths of open findings, one per path.
    /// Paths of open findings about files. Not behaviour and rootkit
    /// findings: those are about a process or the system, and the "file"
    /// may never have existed on disk (a memory-only program).
    pub fn open_paths(&self) -> Vec<String> {
        let db = self.conn();
        let Ok(mut stmt) = db.prepare(
            "SELECT DISTINCT path FROM events WHERE resolution = ''
             AND kind IN ('blocked', 'warning', 'suspicious', 'persistence')
             AND (sha256 = '' OR dev = 0)",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| r.get::<_, String>(0));
        rows.map(|it| it.flatten().collect()).unwrap_or_default()
    }

    /// Open findings about a file's content, with the file's identity.
    /// (`open_paths` lists the path-only ones: persistence entries, and
    /// findings recorded before identities were.)
    pub fn open_content_findings(&self) -> Vec<FileFinding> {
        let db = self.conn();
        let Ok(mut stmt) = db.prepare(
            "SELECT DISTINCT path, detection, dev, ino, fh FROM events WHERE resolution = '' AND sha256 != ''
             AND kind IN ('blocked', 'warning', 'suspicious')",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map([], |r| {
            Ok(FileFinding {
                path: r.get(0)?,
                detection: r.get(1)?,
                dev: r.get::<_, i64>(2)? as u64,
                ino: r.get::<_, i64>(3)? as u64,
                fh: r.get(4)?,
            })
        });
        rows.map(|it| it.flatten().collect()).unwrap_or_default()
    }

    /// The file of open findings at `old` (identified by dev/ino) is now at
    /// `new`: the findings follow it.
    pub fn move_findings(&self, old: &str, dev: u64, ino: u64, new: &str) {
        let r = self.conn().execute(
            "UPDATE events SET path = ?1 WHERE resolution = '' AND path = ?2 AND dev = ?3 AND ino = ?4",
            params![new, old, dev as i64, ino as i64],
        );
        if let Err(e) = r {
            log::error!("move findings: {e}");
        }
    }

    /// Settle the open findings about the file `dev`/`ino` that was at `path`.
    pub fn resolve_file(&self, path: &str, dev: u64, ino: u64, resolution: &str) {
        let r = self.conn().execute(
            "UPDATE events SET resolution = ?1 WHERE resolution = '' AND path = ?2 AND dev = ?3 AND ino = ?4",
            params![resolution, path, dev as i64, ino as i64],
        );
        if let Err(e) = r {
            log::error!("resolve: {e}");
        }
    }

    /// Settle the open findings about `path` with detection `detection`.
    /// `file`: only the findings about that (dev, ino), when known.
    pub fn resolve_detection(&self, path: &str, detection: &str, file: Option<(u64, u64)>, resolution: &str) {
        let r = match file {
            Some((dev, ino)) => self.conn().execute(
                "UPDATE events SET resolution = ?1 WHERE resolution = '' AND path = ?2 AND detection = ?3
                 AND dev = ?4 AND ino = ?5",
                params![resolution, path, detection, dev as i64, ino as i64],
            ),
            None => self.conn().execute(
                "UPDATE events SET resolution = ?1 WHERE resolution = '' AND path = ?2 AND detection = ?3",
                params![resolution, path, detection],
            ),
        };
        if let Err(e) = r {
            log::error!("resolve: {e}");
        }
    }

    /// Settle every open finding about `path` as `resolution`.
    pub fn resolve_path(&self, path: &str, resolution: &str) {
        let r = self.conn().execute(
            "UPDATE events SET resolution = ?1 WHERE resolution = '' AND path = ?2
             AND kind NOT IN ('behavior', 'rootkit')",
            params![resolution, path],
        );
        if let Err(e) = r {
            log::error!("resolve: {e}");
        }
    }

    // ── Quarantine ───────────────────────────────────────────────────────

    pub fn quarantine_add(&self, q: &QuarantineItem) -> rusqlite::Result<()> {
        self.conn().execute(
            "INSERT INTO quarantine (id, ts, original_path, sha256, size, uid, gid, mode, detection, engine)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![q.id, q.ts, q.original_path, q.sha256, q.size, q.uid, q.gid, q.mode, q.detection, q.engine],
        )?;
        Ok(())
    }

    pub fn quarantine_list(&self, uid: Option<u32>) -> Vec<QuarantineItem> {
        let db = self.conn();
        let Ok(mut stmt) = db.prepare(
            "SELECT id, ts, original_path, sha256, size, uid, gid, mode, detection, engine
             FROM quarantine WHERE (?1 IS NULL OR uid = ?1) ORDER BY ts DESC",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![uid], row_to_quarantine);
        rows.map(|it| it.flatten().collect()).unwrap_or_default()
    }

    pub fn quarantine_get(&self, id: &str) -> Option<QuarantineItem> {
        self.conn()
            .query_row(
                "SELECT id, ts, original_path, sha256, size, uid, gid, mode, detection, engine
                 FROM quarantine WHERE id = ?1",
                params![id],
                row_to_quarantine,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn quarantine_remove(&self, id: &str) {
        let _ = self.conn().execute("DELETE FROM quarantine WHERE id = ?1", params![id]);
    }

    // ── Scans ────────────────────────────────────────────────────────────

    pub fn scan_save(&self, s: &ScanRecord) {
        let targets = serde_json::to_string(&s.targets).unwrap_or_default();
        let r = self.conn().execute(
            "INSERT OR REPLACE INTO scans (id, uid, kind, targets, started, finished, files, detections, suspicious, errors, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![s.id, s.uid, s.kind, targets, s.started, s.finished, s.files, s.detections, s.suspicious, s.errors, s.status],
        );
        if let Err(e) = r {
            log::error!("scan save: {e}");
        }
    }

    pub fn scans(&self, uid: Option<u32>, limit: u32) -> Vec<ScanRecord> {
        let db = self.conn();
        let Ok(mut stmt) = db.prepare(
            "SELECT id, uid, kind, targets, started, finished, files, detections, suspicious, errors, status
             FROM scans WHERE (?1 IS NULL OR uid = ?1) ORDER BY started DESC LIMIT ?2",
        ) else {
            return Vec::new();
        };
        let rows = stmt.query_map(params![uid, limit], |r| {
            let targets: String = r.get(3)?;
            Ok(ScanRecord {
                id: r.get(0)?,
                uid: r.get(1)?,
                kind: r.get(2)?,
                targets: serde_json::from_str(&targets).unwrap_or_default(),
                started: r.get(4)?,
                finished: r.get(5)?,
                files: r.get(6)?,
                detections: r.get(7)?,
                suspicious: r.get(8)?,
                errors: r.get(9)?,
                status: r.get(10)?,
            })
        });
        rows.map(|it| it.flatten().collect()).unwrap_or_default()
    }

    // ── Settings ─────────────────────────────────────────────────────────

    pub fn setting(&self, key: &str) -> Option<String> {
        self.conn()
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }

    pub fn set_setting(&self, key: &str, value: &str) {
        let _ = self.conn().execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        );
    }
}

const EVENT_COLS: &str =
    "id, ts, kind, path, uid, severity, confirmed, detection, engine, sha256, process, action, resolution, dev, ino, fh";

fn row_to_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    Ok(Event {
        id: r.get(0)?,
        ts: r.get(1)?,
        kind: r.get(2)?,
        path: r.get(3)?,
        uid: r.get(4)?,
        severity: r.get(5)?,
        confirmed: r.get(6)?,
        detection: r.get(7)?,
        engine: r.get(8)?,
        sha256: r.get(9)?,
        process: r.get(10)?,
        action: r.get(11)?,
        resolution: r.get(12)?,
        dev: r.get::<_, i64>(13)? as u64,
        ino: r.get::<_, i64>(14)? as u64,
        fh: r.get(15)?,
    })
}

fn row_to_quarantine(r: &rusqlite::Row<'_>) -> rusqlite::Result<QuarantineItem> {
    Ok(QuarantineItem {
        id: r.get(0)?,
        ts: r.get(1)?,
        original_path: r.get(2)?,
        sha256: r.get(3)?,
        size: r.get(4)?,
        uid: r.get(5)?,
        gid: r.get(6)?,
        mode: r.get(7)?,
        detection: r.get(8)?,
        engine: r.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(path: &str, kind: &str) -> Event {
        Event { ts: now(), kind: kind.into(), path: path.into(), severity: "suspicious".into(), ..Default::default() }
    }

    #[test]
    fn findings_about_a_path_can_be_settled_together() {
        let s = Store::in_memory();
        s.add_event(&finding("/tmp/a", "warning"));
        s.add_event(&finding("/tmp/a", "suspicious"));
        s.add_event(&finding("/tmp/b", "warning"));
        s.add_event(&finding("/tmp/c", "quarantined")); // not a finding to decide on
        let mut open = s.open_paths();
        open.sort();
        assert_eq!(open, ["/tmp/a", "/tmp/b"]);

        s.resolve_path("/tmp/a", "gone");
        assert_eq!(s.open_paths(), ["/tmp/b"]);
        assert_eq!(s.open_count(None), 1);
        assert!(s.events(None, 10).iter().filter(|e| e.path == "/tmp/a").all(|e| e.resolution == "gone"));
    }

    #[test]
    fn content_findings_can_be_cleared_one_detection_at_a_time() {
        let s = Store::in_memory();
        let ev = |det: &str| Event { detection: det.into(), sha256: "ab".into(), ..finding("/tmp/x", "warning") };
        s.add_event(&ev("Rule.A"));
        s.add_event(&ev("Rule.B"));
        s.add_event(&finding("/tmp/y", "persistence")); // no content: not rechecked
        let pairs = |s: &Store| {
            let mut v: Vec<(String, String)> = s.open_content_findings().into_iter().map(|f| (f.path, f.detection)).collect();
            v.sort();
            v
        };
        assert_eq!(pairs(&s), [("/tmp/x".to_string(), "Rule.A".to_string()), ("/tmp/x".into(), "Rule.B".into())]);
        s.resolve_detection("/tmp/x", "Rule.A", None, "cleared");
        assert_eq!(pairs(&s), [("/tmp/x".to_string(), "Rule.B".to_string())]);
    }

    #[test]
    fn findings_follow_their_file_by_identity() {
        let s = Store::in_memory();
        let ev = |path: &str, ino: u64| Event { sha256: "ab".into(), dev: 5, ino, fh: "1:aa".into(), detection: "R".into(),
                                               ..finding(path, "warning") };
        s.add_event(&ev("/home/u/x", 10));
        s.add_event(&ev("/home/u/x", 11)); // an older file at the same path
        let f = s.open_content_findings();
        assert!(f.iter().any(|f| (f.dev, f.ino, f.fh.as_str()) == (5, 10, "1:aa")), "identity stored: {f:?}");
        // Path-only listing leaves identified findings to the identity sweep.
        assert!(s.open_paths().is_empty());
        s.move_findings("/home/u/x", 5, 10, "/home/u/.cache/x");
        let mut paths: Vec<(String, u64)> = s.open_content_findings().into_iter().map(|f| (f.path, f.ino)).collect();
        paths.sort();
        assert_eq!(paths, [("/home/u/.cache/x".to_string(), 10), ("/home/u/x".into(), 11)]);
        s.resolve_file("/home/u/x", 5, 11, "gone");
        assert_eq!(s.open_content_findings().len(), 1);
        // Never sent to clients.
        let json = serde_json::to_string(&s.events(None, 10)).unwrap();
        assert!(!json.contains("\"fh\"") && !json.contains("\"ino\""), "{json}");
    }

    #[test]
    fn databases_from_before_identities_are_upgraded() {
        let dir = std::env::temp_dir().join(format!("qlam-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("qlam.db");
        {
            let db = Connection::open(&path).unwrap();
            db.execute_batch("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
                kind TEXT NOT NULL, path TEXT NOT NULL, uid INTEGER NOT NULL, severity TEXT NOT NULL,
                confirmed INTEGER NOT NULL, detection TEXT NOT NULL, engine TEXT NOT NULL, sha256 TEXT NOT NULL,
                process TEXT NOT NULL, action TEXT NOT NULL, resolution TEXT NOT NULL DEFAULT '');").unwrap();
            db.execute("INSERT INTO events (ts, kind, path, uid, severity, confirmed, detection, engine, sha256, process, action)
                        VALUES (?1, 'warning', '/tmp/old', 1000, 'malicious', 0, 'R', 'yara', 'ab', '', '')", params![now()]).unwrap();
        }
        let s = Store::open(&path).unwrap();
        let f = s.open_content_findings();
        assert_eq!((f[0].path.as_str(), f[0].dev), ("/tmp/old", 0));
        // Old findings stay path-only.
        assert_eq!(s.open_paths(), ["/tmp/old"]);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
