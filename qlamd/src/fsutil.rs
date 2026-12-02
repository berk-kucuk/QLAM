//! Small descriptor-level helpers shared by the scanners.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub fn fstat(fd: BorrowedFd<'_>) -> io::Result<libc::stat> {
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.as_raw_fd(), &mut st) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(st)
    }
}

/// A file only root could have put where it is: under /usr, owned by root,
/// writable by no one else, in a directory owned by root that no one else can
/// write either. Qlam never blocks or quarantines such a file on its own
/// (audit QL2): a non-root attacker cannot place one there, a root attacker
/// can switch Qlam off anyway — but a poisoned or mistaken feed listing the
/// hash of /usr/bin/sudo would otherwise stop it from running on the whole
/// system. It is still reported.
pub fn is_system_file(fd: BorrowedFd<'_>, path: &Path) -> bool {
    let Ok(st) = fstat(fd) else { return false };
    if st.st_uid != 0 || st.st_mode & 0o022 != 0 || !path.starts_with("/usr/") {
        return false;
    }
    let Some(parent) = path.parent() else { return false };
    match std::fs::metadata(parent) {
        Ok(m) => m.uid() == 0 && m.mode() & 0o022 == 0,
        Err(_) => false,
    }
}

/// Read the whole file with pread (no shared offset, no mmap: a file
/// truncated under a mapping raises SIGBUS, which any user could use to kill
/// the daemon). Fails with FileTooLarge past `max` instead of returning a
/// prefix that would then be called clean.
pub fn read_from_start(fd: BorrowedFd<'_>, out: &mut Vec<u8>, max: u64) -> io::Result<()> {
    out.clear();
    let mut off: u64 = 0;
    loop {
        if out.capacity() - out.len() < 64 * 1024 {
            out.reserve(1 << 20);
        }
        let spare = out.capacity() - out.len();
        let n = unsafe {
            libc::pread(
                fd.as_raw_fd(),
                out.as_mut_ptr().add(out.len()).cast(),
                spare,
                off as libc::off_t,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(());
        }
        unsafe { out.set_len(out.len() + n as usize) };
        off += n as u64;
        if off > max {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, "file exceeds size limit"));
        }
    }
}

/// Read a data file the daemon did not write itself (signature feeds, which
/// the unprivileged updater owns), without following a symlink in its last
/// component and only if it is a plain regular file of at most `max` bytes
/// with a single name. A feed file swapped for a link to /dev/zero or
/// /etc/shadow, a FIFO, or a hard link to someone else's file is refused
/// instead of being read by root (audit QL-F4).
pub fn read_data_file(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    read_regular(path, max, true)
}

/// Read a small file in a user's tree as root (their startup files, their
/// user-dirs.dirs): no symlink in the last component, regular files only,
/// at most `max` bytes. A stat-then-read let the file be swapped in between
/// for a link to /dev/zero (an endless read) or a FIFO (a hung thread).
/// Hard links are allowed here: refusing them would let a user hide a
/// startup file from the persistence checks.
pub fn read_user_file(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    read_regular(path, max, false)
}

fn read_regular(path: &Path, max: u64, single_name: bool) -> io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let st = fstat(std::os::fd::AsFd::as_fd(&f))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    if single_name && st.st_nlink != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "file has more than one name"));
    }
    if st.st_size < 0 || st.st_size as u64 > max {
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, "file exceeds size limit"));
    }
    let mut out = Vec::with_capacity(st.st_size as usize);
    // The size may grow after fstat: never read past the limit regardless.
    f.take(max + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max {
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, "file exceeds size limit"));
    }
    Ok(out)
}

/// Like [`read_data_file`], as UTF-8 text.
pub fn read_data_text(path: &Path, max: u64) -> io::Result<String> {
    String::from_utf8(read_data_file(path, max)?).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))
}

/// canonicalize() each path with the filesystem permissions of `uid`/`gid`
/// instead of root's: a user's request must not learn, from how resolving
/// fails, what exists where they cannot look. setfsuid/setfsgid are per
/// thread, so this runs on a short-lived thread of its own and root's
/// credentials elsewhere are untouched (and its file capabilities are
/// dropped for that thread while fsuid is not 0). Supplementary groups are
/// root's (none on a normal system), so this errs on the side of refusing.
pub fn canonicalize_as(uid: u32, gid: u32, paths: &[String]) -> io::Result<Vec<io::Result<PathBuf>>> {
    let paths = paths.to_vec();
    std::thread::Builder::new()
        .name("resolve-as".into())
        .spawn(move || {
            // SAFETY: plain syscalls on this thread's own credentials. Each
            // returns the previous value; calling again reports the current.
            let ok = unsafe {
                libc::setfsgid(gid);
                libc::setfsuid(uid);
                libc::setfsgid(gid) as u32 == gid && libc::setfsuid(uid) as u32 == uid
            };
            if !ok {
                return Err(io::Error::other("could not take on the caller's permissions"));
            }
            Ok(paths.iter().map(std::fs::canonicalize).collect())
        })?
        .join()
        .map_err(|_| io::Error::other("resolver thread failed"))?
}

/// Path a descriptor refers to, as the kernel reports it.
pub fn fd_path(fd: BorrowedFd<'_>) -> Option<PathBuf> {
    let link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
    let s = link.to_string_lossy();
    // Unlinked-but-open files read back as "/path (deleted)".
    match s.strip_suffix(" (deleted)") {
        Some(p) => Some(PathBuf::from(p)),
        None => Some(link),
    }
}

/// "name[pid]" for event records; best effort.
pub fn process_label(pid: i32) -> String {
    if pid <= 0 {
        return String::new();
    }
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    format!("{}[{pid}]", comm.trim())
}

/// Real uid of a process; None if it is gone.
pub fn process_uid(pid: i32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|u| u.parse().ok())
}

/// How much disk time a thread may take.
#[derive(Clone, Copy)]
pub enum IoPriority {
    /// Only when no one else wants the disk.
    Idle,
    /// Lowest of the normal class: still makes progress under load.
    Low,
}

/// Lower this thread's I/O and CPU priority (both are per-thread on Linux).
pub fn lower_priority(io: IoPriority, nice: i32) {
    const IOPRIO_WHO_PROCESS: libc::c_long = 1;
    const IOPRIO_CLASS_SHIFT: libc::c_long = 13;
    let value = match io {
        IoPriority::Idle => 3 << IOPRIO_CLASS_SHIFT,
        IoPriority::Low => (2 << IOPRIO_CLASS_SHIFT) | 7,
    };
    unsafe {
        libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0 as libc::c_long, value);
        libc::setpriority(libc::PRIO_PROCESS, 0, nice);
    }
}

/// Give back a scan buffer's memory after a large file, so one big file
/// doesn't keep tens of megabytes allocated for good.
pub fn trim_buffer(buf: &mut Vec<u8>) {
    const KEEP: usize = 1 << 20;
    if buf.capacity() > 8 * KEEP {
        buf.clear();
        buf.shrink_to(KEEP);
    }
}

#[cfg(test)]
mod system_file_tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::AsFd;

    #[test]
    fn root_owned_usr_binary_is_a_system_file() {
        let p = Path::new("/usr/bin/sh");
        if let Ok(f) = File::open(p) {
            let real = std::fs::canonicalize(p).unwrap();
            assert!(is_system_file(f.as_fd(), &real));
        }
    }

    #[test]
    fn user_files_are_not() {
        let dir = std::env::temp_dir().join(format!("qlam-sysfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x");
        std::fs::write(&p, b"x").unwrap();
        let f = File::open(&p).unwrap();
        assert!(!is_system_file(f.as_fd(), &p));
        // A path that only claims to be under /usr does not help either:
        // the file is not root's.
        assert!(!is_system_file(f.as_fd(), Path::new("/usr/bin/x")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn paths_are_resolved_with_the_callers_permissions() {
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if uid == 0 {
            return; // root reaches everything: nothing to tell apart
        }
        let mine = std::env::temp_dir().display().to_string();
        let r = canonicalize_as(uid, gid, &[mine.clone(), "/root/.bashrc".into(), "/root/no-such-file".into(),
                                            format!("{mine}/qlam-no-such-file")]).unwrap();
        assert_eq!(r[0].as_ref().unwrap(), &std::fs::canonicalize(&mine).unwrap());
        // Whether or not it exists, the answer for /root is the same.
        for e in &r[1..3] {
            assert_eq!(e.as_ref().unwrap_err().raw_os_error(), Some(libc::EACCES), "{e:?}");
        }
        // Where the caller can look, a missing file is simply missing.
        assert_eq!(r[3].as_ref().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn data_files_must_be_plain_small_regular_files() {
        let dir = std::env::temp_dir().join(format!("qlam-datafile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("ok.qlh");
        std::fs::write(&ok, b"hello").unwrap();
        assert_eq!(read_data_file(&ok, 100).unwrap(), b"hello");
        assert_eq!(read_data_text(&ok, 100).unwrap(), "hello");
        // Too big.
        assert_eq!(read_data_file(&ok, 4).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        // A symlink, even to an ordinary file, or to a device.
        let link = dir.join("link.qlh");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        assert!(read_data_file(&link, 100).is_err());
        let zero = dir.join("zero.qlh");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        assert!(read_data_file(&zero, 100).is_err());
        // A second name for the same inode.
        let twin = dir.join("twin.qlh");
        std::fs::hard_link(&ok, &twin).unwrap();
        assert!(read_data_file(&twin, 100).is_err());
        assert_eq!(read_user_file(&twin, 100).unwrap(), b"hello", "user files may have several names");
        assert!(read_user_file(&zero, 100).is_err());
        // A directory.
        assert!(read_data_file(&dir, 100).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
