//! Kernel file handles (name_to_handle_at / open_by_handle_at): a name for
//! an inode that does not depend on any path.
//!
//! Qlam uses them where a file's path is not good enough to find it again:
//!   - a download written as `x.part` and renamed to `x` before its scan
//!     (realtime.rs, audit QL-F1);
//!   - a flagged file moved elsewhere after the warning. A finding about it
//!     must follow the file, not close as "gone" or be "cleared" by whatever
//!     now sits at the old path (daemon.rs, audit QL-F6).
//!
//! Taking a handle needs no privilege and no descriptor is kept; opening one
//! needs CAP_DAC_READ_SEARCH. Filesystems without export support (vfat
//! without the nfs option, some FUSE) have no handles: callers then fall
//! back to the path.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::fsutil;
use crate::realtime::{unescape, SKIP_FSTYPES};

/// MAX_HANDLE_SZ in the kernel headers.
const MAX_HANDLE_SZ: usize = 128;

/// struct file_handle with room for the largest handle.
#[repr(C)]
struct FileHandleBuf {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; MAX_HANDLE_SZ],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle {
    /// Mount the handle was taken through (-1: unknown, e.g. decoded). Only
    /// a hint: qlamd runs in its own mount namespace.
    pub mount_id: i32,
    pub handle_type: i32,
    pub bytes: Vec<u8>,
}

impl Handle {
    /// "type:hex", for the database.
    pub fn encode(&self) -> String {
        format!("{}:{}", self.handle_type, hex::encode(&self.bytes))
    }

    pub fn decode(s: &str) -> Option<Handle> {
        let (t, h) = s.split_once(':')?;
        let bytes = hex::decode(h).ok()?;
        if bytes.is_empty() || bytes.len() > MAX_HANDLE_SZ {
            return None;
        }
        Some(Handle { mount_id: -1, handle_type: t.parse().ok()?, bytes })
    }
}

/// The handle of the file open on `fd`.
pub fn handle_of(fd: BorrowedFd<'_>) -> Option<Handle> {
    // SAFETY: zeroed is a valid FileHandleBuf.
    let mut h: FileHandleBuf = unsafe { std::mem::zeroed() };
    h.handle_bytes = MAX_HANDLE_SZ as u32;
    let mut mount_id: libc::c_int = 0;
    // SAFETY: fd is open, the empty path is NUL-terminated, h and mount_id
    // are writable and h has room for MAX_HANDLE_SZ bytes of handle.
    let r = unsafe {
        libc::syscall(libc::SYS_name_to_handle_at, fd.as_raw_fd(), c"".as_ptr(),
                      &mut h as *mut FileHandleBuf, &mut mount_id as *mut libc::c_int, libc::AT_EMPTY_PATH)
    };
    if r != 0 || h.handle_bytes == 0 || h.handle_bytes as usize > MAX_HANDLE_SZ {
        return None;
    }
    Some(Handle { mount_id, handle_type: h.handle_type, bytes: h.f_handle[..h.handle_bytes as usize].to_vec() })
}

/// A directory on the filesystem `dev`, opened for reading (not O_PATH:
/// open_by_handle_at refuses an O_PATH descriptor with EBADF), to resolve a
/// handle against: the mount `mount_id` if it is in our namespace, else any
/// mount whose root has that device number.
///
/// The device must be compared by stat, not by mountinfo's major:minor: on
/// btrfs every subvolume has its own st_dev while mountinfo shows the
/// filesystem's (/home: 0:56 vs 0:32), and qlamd runs in its own mount
/// namespace (ProtectSystem=), where the event's mount id is unknown.
pub fn mount_dir(mount_id: i32, dev: u64) -> Option<OwnedFd> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut by_id = Vec::new();
    let mut others = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let (Some(id), Some(point)) = (f.first(), f.get(4)) else { continue };
        let fstype = f.iter().position(|x| *x == "-").and_then(|i| f.get(i + 1)).copied().unwrap_or("");
        // Opening an automount point would mount it; pseudo filesystems
        // never hold a scanned file.
        if SKIP_FSTYPES.contains(&fstype) {
            continue;
        }
        if id.parse::<i32>().ok() == Some(mount_id) {
            by_id.push(unescape(point));
        } else {
            others.push(unescape(point));
        }
    }
    for point in by_id.into_iter().chain(others) {
        let Ok(c) = CString::new(point.as_bytes()) else { continue };
        // SAFETY: c is NUL-terminated.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            continue;
        }
        // SAFETY: the kernel just returned this descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // Mount ids are reused and mountpoints can be covered: only a
        // directory on the very same device will do.
        if fsutil::fstat(fd.as_fd()).is_ok_and(|st| st.st_dev == dev) {
            return Some(fd);
        }
    }
    None
}

/// open_by_handle_at against `mount`.
pub fn open_at(mount: BorrowedFd<'_>, h: &Handle) -> io::Result<File> {
    if h.bytes.is_empty() || h.bytes.len() > MAX_HANDLE_SZ {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: zeroed is a valid FileHandleBuf.
    let mut buf: FileHandleBuf = unsafe { std::mem::zeroed() };
    buf.handle_bytes = h.bytes.len() as u32;
    buf.handle_type = h.handle_type;
    buf.f_handle[..h.bytes.len()].copy_from_slice(&h.bytes);
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: mount is open, buf is a valid file_handle of handle_bytes bytes.
    let fd = unsafe { libc::syscall(libc::SYS_open_by_handle_at, mount.as_raw_fd(), &mut buf as *mut FileHandleBuf, flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }))
}

/// The file `h` names on device `dev`, if it still exists (has a name).
pub fn open(h: &Handle, dev: u64) -> Option<File> {
    let mount = mount_dir(h.mount_id, dev)?;
    match open_at(mount.as_fd(), h) {
        Ok(f) => {
            let st = fsutil::fstat(f.as_fd()).ok()?;
            (st.st_dev == dev && st.st_nlink > 0).then_some(f)
        }
        Err(e) => {
            // ESTALE/ENOENT: deleted. Anything else means handles do not
            // work here at all: say so, once.
            if !matches!(e.raw_os_error(), Some(libc::ESTALE | libc::ENOENT)) {
                static WARNED: AtomicBool = AtomicBool::new(false);
                if !WARNED.swap(true, Ordering::Relaxed) {
                    log::warn!("open_by_handle_at: {e}; moved and renamed files are not found again");
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn handles_round_trip_through_text() {
        let h = Handle { mount_id: 7, handle_type: 1, bytes: vec![1, 2, 0xff] };
        let d = Handle::decode(&h.encode()).unwrap();
        assert_eq!((d.handle_type, d.bytes, d.mount_id), (1, vec![1, 2, 0xff], -1));
        assert!(Handle::decode("").is_none());
        assert!(Handle::decode("1:").is_none());
        assert!(Handle::decode("x:00").is_none());
        assert!(Handle::decode(&format!("1:{}", "00".repeat(129))).is_none());
    }

    #[test]
    fn the_filesystem_of_any_file_is_found_by_its_device() {
        // Wherever the tests and the home folder live (btrfs subvolumes give
        // every subvolume its own st_dev, unlike mountinfo's major:minor).
        let mut dirs = vec![std::env::temp_dir(), PathBuf::from(env!("CARGO_MANIFEST_DIR"))];
        dirs.extend(std::env::var_os("HOME").map(PathBuf::from));
        for d in dirs {
            let Ok(st) = std::fs::metadata(&d) else { continue };
            use std::os::unix::fs::MetadataExt;
            let fd = mount_dir(-1, st.dev()).unwrap_or_else(|| panic!("no mount found for {}", d.display()));
            assert_eq!(fsutil::fstat(fd.as_fd()).unwrap().st_dev, st.dev());
        }
    }

    #[test]
    fn the_kernel_accepts_the_mount_descriptor() {
        // open_by_handle_at checks the descriptor before privilege, so this
        // runs unprivileged: EPERM means "accepted, but not root"; EBADF
        // meant an O_PATH descriptor (2.2.5-2/3 shipped that, and no renamed
        // file was ever found).
        let dir = std::env::temp_dir().join(format!("qlam-fh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("f");
        std::fs::write(&p, b"x").unwrap();
        let f = File::open(&p).unwrap();
        let st = fsutil::fstat(f.as_fd()).unwrap();
        let Some(h) = handle_of(f.as_fd()) else {
            eprintln!("skipped: no handle support in {}", dir.display());
            return;
        };
        let mount = mount_dir(h.mount_id, st.st_dev).unwrap();
        match open_at(mount.as_fd(), &h) {
            Ok(g) => assert_eq!(fsutil::fstat(g.as_fd()).unwrap().st_ino, st.st_ino),
            Err(e) => assert_ne!(e.raw_os_error(), Some(libc::EBADF), "mount descriptor refused"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
