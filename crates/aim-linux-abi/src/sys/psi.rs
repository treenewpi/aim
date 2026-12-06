//! `/proc/pressure/memory`, Linux 6.12 `psi_memory_*` (`fs/proc/pressure.c`,
//! `kernel/sched/psi.c`).
//!
//! The file is mode 0666, root:root, until init's `chown` and `chmod`. A
//! write installs one trigger (`some|full <threshold_us> <window_us>`); a
//! second write on that open file is `EBUSY`. `poll` and `epoll` accept
//! `POLLPRI`/`EPOLLPRI`.
//!
//! Stall averages and totals stay zero: this process does not account
//! memory stalls, so a trigger's event flag is never set and `EPOLLPRI` is
//! not delivered. The kernel's wake for a missing trigger
//! (`DEFAULT_POLLMASK|EPOLLERR|EPOLLPRI` when `psi_disabled` or the trigger
//! pointer is null) is a "monitor gone" signal, not a stall. Reporting it
//! would look like memory pressure. `/proc/pressure/{cpu,io,irq}` are not
//! published. `/sys/module/lowmemorykiller` is not created.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::errno::{self, EACCES, EBUSY, EINVAL, ENOTDIR};

/// `psi_show` for memory with no accounted stall. `total` is microseconds.
pub(super) const TEXT: &str = "\
some avg10=0.00 avg60=0.00 avg300=0.00 total=0
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
";

const WINDOW_MAX_US: u32 = 10_000_000;
const UNPRIV_WINDOW_US: u32 = 2_000_000;
/// Linux `CAP_SYS_RESOURCE`.
const CAP_SYS_RESOURCE: u32 = 24;
const O_ACCMODE: u64 = 3;
const O_DIRECTORY: u64 = 0o40000;
const O_CLOEXEC: u64 = 0o2000000;
const POLLIN: i16 = 0x1;
const POLLPRI: i16 = 0x2;
const POLLOUT: i16 = 0x4;
const POLLRDNORM: i16 = 0x40;
const POLLWRNORM: u32 = 0x100;

struct Inode {
    uid: u32,
    gid: u32,
    mode: u32,
}

static INODE: Mutex<Inode> = Mutex::new(Inode {
    uid: 0,
    gid: 0,
    mode: 0o666,
});

struct Trigger {
    kind: u32,
    threshold_us: u32,
    window_us: u32,
}

struct Monitor {
    trigger: Mutex<Option<Trigger>>,
    /// `file->f_cred` at open: `CAP_SYS_RESOURCE` then, not at the write.
    privileged: bool,
    refs: AtomicU32,
}

static MONITORS: Mutex<BTreeMap<u64, Arc<Monitor>>> = Mutex::new(BTreeMap::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

/// One open file's monitor. The last drop removes it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PsiId(pub(super) u64);

impl Drop for PsiId {
    fn drop(&mut self) {
        let mut map = MONITORS.lock().unwrap_or_else(|e| e.into_inner());
        let last = map
            .get(&self.0)
            .is_some_and(|m| m.refs.fetch_sub(1, Ordering::AcqRel) == 1);
        if last {
            map.remove(&self.0);
        }
    }
}

impl PsiId {
    fn create(privileged: bool) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let monitor = Arc::new(Monitor {
            trigger: Mutex::new(None),
            privileged,
            refs: AtomicU32::new(1),
        });
        MONITORS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, monitor);
        Self(id)
    }
}

fn note_id(id: u64) {
    let mut next = NEXT.load(Ordering::Relaxed);
    while next <= id {
        match NEXT.compare_exchange_weak(next, id + 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(current) => next = current,
        }
    }
}

pub(super) fn is_memory(guest: &str) -> bool {
    guest == "/proc/pressure/memory"
}

/// A name under `/proc/pressure` this layer does not publish.
pub(super) fn missing(guest: &str) -> bool {
    matches!(guest.strip_prefix("/proc/pressure/"), Some(rest) if !rest.is_empty() && rest != "memory")
}

pub(super) fn is_monitor(fd: i32) -> bool {
    monitor_id(fd).is_some()
}

fn monitor_id(fd: i32) -> Option<u64> {
    match super::fdtab::get(fd) {
        Some(super::fdtab::Kind::Knob(k)) => match k.as_ref() {
            super::knob::Knob::Psi(id) => Some(id.0),
            _ => None,
        },
        _ => None,
    }
}

fn lookup(id: u64) -> Option<Arc<Monitor>> {
    MONITORS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .cloned()
}

fn inode() -> Inode {
    let g = INODE.lock().unwrap_or_else(|e| e.into_inner());
    Inode {
        uid: g.uid,
        gid: g.gid,
        mode: g.mode,
    }
}

pub(super) fn stat_buf() -> libc::stat {
    let inode = inode();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_mode = libc::S_IFREG | (inode.mode as libc::mode_t);
    st.st_nlink = 1;
    st.st_uid = inode.uid;
    st.st_gid = inode.gid;
    st.st_size = TEXT.len() as i64;
    st.st_blksize = 1024;
    st
}

pub(super) fn set_mode(mode: u32) {
    INODE.lock().unwrap_or_else(|e| e.into_inner()).mode = mode & 0o7777;
}

pub(super) fn apply_owner(uid: Option<u32>, gid: Option<u32>, mode: Option<u32>) {
    let mut inode = INODE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(uid) = uid {
        inode.uid = uid;
    }
    if let Some(gid) = gid {
        inode.gid = gid;
    }
    if let Some(mode) = mode {
        inode.mode = mode & 0o7777;
    }
}

pub(super) fn open(flags: u64) -> i64 {
    if flags & O_DIRECTORY != 0 {
        return -(ENOTDIR as i64);
    }
    let acc = (flags & O_ACCMODE) as i32;
    let want = match acc {
        0 => 4,
        1 => 2,
        _ => 6,
    };
    let id = super::cred::current();
    if !super::attrs::permits(&stat_buf(), want, &id, super::attrs::FS) {
        return -(EACCES as i64);
    }
    let owner = PsiId::create(super::cred::capable(CAP_SYS_RESOURCE));
    let fd = super::knob::open(
        TEXT.as_bytes(),
        flags & O_CLOEXEC != 0,
        super::knob::Knob::Psi(owner),
    );
    if fd >= 0 {
        super::knob::set_access(fd as i32, acc);
    }
    fd
}

/// `psi_trigger_poll`'s mask. `POLLPRI` is included only when a stall event
/// was recorded. Nothing records one.
pub(super) fn poll_mask(fd: i32) -> Option<i16> {
    let id = monitor_id(fd)?;
    let _ = lookup(id)?;
    Some(POLLIN | POLLRDNORM | POLLOUT)
}

/// Same bits for `epoll`, plus `EPOLLWRNORM` while the fd accepts a write.
/// `EPOLLPRI` stays clear.
pub(super) fn epoll_mask(fd: i32) -> Option<u32> {
    let bits = poll_mask(fd)? as u32;
    Some(bits | POLLWRNORM)
}

pub(super) fn write(id: u64, bytes: &[u8]) -> Result<(), errno::Errno> {
    let Some(monitor) = lookup(id) else {
        return Err(EINVAL);
    };
    let mut slot = monitor.trigger.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return Err(EBUSY);
    }
    *slot = Some(parse_trigger(bytes, monitor.privileged)?);
    Ok(())
}

fn parse_trigger(bytes: &[u8], privileged: bool) -> Result<Trigger, errno::Errno> {
    if bytes.is_empty() {
        return Err(EINVAL);
    }
    let n = bytes.len().min(32);
    let mut buf = [0u8; 32];
    buf[..n].copy_from_slice(&bytes[..n]);
    buf[n - 1] = 0;
    let end = buf.iter().position(|b| *b == 0).unwrap_or(n);
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| EINVAL)?;
    let (kind, rest) = if let Some(rest) = text.strip_prefix("some") {
        (0, rest)
    } else if let Some(rest) = text.strip_prefix("full") {
        (1, rest)
    } else {
        return Err(EINVAL);
    };
    if rest
        .as_bytes()
        .first()
        .is_none_or(|b| !b.is_ascii_whitespace())
    {
        return Err(EINVAL);
    }
    let mut nums = rest.split_whitespace();
    let threshold_us = parse_u32(nums.next().ok_or(EINVAL)?)?;
    let window_us = parse_u32(nums.next().ok_or(EINVAL)?)?;
    if window_us == 0 || window_us > WINDOW_MAX_US {
        return Err(EINVAL);
    }
    if !privileged && window_us % UNPRIV_WINDOW_US != 0 {
        return Err(EINVAL);
    }
    if threshold_us == 0 || threshold_us > window_us {
        return Err(EINVAL);
    }
    Ok(Trigger {
        kind,
        threshold_us,
        window_us,
    })
}

fn parse_u32(token: &str) -> Result<u32, errno::Errno> {
    let token = token.strip_prefix('+').unwrap_or(token);
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EINVAL);
    }
    token.parse().map_err(|_| EINVAL)
}

pub(super) fn save(id: u64, w: &mut super::fork_state::Writer) {
    w.u64(id);
    match lookup(id) {
        Some(monitor) => {
            w.u32(u32::from(monitor.privileged));
            match monitor
                .trigger
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
            {
                Some(t) => {
                    w.u32(1);
                    w.u32(t.kind);
                    w.u32(t.threshold_us);
                    w.u32(t.window_us);
                }
                None => {
                    w.u32(0);
                    w.u32(0);
                    w.u32(0);
                    w.u32(0);
                }
            }
        }
        None => {
            w.u32(0);
            w.u32(0);
            w.u32(0);
            w.u32(0);
            w.u32(0);
        }
    }
}

pub(super) fn restore(
    id: u64,
    privileged: bool,
    has: bool,
    kind: u32,
    threshold_us: u32,
    window_us: u32,
) {
    note_id(id);
    let trigger = has.then_some(Trigger {
        kind,
        threshold_us,
        window_us,
    });
    let mut map = MONITORS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = map.get(&id) {
        existing.refs.fetch_add(1, Ordering::Relaxed);
        return;
    }
    map.insert(
        id,
        Arc::new(Monitor {
            trigger: Mutex::new(trigger),
            privileged,
            refs: AtomicU32::new(1),
        }),
    );
}

/// A monitor with a trigger, for the knob fork round-trip.
#[cfg(test)]
pub(super) fn sample_id() -> PsiId {
    let id = PsiId::create(true);
    let monitor = lookup(id.0).unwrap();
    *monitor.trigger.lock().unwrap() = Some(Trigger {
        kind: 0,
        threshold_us: 70_000,
        window_us: 1_000_000,
    });
    id
}

#[cfg(test)]
pub(super) fn reset_inode() {
    let mut inode = INODE.lock().unwrap_or_else(|e| e.into_inner());
    *inode = Inode {
        uid: 0,
        gid: 0,
        mode: 0o666,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_fd(fd: i64) -> Result<Vec<u8>, i64> {
        let mut bytes = vec![0u8; TEXT.len() + 8];
        let n = crate::sys::fs::read([
            fd as u64,
            bytes.as_mut_ptr() as u64,
            bytes.len() as u64,
            0,
            0,
            0,
        ]);
        if n < 0 {
            return Err(n);
        }
        bytes.truncate(n as usize);
        Ok(bytes)
    }

    fn write_fd(fd: i64, bytes: &[u8]) -> i64 {
        crate::sys::fs::write([
            fd as u64,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
            0,
            0,
            0,
        ])
    }

    fn open_mem(flags: u64) -> i64 {
        super::super::procfs::open("/proc/pressure/memory", flags, 0).unwrap()
    }

    struct Restore {
        cred: crate::sys::cred::Identity,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::sys::cred::init(self.cred.clone(), None);
            reset_inode();
        }
    }

    #[test]
    fn memory_monitor_accepts_a_trigger_and_reports_no_stall() {
        let _view = crate::vfs::test_view();
        let _restore = Restore {
            cred: crate::sys::cred::current(),
        };
        let Some(super::super::procfs::Node::Dir(root)) = super::super::procfs::node("/proc")
        else {
            panic!("/proc");
        };
        assert!(root.iter().any(|e| e.name == b"pressure"));
        let Some(super::super::procfs::Node::Dir(dir)) =
            super::super::procfs::node("/proc/pressure")
        else {
            panic!("/proc/pressure");
        };
        assert!(dir.iter().any(|e| e.name == b"memory" && e.ty == 8));
        assert!(!dir.iter().any(|e| e.name == b"cpu" || e.name == b"io"));
        assert!(super::super::procfs::node("/proc/pressure/cpu").is_none());

        let st = super::super::procfs::stat("/proc/pressure/memory", true)
            .unwrap()
            .unwrap();
        assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFREG);
        assert_eq!(st.st_mode & 0o7777, 0o666);
        assert_eq!((st.st_uid, st.st_gid), (0, 0));
        assert_eq!(st.st_size, TEXT.len() as i64);

        let cpu = super::super::procfs::open("/proc/pressure/cpu", 0, 0).unwrap();
        assert_eq!(cpu, -(errno::ENOENT as i64));
        let cpu_w = super::super::procfs::open("/proc/pressure/cpu", 1, 0).unwrap();
        assert_eq!(cpu_w, -(errno::ENOENT as i64));
        let lmk =
            super::super::procfs::open("/sys/module/lowmemorykiller/parameters/minfree", 0, 0)
                .unwrap();
        assert_eq!(lmk, -(errno::ENOENT as i64));

        let dir_open = open_mem(O_DIRECTORY);
        assert_eq!(dir_open, -(ENOTDIR as i64));

        let wr = open_mem(1 | O_CLOEXEC);
        assert!(wr >= 0, "{wr}");
        assert_eq!(read_fd(wr), Err(-(errno::EBADF as i64)));
        let trigger = b"some 70000 1000000\0";
        assert_eq!(write_fd(wr, trigger), trigger.len() as i64);
        assert_eq!(write_fd(wr, trigger), -(EBUSY as i64));
        assert_eq!(read_fd(wr), Err(-(errno::EBADF as i64)));

        let rd = open_mem(0);
        assert!(rd >= 0, "{rd}");
        assert_eq!(read_fd(rd).unwrap(), TEXT.as_bytes());
        assert_eq!(write_fd(rd, trigger), -(errno::EBADF as i64));

        let bad = open_mem(1);
        assert!(bad >= 0, "{bad}");
        // `psi_write` forces the last copied byte to NUL, so a sample whose
        // last byte is a digit is not the number it looks like. The NUL is
        // included, as libpsi writes `strlen + 1`.
        for sample in [
            &b""[..],
            b"nope\0",
            b"some\0",
            b"some 0 1000000\0",
            b"some 100 50\0",
            b"some 1 0\0",
            b"some 1 10000001\0",
            b"some -1 1000000\0",
        ] {
            assert_eq!(write_fd(bad, sample), -(EINVAL as i64), "{sample:?}");
        }
        assert_eq!(write_fd(bad, b"full 700000 1000000\0"), 20);

        let mut pfd = libc::pollfd {
            fd: wr as i32,
            events: POLLPRI,
            revents: -1,
        };
        let ts = [0i64, 0];
        let n = super::super::poll::ppoll([
            &mut pfd as *mut libc::pollfd as u64,
            1,
            &ts as *const i64 as u64,
            0,
            0,
            0,
        ]);
        assert_eq!(n, 0, "revents={}", pfd.revents);
        assert_eq!(pfd.revents, 0);
        pfd.events = POLLIN;
        pfd.revents = -1;
        let n = super::super::poll::ppoll([
            &mut pfd as *mut libc::pollfd as u64,
            1,
            &ts as *const i64 as u64,
            0,
            0,
            0,
        ]);
        assert_eq!(n, 1);
        assert_eq!(pfd.revents & POLLIN, POLLIN);
        assert_eq!(pfd.revents & POLLPRI, 0);

        let ep = super::super::epoll::epoll_create1([0, 0, 0, 0, 0, 0]);
        if ep >= 0 {
            let ev = [POLLPRI as u64, 7];
            let ctl =
                super::super::epoll::epoll_ctl([ep as u64, 1, wr as u64, ev.as_ptr() as u64, 0, 0]);
            assert_eq!(ctl, 0, "{ctl}");
            let mut out = [0u64; 2];
            let waited =
                super::super::epoll::epoll_pwait([ep as u64, out.as_mut_ptr() as u64, 1, 0, 0, 0]);
            assert_eq!(waited, 0, "mask={:#x}", out[0]);
        } else {
            // This host has no kqueue. epoll_create1 is that failure, not a
            // PSI error. The same ADD is what a Darwin run checks above.
            assert_eq!(ep, -(libc::ENOTSUP as i64), "{ep}");
        }

        let path = c"/proc/pressure/memory";
        let chmod = super::super::fsops::fchmodat([
            crate::vfs::LINUX_AT_FDCWD as u64,
            path.as_ptr() as u64,
            0o664,
            0,
            0,
            0,
        ]);
        assert_eq!(chmod, 0, "{chmod}");
        let chown = super::super::fsops::fchownat([
            crate::vfs::LINUX_AT_FDCWD as u64,
            path.as_ptr() as u64,
            1000,
            1000,
            0,
            0,
        ]);
        assert_eq!(chown, 0, "{chown}");
        let st = super::super::procfs::stat("/proc/pressure/memory", true)
            .unwrap()
            .unwrap();
        assert_eq!(st.st_mode & 0o7777, 0o664);
        assert_eq!((st.st_uid, st.st_gid), (1000, 1000));

        let mut lmkd = crate::sys::cred::current();
        lmkd.uid = [1069, 1069, 1069, 1069];
        lmkd.gid = [1000, 1000, 1000, 1000];
        lmkd.groups = vec![1000];
        lmkd.cap_eff = 1 << CAP_SYS_RESOURCE;
        lmkd.cap_perm = lmkd.cap_eff;
        crate::sys::cred::init(lmkd.clone(), None);
        let group = open_mem(1);
        assert!(group >= 0, "{group}");
        assert_eq!(write_fd(group, b"some 70000 1000000\0"), 19);

        lmkd.cap_eff = 0;
        lmkd.cap_perm = 0;
        crate::sys::cred::init(lmkd, None);
        let unpriv = open_mem(1);
        assert!(unpriv >= 0, "{unpriv}");
        assert_eq!(write_fd(unpriv, b"some 1 1000000\0"), -(EINVAL as i64));
        assert_eq!(write_fd(unpriv, b"some 1 2000000\0"), 15);

        let mut other = crate::sys::cred::current();
        other.uid = [9999, 9999, 9999, 9999];
        other.gid = [9999, 9999, 9999, 9999];
        other.groups.clear();
        other.cap_eff = 0;
        other.cap_perm = 0;
        crate::sys::cred::init(other, None);
        assert_eq!(open_mem(1), -(EACCES as i64));

        for fd in [wr, rd, bad, group, unpriv, ep] {
            crate::sys::fs::close([fd as u64, 0, 0, 0, 0, 0]);
        }
    }
}
