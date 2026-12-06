//! The guest's pid namespace: the processes of its process table, the
//! `by-pid` directory of `cred` (`docs/guest-init-contract.md` section 4).
//!
//! Every call that names another process resolves the pid here, as in a
//! Linux pid namespace (pid_namespaces(7)): a Mac process outside it does
//! not exist for the guest (ESRCH), `kill(-1)` and process groups reach
//! members only, and a session or group led from outside reads as 0.
//!
//! A `linux-run` started without a table (a test, a shell) gets a private
//! one ([`new_table`]): a new namespace of itself and its descendants, whose
//! processes die with it as with the init of a Linux pid namespace
//! ([`leave`]). A boot's native init, guest-init, starts the same watcher
//! for its table ([`watch_init`]). A shell joins a boot's namespace with
//! `--by-pid`.
//!
//! An entry names a member only if its process started before the entry
//! was written: a pid the Mac reused after a member died without removing
//! its entry names a stranger. The caller's children (all forked by the
//! guest) are members, zombies included, as they are until reaped.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use aim_storage::process_namespace::{ProcessIdentity, WATCHER};

use crate::errno::ESRCH;

pub(super) mod tids;

fn me() -> i32 {
    // SAFETY: trivial.
    unsafe { libc::getpid() }
}

fn bsd_info(pid: i32) -> Option<crate::hostlibc::proc_bsdinfo> {
    // SAFETY: zeroed plain data, filled by proc_pidinfo up to its size.
    unsafe {
        let mut info: crate::hostlibc::proc_bsdinfo = std::mem::zeroed();
        let size = std::mem::size_of::<crate::hostlibc::proc_bsdinfo>() as i32;
        let n = loop {
            *crate::hostlibc::__error() = 0;
            let n = crate::hostlibc::proc_pidinfo(
                pid,
                crate::hostlibc::PROC_PIDTBSDINFO,
                // Zombies too.
                1,
                (&mut info as *mut crate::hostlibc::proc_bsdinfo).cast(),
                size,
            );
            if n != size && *crate::hostlibc::__error() == libc::EINTR {
                continue;
            }
            break n;
        };
        (n == size).then_some(info)
    }
}

/// The private tables, `aim-pidns-<pid of its init>` in the host's
/// temporary directory.
const PRIVATE: &str = "aim-pidns-";

/// The table's record of the process groups and sessions that processes
/// brought in from outside, as whitespace-separated ids.
const OUTSIDE: &str = "outside";

/// A private table for a process started without one, with this process
/// as its init. An external watcher owns teardown even after SIGKILL;
/// sweep older tables whose init no longer runs as well.
pub fn new_table() -> Result<PathBuf, String> {
    let tmp = std::env::temp_dir();
    sweep_tables(&tmp).map_err(|e| e.to_string())?;
    let dir = tmp.join(format!("{PRIVATE}{}", me()));
    let init = ProcessIdentity::running(me()).map_err(|e| e.to_string())?;
    start_watcher(init)?;
    Ok(dir)
}

fn sweep_tables(tmp: &Path) -> io::Result<()> {
    for e in std::fs::read_dir(tmp)? {
        let e = e?;
        let name = e.file_name();
        let init = name
            .to_str()
            .and_then(|n| n.strip_prefix(PRIVATE)?.parse().ok());
        if init.is_some_and(|p: i32| p == me() || bsd_info(p).is_none()) {
            // An active watcher still needs the records to kill descendants.
            // Its lock is dropped by the kernel even if the watcher is killed.
            let _holder = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(e.path().join(WATCHER))
            {
                Ok(file) => {
                    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
                        let error = io::Error::last_os_error();
                        if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
                            return Err(error);
                        }
                        continue;
                    }
                    Some(file)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            match std::fs::remove_dir_all(e.path()) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

fn context(exe: &Path) -> String {
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|e| format!("unreadable ({e})"));
    let tmp = std::env::var_os("TMPDIR")
        .map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_else(|| "(unset)".into());
    format!("exe={} cwd={cwd} TMPDIR={tmp}", exe.display())
}

/// Sibling `aim-lock-holder` when `cargo aim` published it; otherwise this
/// `linux-run`, which serves the same holder arguments.
fn lock_holder(exe: &Path) -> Result<PathBuf, String> {
    let sibling = exe.with_file_name("aim-lock-holder");
    let sibling_exists = sibling.is_file();
    let chosen = if sibling_exists {
        sibling
    } else {
        exe.to_path_buf()
    };
    std::fs::canonicalize(&chosen).map_err(|e| {
        format!(
            "stage=lock-holder path={} (sibling aim-lock-holder exists: {sibling_exists}) {}: {e}",
            chosen.display(),
            context(exe)
        )
    })
}

fn start_watcher(init: ProcessIdentity) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("stage=current-exe: {e}"))?;
    let args = [
        "--pidns-watch".to_string(),
        init.host_pid.to_string(),
        init.start_seconds.to_string(),
        init.start_microseconds.to_string(),
    ];
    let mut command = std::process::Command::new(&exe);
    command
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped());
    // Stderr stays inherited so the child's own diagnostic is visible.
    let mut child = aim_storage::inherited::stdio_only(&mut command)
        .spawn()
        .map_err(|e| {
            format!(
                "stage=spawn-watcher {}: args={args:?}: {e}",
                context(&exe)
            )
        })?;
    // Reap the intermediate helper before the guest can wait for children.
    // The watcher itself belongs to launchd, outside the guest namespace.
    let status = child.wait().map_err(|e| {
        format!(
            "stage=wait-watcher pid={} {}: {e}",
            child.id(),
            context(&exe)
        )
    })?;
    let mut ready = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut ready)
        .map_err(|e| {
            format!(
                "stage=read-watcher-stdout pid={} status={status:?} {}: {e}",
                child.id(),
                context(&exe)
            )
        })?;
    if !status.success() || ready != [1] {
        return Err(format!(
            "stage=watcher-startup pid={} status={status:?} ready_bytes={ready:?} (spawn succeeded; the child did not write the ready byte before exit) args={args:?} {}",
            child.id(),
            context(&exe)
        ));
    }
    Ok(())
}

/// Internal linux-run helper. Fork only here, in the fresh, single-threaded
/// helper, never in the guest's multithreaded runtime.
pub fn watch(init: ProcessIdentity) -> io::Result<()> {
    detach()?;
    let dir = std::env::temp_dir().join(format!("{PRIVATE}{}", init.host_pid));
    watch_table(&dir, init, || {
        let process = ProcessIdentity::running(me())?;
        let exe = std::env::current_exe()?;
        let controller =
            aim_storage::posix_broker::Controller::start(aim_storage::posix_broker::Config {
                endpoint: format!(
                    "dev.aim.posix.{}.{}.{}",
                    process.host_pid, process.start_seconds, process.start_microseconds
                ),
                holder: lock_holder(&exe).map_err(io::Error::other)?,
                startup_timeout: Duration::from_secs(5),
            })
            .map_err(|e| {
                io::Error::other(format!(
                    "stage=posix-controller {}: {e}",
                    context(&exe)
                ))
            })?;
        controller.bind_standalone(&dir, init)?;
        controller
            .owner_config()?
            .write(&dir.join("posix-control-owner"))?;
        report_ready()?;
        Ok(controller)
    })
}

/// Internal linux-run helper: watch the init of the existing namespace of
/// table `dir`, which a native init (guest-init) registered, and take its
/// members along when it dies, even by SIGKILL.
pub fn watch_init(dir: &Path, init: ProcessIdentity) -> io::Result<()> {
    detach()?;
    watch_existing_table(dir, init, report_ready)
}

/// Leave the starting process: the watcher belongs to launchd, outside
/// the guest's session and process group. Fork only in the fresh,
/// single-threaded helper.
fn detach() -> io::Result<()> {
    // SAFETY: no other threads or runtime owners have been initialized.
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {}
        // SAFETY: the intermediate process owns no state to tear down.
        _ => unsafe { libc::_exit(0) },
    }
    // SAFETY: detach from the guest's session and process group.
    if unsafe { libc::setsid() } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Close the readiness pipe on stdout before waiting.
fn report_ready() -> io::Result<()> {
    // SAFETY: the helper's stdout, which nothing else owns.
    let mut ready = unsafe { std::fs::File::from_raw_fd(1) };
    ready.write_all(&[1])
}

/// A kqueue with `init`'s exit registered, once `init` is known to run.
/// NOTE_EXIT survives exec and PID reuse.
fn exit_queue(init: ProcessIdentity) -> io::Result<OwnedFd> {
    let kq = unsafe { crate::hostlibc::kqueue() };
    if kq < 0 {
        return Err(io::Error::last_os_error());
    }
    let kq = unsafe { OwnedFd::from_raw_fd(kq) };
    let mut event: crate::hostlibc::kevent = unsafe { std::mem::zeroed() };
    event.ident = init.host_pid as usize;
    event.filter = crate::hostlibc::EVFILT_PROC;
    event.flags = crate::hostlibc::EV_ADD | crate::hostlibc::EV_ONESHOT;
    event.fflags = crate::hostlibc::NOTE_EXIT;
    if unsafe {
        crate::hostlibc::kevent(
            kq.as_raw_fd(),
            &event,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if !init.is_live() {
        return Err(io::Error::from_raw_os_error(libc::ESRCH));
    }
    Ok(kq)
}

fn wait_exit(kq: &OwnedFd) -> io::Result<()> {
    let mut event: crate::hostlibc::kevent = unsafe { std::mem::zeroed() };
    loop {
        match unsafe {
            crate::hostlibc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                &mut event,
                1,
                std::ptr::null(),
            )
        } {
            1 => return Ok(()),
            -1 if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) => {}
            _ => return Err(io::Error::last_os_error()),
        }
    }
}

/// Remove the private table `dir` of the dead init if it is still the
/// directory `original`: a reused PID may have made another one.
fn remove_private(dir: &Path, original: &std::fs::Metadata) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.dev() == original.dev() && m.ino() == original.ino() => {
            match std::fs::remove_dir_all(dir) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            }
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Lock the table's watcher file until the watcher is done: a later boot
/// sweeps the table's runtime only once it can take the lock
/// ([`aim_storage::process_namespace::wait_for_watcher`]).
fn hold_watcher_lock(holder: io::Result<std::fs::File>) -> io::Result<std::fs::File> {
    let holder =
        holder.map_err(|e| io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(libc::EIO)))?;
    if unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(holder)
}

fn watch_existing_table(
    dir: &Path,
    init: ProcessIdentity,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let kq = exit_queue(init)?;
    // Retain the directory: teardown walks this one, wherever it is by then.
    let directory = std::fs::File::open(dir)?;
    let _holder = hold_watcher_lock(
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(WATCHER)),
    )?;
    ready()?;
    let result = wait_exit(&kq);
    kill_members(&directory, init.host_pid)?;
    result
}

fn watch_table<T>(
    dir: &Path,
    init: ProcessIdentity,
    ready: impl FnOnce() -> io::Result<T>,
) -> io::Result<()> {
    // Register before creating the table: even death during startup leaves
    // either no table or a watcher.
    let kq = exit_queue(init)?;
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    // Retain the directory so its inode cannot be recycled under this watcher.
    let directory = std::fs::File::open(dir)?;
    let original = directory.metadata()?;
    let result = hold_watcher_lock(
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(dir.join(WATCHER)),
    )
    .and_then(|_holder| {
        let _owner = ready()?;
        wait_exit(&kq)
    });
    kill_members(&directory, init.host_pid)?;
    // Normal exit may already have removed it.
    remove_private(dir, &original)?;
    result
}

/// This process entered the namespace of table `dir` from outside (it was
/// not forked or exec'd by a member): record the group and session it
/// brought along, which read as 0 even once their leader is gone. One it
/// leads itself is the namespace's own.
pub fn enter(dir: &std::path::Path) {
    use std::io::Write;
    let file = dir.join(OUTSIDE);
    let known = std::fs::read_to_string(&file).unwrap_or_default();
    // SAFETY: trivial.
    let ids = unsafe { [libc::getpgid(0), libc::getsid(0)] };
    let line: String = ids
        .iter()
        .filter(|&&id| id > 0 && id != me() && !listed(&known, id))
        .map(|id| format!("{id}\n"))
        .collect();
    if !line.is_empty() {
        // One short O_APPEND write: entries of concurrent entrants do not mix.
        let _ = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&file)
            .and_then(|mut f| f.write_all(line.as_bytes()));
    }
}

/// This process is ending. The init of a private namespace takes it along:
/// the kernel kills every process of a pid namespace whose init exits
/// (pid_namespaces(7)), and its table goes.
pub fn leave() {
    let Some(dir) = super::cred::by_pid_dir()
        .filter(|d| d.file_name().and_then(|n| n.to_str()) == Some(&format!("{PRIVATE}{}", me())))
    else {
        return;
    };
    if let Err(error) = leave_table(dir, me()) {
        crate::diag!("linux-run: pid namespace teardown: {error}");
    }
}

fn leave_table(dir: &Path, init: i32) -> io::Result<()> {
    let directory = match std::fs::File::open(dir) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    kill_members(&directory, init)?;
    match std::fs::remove_dir_all(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// SIGKILL the live members of the table `directory` but its init. The
/// watcher passes the table its init ran with even if it was renamed
/// since: a later boot may have made a new table at its path, whose
/// processes are not this init's.
fn kill_members(directory: &std::fs::File, init: i32) -> io::Result<()> {
    // The table goes once no member can add to it: a member killed as it
    // starts may still be writing its files, and one may be forking.
    loop {
        let alive: Vec<i32> = table_members_info(directory)?
            .into_iter()
            .filter(|(p, info)| *p != init && info.pbi_status != crate::hostlibc::SZOMB)
            .map(|(p, _)| p)
            .collect();
        if alive.is_empty() {
            break;
        }
        for &p in &alive {
            // SAFETY: a process of this namespace.
            if unsafe { libc::kill(p, libc::SIGKILL) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
        }
        if !wait_exits(&alive) {
            return Err(io::Error::from_raw_os_error(libc::ETIMEDOUT));
        }
    }
    Ok(())
}

/// Wait until the processes `pids` have exited; false if one has not
/// within 10 s.
fn wait_exits(pids: &[i32]) -> bool {
    // SAFETY: a kqueue of our own, closed below.
    let kq = unsafe { crate::hostlibc::kqueue() };
    if kq < 0 {
        return false;
    }
    let mut left = 0;
    for &p in pids {
        // SAFETY: an all-zero kevent is valid.
        let mut ev: crate::hostlibc::kevent = unsafe { std::mem::zeroed() };
        ev.ident = p as usize;
        ev.filter = crate::hostlibc::EVFILT_PROC;
        ev.flags = crate::hostlibc::EV_ADD | crate::hostlibc::EV_ONESHOT;
        ev.fflags = crate::hostlibc::NOTE_EXIT;
        // SAFETY: registering one event; a process already gone is ESRCH.
        if unsafe { crate::hostlibc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) } == 0 {
            left += 1;
        }
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while left > 0 {
        let Some(t) = deadline.checked_duration_since(std::time::Instant::now()) else {
            break;
        };
        let ts = libc::timespec {
            tv_sec: t.as_secs() as libc::time_t,
            tv_nsec: t.subsec_nanos() as libc::c_long,
        };
        // SAFETY: an all-zero kevent is valid.
        let mut ev: crate::hostlibc::kevent = unsafe { std::mem::zeroed() };
        // SAFETY: waiting for one event into our buffer.
        match unsafe { crate::hostlibc::kevent(kq, std::ptr::null(), 0, &mut ev, 1, &ts) } {
            n if n > 0 => left -= 1,
            n if n < 0 && crate::errno::last() == libc::EINTR => {}
            _ => break,
        }
    }
    // SAFETY: our kqueue.
    unsafe { libc::close(kq) };
    left == 0
}

/// Whether the table's entry for `pid` names the running process `info`.
fn entry_names(dir: &std::path::Path, pid: i32, info: &crate::hostlibc::proc_bsdinfo) -> bool {
    std::fs::symlink_metadata(dir.join(pid.to_string()))
        .and_then(|m| m.modified())
        .is_ok_and(|written| written_after_start(written, info))
}

/// Whether an entry `written` then names the running process `info`.
fn written_after_start(written: SystemTime, info: &crate::hostlibc::proc_bsdinfo) -> bool {
    let started = SystemTime::UNIX_EPOCH
        + Duration::from_secs(info.pbi_start_tvsec)
        + Duration::from_micros(info.pbi_start_tvusec);
    started <= written
}

/// The members with their host process information: this process and the
/// live processes of the table. None without a table.
fn members_info() -> Option<Vec<(i32, crate::hostlibc::proc_bsdinfo)>> {
    let dir = super::cred::by_pid_dir()?;
    let me = me();
    let mut v: Vec<(i32, crate::hostlibc::proc_bsdinfo)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .filter(|&p: &i32| p > 0 && p != me)
        .filter_map(|p| Some((p, bsd_info(p)?)))
        .filter(|(p, info)| entry_names(dir, *p, info))
        .collect();
    v.extend(bsd_info(me).map(|i| (me, i)));
    v.sort_unstable_by_key(|m| m.0);
    Some(v)
}

/// The live processes the entries of the table `directory` name, read
/// through its descriptor rather than its path.
fn table_members_info(directory: &std::fs::File) -> io::Result<Vec<(i32, crate::hostlibc::proc_bsdinfo)>> {
    let mut members = Vec::new();
    for name in directory_names(directory)? {
        let Some(pid) = name.to_str().ok().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let Some(info) = bsd_info(pid) else {
            continue;
        };
        // SAFETY: zeroed plain data, filled by fstatat.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: an entry of our open directory into a local buffer.
        if unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } < 0
        {
            continue;
        }
        let written = SystemTime::UNIX_EPOCH
            + Duration::from_secs(stat.st_mtime as u64)
            + Duration::from_nanos(stat.st_mtime_nsec as u64);
        if written_after_start(written, &info) {
            members.push((pid, info));
        }
    }
    Ok(members)
}

/// The entry names of the open directory `directory`.
fn directory_names(directory: &std::fs::File) -> io::Result<Vec<std::ffi::CString>> {
    // SAFETY: a duplicate that fdopendir owns and closedir closes.
    let fd = unsafe { libc::dup(directory.as_raw_fd()) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: our duplicate descriptor of a directory.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the duplicate is still ours.
        unsafe { libc::close(fd) };
        return Err(error);
    }
    // The duplicate shares the offset of an earlier pass.
    // SAFETY: our stream, read until its end and closed below.
    unsafe { libc::rewinddir(stream) };
    let mut names = Vec::new();
    let result = loop {
        // SAFETY: as above; errno tells the end from an error.
        unsafe { *crate::hostlibc::__error() = 0 };
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let errno = unsafe { *crate::hostlibc::__error() };
            break if errno == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(errno))
            };
        }
        // SAFETY: readdir's entry, valid until the next call.
        names.push(unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_owned());
    };
    // SAFETY: our stream, closing the duplicate.
    unsafe { libc::closedir(stream) };
    result.map(|()| names)
}

static INIT_OWNER: std::sync::OnceLock<
    Result<Option<aim_storage::process_namespace::InitRegistration>, i64>,
> = std::sync::OnceLock::new();
static PID_READY: std::sync::OnceLock<Result<bool, i64>> = std::sync::OnceLock::new();
/// A process joins one namespace for its life. Retain its authenticated init
/// record, then validate incarnation only when resolving an externally named PID.
pub fn init_registration() -> Result<Option<aim_storage::process_namespace::InitRegistration>, i64>
{
    INIT_OWNER
        .get_or_init(|| {
            let Some(table) = super::cred::by_pid_dir() else {
                return Ok(None);
            };
            match aim_storage::process_namespace::InitRegistration::read(table) {
                Ok(init) => Ok(Some(init)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(-(crate::errno::from_darwin(
                    error.raw_os_error().unwrap_or(libc::EIO),
                ) as i64)),
            }
        })
        .clone()
}
fn pid_ready() -> Result<bool, i64> {
    *PID_READY.get_or_init(|| {
        let Some(table) = super::cred::by_pid_dir() else {
            return Ok(false);
        };
        match std::fs::read(table.join("namespace-pid-ready")) {
            Ok(bytes) if bytes == b"AIMNS-PID-READY1\n" => Ok(true),
            Ok(_) => Err(-(71i64)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => {
                Err(-(crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO)) as i64))
            }
        }
    })
}

/// Resolve a guest identifier without ever treating Darwin PID 1 as Android init.
pub fn host_pid(guest: i32) -> Result<i32, i64> {
    if guest == 1 {
        if shared_table().is_some() {
            return match assigned_host(1) {
                Ok(Some(host)) => Ok(host),
                Ok(None) => Err(-(ESRCH as i64)),
                Err(error) => Err(error),
            };
        }
        if let Some(host) = private_init_host() {
            if process_alive(host) {
                return Ok(host);
            }
        }
        let Some(init) = init_registration()? else {
            return Err(-(ESRCH as i64));
        };
        if !pid_ready()? || !init.process.is_live() {
            return Err(-(ESRCH as i64));
        }
        return Ok(init.process.host_pid);
    }
    match assigned_host(guest)? {
        Some(host) => return Ok(host),
        None => {}
    }
    if contains(guest) {
        Ok(guest)
    } else {
        Err(-(ESRCH as i64))
    }
}
pub fn is_namespace_init(host: i32) -> Result<bool, i64> {
    if shared_table().is_some() {
        return Ok(assigned_guest(host)? == Some(1));
    }
    Ok(is_private_init(host)
        || pid_ready()? && init_registration()?.is_some_and(|init| init.process.host_pid == host))
}

/// Whether host process `host` is the init of this process's private
/// namespace: the process the table was made for ([`new_table`]).
pub fn is_private_init(host: i32) -> bool {
    super::cred::by_pid_dir().is_some_and(|d| {
        d.file_name().and_then(|n| n.to_str()) == Some(&format!("{PRIVATE}{host}"))
    })
}

/// Native namespace init can receive only a signal whose real host handler is installed.
pub fn init_signal_allowed(host: i32, signal: i32) -> Result<bool, i64> {
    let Some(init) = init_registration()? else {
        return Ok(true);
    };
    if init.process.host_pid != host || !pid_ready()? {
        return Ok(true);
    }
    if signal == 0 {
        return Ok(true);
    }
    let table = super::cred::by_pid_dir().ok_or(-(ESRCH as i64))?;
    let caught = aim_storage::process_namespace::init_caught_signals(table, init.process).map_err(
        |error| -(crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO)) as i64),
    )?;
    Ok((1..=64).contains(&signal) && caught & (1u64 << (signal - 1)) != 0)
}

pub fn syscall_pid(pid: i32) -> Result<i32, i64> {
    if pid == 1 {
        return host_pid(pid);
    }
    match assigned_host(pid)? {
        Some(host) => Ok(host),
        None => Ok(pid),
    }
}

pub fn guest_pid(host: i32) -> Result<i32, i64> {
    if host <= 0 {
        return Ok(0);
    }
    if host == me() {
        return cached_self(host);
    }
    guest_pid_of(host)
}

/// The pid `clone`/`fork` returns for host process `host`, and the pid that
/// process observes from `getpid` once it is the main thread of its own group.
pub fn clone_child_pid(host: i32) -> i32 {
    guest_pid(host).unwrap_or(host)
}

fn guest_pid_of(host: i32) -> Result<i32, i64> {
    // A shared binder map wins over the private table. Each linux-run still
    // owns `aim-pidns-<its host pid>` for its identity and posix owner, and
    // that name would otherwise make every member pid 1.
    if shared_table().is_some() {
        return match assigned_guest(host)? {
            Some(guest) => Ok(guest),
            None => Ok(host),
        };
    }
    if private_init_host() == Some(host) {
        return Ok(1);
    }
    if pid_ready()? && init_registration()?.is_some_and(|init| init.process.host_pid == host) {
        return Ok(1);
    }
    match assigned_guest(host)? {
        Some(guest) => Ok(guest),
        None => Ok(host),
    }
}

fn cached_self(host: i32) -> Result<i32, i64> {
    static OWN: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    if let Some(id) = OWN.get() {
        return Ok(*id);
    }
    // A fork child restores its table after the first thread exists. Do not
    // remember the host pid from that earlier moment.
    if super::cred::by_pid_dir().is_none() {
        return Ok(host);
    }
    let id = guest_pid_of(host)?;
    let _ = OWN.set(id);
    Ok(id)
}

/// Host pid of this process's private namespace, from the table directory
/// `aim-pidns-<pid>` ([`new_table`]). Never Darwin PID 1.
fn private_init_host() -> Option<i32> {
    let dir = super::cred::by_pid_dir()?;
    let name = dir.file_name().and_then(|n| n.to_str())?;
    let host = name.strip_prefix(PRIVATE)?.parse().ok()?;
    (host > 1).then_some(host)
}

fn process_alive(host: i32) -> bool {
    if bsd_info(host).is_some() {
        return true;
    }
    // SAFETY: a process-existence probe. Linux test hosts have no proc_pidinfo.
    unsafe { libc::kill(host, 0) == 0 }
}

/// Guest pids stay below the task-id range (`tids::FIRST`). A live member's
/// host pid is never used as a guest pid, so translating twice is the same
/// as translating once.
const GUEST_PID_LAST: i32 = 100000;

struct MapLock(std::fs::File);
impl MapLock {
    fn acquire(table: &Path) -> Result<Self, i64> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(table.join("pid-map.lock"))
            .map_err(io_errno)?;
        // SAFETY: the lock file is ours.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } < 0 {
            return Err(-(crate::errno::last() as i64));
        }
        Ok(Self(file))
    }
}
impl Drop for MapLock {
    fn drop(&mut self) {
        // SAFETY: the lock file is ours.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn io_errno(error: std::io::Error) -> i64 {
    -(crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO)) as i64)
}

fn parse_triplet(text: &str) -> Option<(i32, u64, u64)> {
    let mut parts = text.trim().split('\t');
    Some((
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ))
}

fn stamp(host: i32) -> (u64, u64) {
    match ProcessIdentity::running(host) {
        Ok(id) => (id.start_seconds, id.start_microseconds),
        Err(_) => (0, 0),
    }
}

fn same_process(host: i32, seconds: u64, microseconds: u64) -> bool {
    match ProcessIdentity::running(host) {
        Ok(id) => id.start_seconds == seconds && id.start_microseconds == microseconds,
        Err(_) => seconds == 0 && microseconds == 0 && process_alive(host),
    }
}

fn write_atomic(path: &Path, text: &str) -> Result<(), i64> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(io_errno)?;
    std::fs::rename(&tmp, path).map_err(io_errno)?;
    Ok(())
}

/// `by-pid/shared-pidns` names the pid map of the binder these processes
/// share. The private table stays the identity directory.
const SHARED_LINK: &str = "shared-pidns";

fn shared_table() -> Option<std::path::PathBuf> {
    let by_pid = super::cred::by_pid_dir()?;
    let text = std::fs::read_to_string(by_pid.join(SHARED_LINK)).ok()?;
    let path = std::path::PathBuf::from(text.trim());
    path.is_dir().then_some(path)
}

fn map_table() -> Option<std::path::PathBuf> {
    shared_table().or_else(|| super::cred::by_pid_dir().cloned())
}

fn binder_table(name: &str) -> Result<std::path::PathBuf, String> {
    if name.is_empty() || name.len() > 200 {
        return Err("binder pid namespace: empty name".into());
    }
    let mut safe = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
            safe.push(c);
        } else {
            safe.push('_');
        }
    }
    if safe.is_empty() || safe == "." || safe == ".." || safe.contains("..") {
        return Err("binder pid namespace: empty name".into());
    }
    let dir = std::env::temp_dir().join("aim-binder-pidns").join(safe);
    std::fs::create_dir_all(&dir).map_err(|error| format!("binder pid namespace: {error}"))?;
    Ok(dir)
}

fn publish_shared(table: &Path) -> Result<(), String> {
    let by_pid = super::cred::by_pid_dir().ok_or_else(|| "pid namespace: no table".to_string())?;
    let text = format!("{}\n", table.display());
    let path = by_pid.join(SHARED_LINK);
    if std::fs::read_to_string(&path).ok().as_deref() == Some(text.as_str()) {
        return Ok(());
    }
    let tmp = by_pid.join(format!("{SHARED_LINK}.tmp"));
    std::fs::write(&tmp, &text).map_err(|error| format!("binder pid namespace: {error}"))?;
    std::fs::rename(&tmp, &path).map_err(|error| format!("binder pid namespace: {error}"))?;
    Ok(())
}

/// Join the pid map of binder `name`. The first process to enter it is
/// guest pid 1. A later process, including one that execs into a table
/// that already points here, takes the next guest pid from that map.
pub fn join_binder_namespace(name: &str) -> Result<(), String> {
    let table = binder_table(name)?;
    publish_shared(&table)?;
    assign_guest_pid(me()).map_err(|errno| format!("pid namespace: errno {}", -errno))?;
    Ok(())
}

/// A process that entered an existing table (`--by-pid`, exec) takes its
/// guest pid from the map that table already shares. A private table with
/// no shared map stays pid 1.
pub fn adopt_shared_namespace() -> Result<(), String> {
    if shared_table().is_none() {
        return Ok(());
    }
    assign_guest_pid(me()).map_err(|errno| format!("pid namespace: errno {}", -errno))?;
    Ok(())
}

fn assigned_guest(host: i32) -> Result<Option<i32>, i64> {
    let Some(table) = map_table() else {
        return Ok(None);
    };
    let path = table.join("pid-guest").join(host.to_string());
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_errno(error)),
    };
    let Some((guest, seconds, microseconds)) = parse_triplet(&text) else {
        return Ok(None);
    };
    if same_process(host, seconds, microseconds) {
        return Ok(Some(guest));
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(table.join("pid-host").join(guest.to_string()));
    Ok(None)
}

fn assigned_host(guest: i32) -> Result<Option<i32>, i64> {
    let Some(table) = map_table() else {
        return Ok(None);
    };
    let path = table.join("pid-host").join(guest.to_string());
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_errno(error)),
    };
    let Some((host, seconds, microseconds)) = parse_triplet(&text) else {
        return Ok(None);
    };
    if same_process(host, seconds, microseconds) {
        return Ok(Some(host));
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(table.join("pid-guest").join(host.to_string()));
    Err(-(ESRCH as i64))
}

fn alloc_guest_id(table: &Path, host: i32) -> Result<i32, i64> {
    let next_path = table.join("pid-next");
    let mut next = std::fs::read_to_string(&next_path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(2);
    if next < 2 {
        next = 2;
    }
    let host_dir = table.join("pid-host");
    while next < GUEST_PID_LAST
        && (next == host
            || next == 1
            || contains(next)
            || host_dir.join(next.to_string()).exists())
    {
        next += 1;
    }
    if next >= GUEST_PID_LAST {
        return Err(-(crate::errno::EAGAIN as i64));
    }
    std::fs::write(&next_path, format!("{}\n", next + 1)).map_err(io_errno)?;
    Ok(next)
}

/// Record host process `host` in this namespace's pid translation. The
/// namespace init is 1. Every other member receives a guest pid that is not
/// its host pid. Without a table the host pid is already the guest pid.
fn write_assignment(table: &Path, host: i32, guest: i32) -> Result<i32, i64> {
    let (seconds, microseconds) = stamp(host);
    std::fs::create_dir_all(table.join("pid-guest")).map_err(io_errno)?;
    std::fs::create_dir_all(table.join("pid-host")).map_err(io_errno)?;
    let host_path = table.join("pid-host").join(guest.to_string());
    let guest_path = table.join("pid-guest").join(host.to_string());
    write_atomic(
        &host_path,
        &format!("{host}\t{seconds}\t{microseconds}\n"),
    )?;
    if let Err(error) = write_atomic(
        &guest_path,
        &format!("{guest}\t{seconds}\t{microseconds}\n"),
    ) {
        let _ = std::fs::remove_file(&host_path);
        return Err(error);
    }
    Ok(guest)
}

pub fn assign_guest_pid(host: i32) -> Result<i32, i64> {
    if host <= 0 {
        return Err(-(crate::errno::EINVAL as i64));
    }
    let Some(table) = map_table() else {
        return Ok(host);
    };
    if let Some(guest) = assigned_guest(host)? {
        return Ok(guest);
    }
    // A private namespace's init is pid 1 without a map file. A shared
    // binder map records pid 1 explicitly, so a later member of its own
    // private table is not init of the shared map.
    let shared = shared_table().is_some();
    if !shared && is_namespace_init(host)? {
        return Ok(1);
    }
    let _lock = MapLock::acquire(&table)?;
    if let Some(guest) = assigned_guest(host)? {
        return Ok(guest);
    }
    if shared {
        // `pid-init` stays after pid 1 exits, so a later member does not
        // become pid 1. Linux does not reuse pid 1 either.
        let claim = std::fs::read_to_string(table.join("pid-init"))
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok());
        let init = match assigned_host(1) {
            Ok(recorded) => recorded,
            Err(error) if error == -(ESRCH as i64) => None,
            Err(error) => return Err(error),
        };
        if init.is_none() && claim.is_none_or(|claimed| claimed == host) {
            if claim.is_none() {
                std::fs::write(table.join("pid-init"), format!("{host}\n")).map_err(io_errno)?;
            }
            return write_assignment(&table, host, 1);
        }
    } else if is_namespace_init(host)? {
        return Ok(1);
    }
    let guest = alloc_guest_id(&table, host)?;
    write_assignment(&table, host, guest)
}

/// Drop the translation for host process `host`. A clone that never became
/// ready does not keep a guest pid.
pub fn release_guest_pid(host: i32) -> Result<(), i64> {
    let Some(table) = map_table() else {
        return Ok(());
    };
    let _lock = MapLock::acquire(&table)?;
    let guest_path = table.join("pid-guest").join(host.to_string());
    if let Ok(text) = std::fs::read_to_string(&guest_path) {
        if let Some((guest, _, _)) = parse_triplet(&text) {
            let _ = std::fs::remove_file(table.join("pid-host").join(guest.to_string()));
        }
    }
    let _ = std::fs::remove_file(&guest_path);
    Ok(())
}

/// The pids of the members, in order. None without a table.
pub fn members() -> Option<Vec<i32>> {
    if shared_table().is_some() {
        return shared_hosts();
    }
    Some(members_info()?.into_iter().map(|m| m.0).collect())
}

fn shared_hosts() -> Option<Vec<i32>> {
    let table = shared_table()?;
    let mut hosts = Vec::new();
    if let Ok(entries) = std::fs::read_dir(table.join("pid-guest")) {
        for entry in entries.flatten() {
            let Some(host) = entry.file_name().to_str().and_then(|name| name.parse().ok()) else {
                continue;
            };
            if shared_member(host) && process_alive(host) {
                hosts.push(host);
            }
        }
    }
    if !hosts.contains(&me()) {
        hosts.push(me());
    }
    Some(hosts)
}

/// Whether host process `pid` is in the namespace (without one, whether it
/// exists).
pub fn contains(pid: i32) -> bool {
    if pid == me() {
        return true;
    }
    if shared_member(pid) {
        return true;
    }
    let dir = super::cred::by_pid_dir();
    pid > 0
        && bsd_info(pid).is_some_and(|info| {
            dir.is_none_or(|d| info.pbi_ppid as i32 == me() || entry_names(d, pid, &info))
        })
}

/// Host `pid` has a live translation in the binder pid map this process joined.
pub fn shared_member(pid: i32) -> bool {
    shared_table().is_some() && matches!(assigned_guest(pid), Ok(Some(guest)) if guest > 0)
}

/// Whether host process `pid` exists and has not exited.
pub fn running(pid: i32) -> bool {
    bsd_info(pid).is_some_and(|i| i.pbi_status != crate::hostlibc::SZOMB)
}

/// Whether host process `pid` has exited or is exiting, and is not reaped.
pub fn ending(pid: i32) -> bool {
    // <sys/proc_info.h>: the process is working its way in exit().
    const PROC_FLAG_INEXIT: u32 = 4;
    bsd_info(pid)
        .is_some_and(|i| i.pbi_status == crate::hostlibc::SZOMB || i.pbi_flags & PROC_FLAG_INEXIT != 0)
}

/// Whether host process `pid` is a child of this one (zombies too).
pub fn is_child(pid: i32) -> bool {
    bsd_info(pid).is_some_and(|i| i.pbi_ppid as i32 == me())
}

/// A host pid as the namespace numbers it: itself for a member, else 0.
pub fn vnr(pid: i32) -> i32 {
    if contains(pid) { pid } else { 0 }
}

/// `pid` if it is in the namespace, else ESRCH.
pub fn check(pid: i32) -> Result<i32, i64> {
    if contains(pid) {
        Ok(pid)
    } else {
        Err(-(ESRCH as i64))
    }
}

/// Retained incarnations of a controlling terminal's actual namespace group.
pub(super) fn tty_group_members(
    pgrp: i32,
    sid: i32,
) -> Result<Vec<aim_storage::process_namespace::ProcessIdentity>, crate::errno::Errno> {
    let table = super::cred::by_pid_dir().ok_or(crate::errno::ESRCH)?;
    let mut members = Vec::new();
    for entry in std::fs::read_dir(table)
        .map_err(|error| crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO)))?
    {
        let entry = entry.map_err(|error| {
            crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
        })?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if pid <= 1 {
            continue;
        }
        let Some(info) = bsd_info(pid) else {
            continue;
        };
        if info.pbi_pgid as i32 != pgrp || unsafe { libc::getsid(pid) } != sid {
            continue;
        }
        let process =
            aim_storage::process_namespace::ProcessIdentity::running(pid).map_err(|error| {
                crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
            })?;
        aim_storage::posix_broker::read_credentials(table, process).map_err(|error| {
            crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
        })?;
        if process.is_live() {
            members.push(process);
        }
    }
    if members.is_empty() {
        Err(crate::errno::ESRCH)
    } else {
        Ok(members)
    }
}
pub(super) fn tty_group_orphaned(
    members: &[aim_storage::process_namespace::ProcessIdentity],
    pgrp: i32,
    sid: i32,
) -> Result<bool, crate::errno::Errno> {
    let table = super::cred::by_pid_dir().ok_or(crate::errno::ESRCH)?;
    for member in members {
        if !member.is_live() {
            continue;
        }
        let Some(info) = bsd_info(member.host_pid) else {
            continue;
        };
        let parent = info.pbi_ppid as i32;
        if parent <= 1
            || is_namespace_init(parent).map_err(|error| (-error) as crate::errno::Errno)?
        {
            continue;
        }
        let Some(parent_info) = bsd_info(parent) else {
            continue;
        };
        if parent_info.pbi_pgid as i32 == pgrp || unsafe { libc::getsid(parent) } != sid {
            continue;
        }
        let process =
            aim_storage::process_namespace::ProcessIdentity::running(parent).map_err(|error| {
                crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
            })?;
        aim_storage::posix_broker::read_credentials(table, process).map_err(|error| {
            crate::errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
        })?;
        if process.is_live() {
            return Ok(false);
        }
    }
    Ok(true)
}
/// The members in process group `pgrp`. None without a table.
pub fn group(pgrp: i32) -> Option<Vec<i32>> {
    let pgrp = syscall_pid(pgrp).ok()?;
    Some(
        members_info()?
            .into_iter()
            .filter(|m| m.1.pbi_pgid as i32 == pgrp)
            .map(|m| m.0)
            .collect(),
    )
}

/// A session or process group id as the namespace numbers it: its own id
/// if it was made inside, by a member that leads it or led it and exited,
/// else 0 (pid_vnr of a pid from the parent namespace). One whose leader
/// is gone was made inside unless a process brought it in ([`enter`]).
pub fn id_in_ns(id: i32) -> i32 {
    let inside = contains(id)
        || (bsd_info(id).is_none()
            && !brought_in(id)
            && members_info().is_none_or(|m| m.iter().any(|(_, info)| info.pbi_pgid as i32 == id)));
    if inside {
        guest_pid(id).unwrap_or(0)
    } else {
        0
    }
}

fn listed(ids: &str, id: i32) -> bool {
    ids.split_whitespace().any(|i| i.parse() == Ok(id))
}

/// Whether `id` is a group or session a process brought in from outside.
fn brought_in(id: i32) -> bool {
    super::cred::by_pid_dir()
        .and_then(|d| std::fs::read_to_string(d.join(OUTSIDE)).ok())
        .is_some_and(|ids| listed(&ids, id))
}

#[cfg(test)]
mod registration_tests {
    use super::*;
    use std::process::Command;
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
            }
            let _ = self.0.wait();
        }
    }
    fn sleeper() -> Child {
        Child(Command::new("/bin/sleep").arg("60").spawn().unwrap())
    }
    fn test_table(init: ProcessIdentity) -> PathBuf {
        std::env::temp_dir().join(format!(
            "aim-pidns-test-{}-{}-{}",
            init.host_pid, init.start_seconds, init.start_microseconds
        ))
    }
    #[test]
    fn watcher_tears_down_only_its_namespace_after_sigkill() {
        struct Owner(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Owner {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let retired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owner = Owner(retired.clone());
        let mut init = sleeper();
        let mut member = sleeper();
        let mut outside = sleeper();
        let identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let table = test_table(identity);
        let watched = table.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = std::thread::spawn(move || {
            watch_table(&watched, identity, || {
                tx.send(()).unwrap();
                Ok(owner)
            })
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!retired.load(std::sync::atomic::Ordering::SeqCst));
        std::fs::write(table.join(member.0.id().to_string()), "member").unwrap();
        init.0.kill().unwrap();
        init.0.wait().unwrap();
        watcher.join().unwrap().unwrap();
        assert!(retired.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!table.exists());
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(member.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(outside.0.try_wait().unwrap().is_none());
    }
    /// A native init's members die with it even when it is SIGKILLed, as
    /// those of a Linux pid namespace whose init exits (#2763).
    #[test]
    fn init_watcher_kills_an_existing_namespace_after_sigkill() {
        let mut init = sleeper();
        let mut member = sleeper();
        let mut outside = sleeper();
        let identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let table = test_table(identity);
        std::fs::create_dir(&table).unwrap();
        for process in [&init, &member] {
            std::fs::write(table.join(process.0.id().to_string()), "member").unwrap();
        }
        let watched = table.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = std::thread::spawn(move || {
            watch_existing_table(&watched, identity, || {
                tx.send(()).unwrap();
                Ok(())
            })
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(member.0.try_wait().unwrap().is_none());
        let lock = std::fs::File::open(table.join(WATCHER)).unwrap();
        assert_ne!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        init.0.kill().unwrap();
        init.0.wait().unwrap();
        aim_storage::process_namespace::wait_for_watcher(&table).unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            member.0.try_wait().unwrap().and_then(|s| s.signal()),
            Some(libc::SIGKILL)
        );
        watcher.join().unwrap().unwrap();
        assert!(outside.0.try_wait().unwrap().is_none());
        std::fs::remove_dir_all(table).unwrap();
    }
    /// The watcher kills the members of the table its init ran with, even
    /// once a later boot renamed it away and made a new table at its path,
    /// and leaves the new table and its processes alone.
    #[test]
    fn init_watcher_kills_only_its_own_table_after_a_new_one_replaces_it() {
        let mut init = sleeper();
        let mut member = sleeper();
        let mut newcomer = sleeper();
        let identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let table = test_table(identity);
        std::fs::create_dir(&table).unwrap();
        for process in [&init, &member] {
            std::fs::write(table.join(process.0.id().to_string()), "member").unwrap();
        }
        let watched = table.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = std::thread::spawn(move || {
            watch_existing_table(&watched, identity, || {
                tx.send(()).unwrap();
                Ok(())
            })
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let swept = table.with_extension("swept");
        std::fs::rename(&table, &swept).unwrap();
        std::fs::create_dir(&table).unwrap();
        std::fs::write(table.join(newcomer.0.id().to_string()), "member").unwrap();
        init.0.kill().unwrap();
        init.0.wait().unwrap();
        watcher.join().unwrap().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(member.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(newcomer.0.try_wait().unwrap().is_none());
        assert!(table.join(newcomer.0.id().to_string()).exists());
        std::fs::remove_dir_all(table).unwrap();
        std::fs::remove_dir_all(swept).unwrap();
    }
    #[test]
    fn watcher_rejects_a_reused_pid_before_creating_a_table() {
        let init = sleeper();
        let mut identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let table = test_table(identity);
        identity.start_seconds -= 1;
        let error = watch_table::<()>(&table, identity, || panic!("not ready")).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ESRCH));
        assert!(!table.exists());
    }
    #[test]
    fn watcher_does_not_remove_a_replacement_table() {
        let mut init = sleeper();
        let identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let table = test_table(identity);
        let watched = table.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = std::thread::spawn(move || {
            watch_table(&watched, identity, || {
                tx.send(()).unwrap();
                Ok(())
            })
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let old = table.with_extension("old");
        std::fs::rename(&table, &old).unwrap();
        std::fs::create_dir(&table).unwrap();
        std::fs::write(table.join("replacement"), "keep").unwrap();
        init.0.kill().unwrap();
        init.0.wait().unwrap();
        watcher.join().unwrap().unwrap();
        assert_eq!(std::fs::read(table.join("replacement")).unwrap(), b"keep");
        std::fs::remove_dir_all(table).unwrap();
        std::fs::remove_dir_all(old).unwrap();
    }
    #[test]
    fn watcher_removes_a_table_if_readiness_fails() {
        let init = sleeper();
        let identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let table = test_table(identity);
        let error = watch_table::<()>(&table, identity, || {
            Err(io::Error::from_raw_os_error(libc::EPIPE))
        })
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPIPE));
        assert!(!table.exists());
    }
    #[test]
    fn sweeping_retains_a_watchers_table_until_its_lock_is_released() {
        let mut init = sleeper();
        let identity = ProcessIdentity::running(init.0.id() as i32).unwrap();
        let root = test_table(identity);
        let table = root.join(format!("{PRIVATE}{}", identity.host_pid));
        std::fs::create_dir_all(&table).unwrap();
        let holder = std::fs::File::create(table.join(WATCHER)).unwrap();
        assert_eq!(unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX) }, 0);
        init.0.kill().unwrap();
        init.0.wait().unwrap();
        sweep_tables(&root).unwrap();
        assert!(table.exists());
        drop(holder);
        // A concurrent subprocess test can briefly inherit the descriptor
        // between fork and exec, before close-on-exec releases its copy.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while table.exists() && std::time::Instant::now() < deadline {
            sweep_tables(&root).unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!table.exists());
        std::fs::remove_dir(root).unwrap();
    }
    #[test]
    #[ignore = "subprocess helper exercised by registered_init_maps_actual_process_without_touching_host_pid_one"]
    fn child_mapping_probe() {
        let mut table = String::new();
        std::io::stdin().read_line(&mut table).unwrap();
        super::super::cred::init(
            super::super::cred::Identity::default(),
            Some(std::path::PathBuf::from(table.trim())),
        );
        let table = std::path::PathBuf::from(table.trim());
        let input = std::fs::read_to_string(table.join("test-paths")).unwrap();
        let mut paths = input.lines();
        crate::vfs::init(
            std::path::Path::new(paths.next().unwrap()),
            Some(std::path::Path::new(paths.next().unwrap())),
        )
        .unwrap();
        assert_eq!(
            host_pid(1).unwrap(),
            init_registration().unwrap().unwrap().process.host_pid
        );
        assert_ne!(host_pid(1).unwrap(), 1);
        let host = host_pid(1).unwrap();
        assert!(init_signal_allowed(host, 0).unwrap());
        assert!(init_signal_allowed(host, 15).unwrap());
        assert!(!init_signal_allowed(host, 9).unwrap());
        assert!(!init_signal_allowed(host, 19).unwrap());
        // Dropped, as Linux drops a signal init does not handle: the send
        // succeeds.
        assert_eq!(super::super::signal::kill([1, 9, 0, 0, 0, 0]), 0);
        assert_eq!(super::super::signal::kill([1, 0, 0, 0, 0, 0]), 0);
        let header = [0x20080522u32, 1];
        let mut capabilities = [0u32; 6];
        assert_eq!(
            super::super::cred::capget([
                header.as_ptr() as u64,
                capabilities.as_mut_ptr() as u64,
                0,
                0,
                0,
                0
            ]),
            0
        );
        let mut queue = [0u8; 128];
        let info =
            super::super::sigframe::Siginfo::from_sender(15, -1, unsafe { libc::getpid() }, 0);
        unsafe { info.write(queue.as_mut_ptr() as u64) }.unwrap();
        assert_eq!(
            super::super::signal::rt_sigqueueinfo([1, 15, queue.as_ptr() as u64, 0, 0, 0]),
            -(crate::errno::EOPNOTSUPP as i64)
        );
        let mut status = 0i32;
        assert_eq!(
            super::super::wait::wait4([1, (&mut status as *mut i32) as u64, 1, 0, 0, 0]),
            -(libc::ECHILD as i64)
        );
        assert_eq!(
            super::super::pstate::getpgid([1, 0, 0, 0, 0, 0]),
            id_in_ns(unsafe { libc::getpgid(host) }) as i64
        );
        assert_eq!(
            super::super::pstate::getsid([1, 0, 0, 0, 0, 0]),
            id_in_ns(unsafe { libc::getsid(host) }) as i64
        );
        assert_eq!(
            super::super::cred::getpriority([0, 1, 0, 0, 0, 0]),
            20 - unsafe { libc::getpriority(libc::PRIO_PROCESS, host as u32) } as i64
        );
        assert_eq!(guest_pid(host_pid(1).unwrap()).unwrap(), 1);
        assert_eq!(syscall_pid(unsafe { libc::getpid() }).unwrap(), unsafe {
            libc::getpid()
        });
        assert!(
            !contains(1),
            "Darwin PID1 must not become a host-roster member"
        );
        let path = std::ffi::CString::new("/proc/1/mountinfo").unwrap();
        let fd = super::super::fs::openat([
            crate::vfs::LINUX_AT_FDCWD as u64,
            path.as_ptr() as u64,
            0,
            0,
            0,
            0,
        ]);
        assert!(fd >= 0, "mountinfoopen {fd}");
        let mut buffer = [0u8; 8192];
        let read = super::super::fs::read([
            fd as u64,
            buffer.as_mut_ptr() as u64,
            buffer.len() as u64,
            0,
            0,
            0,
        ]);
        assert!(read > 0);
        assert!(String::from_utf8_lossy(&buffer[..read as usize]).contains("/actual-init-mount"));
        assert_eq!(super::super::fs::close([fd as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(super::super::process::getppid(), 1);
    }
    #[test]
    fn registered_init_maps_actual_process_without_touching_host_pid_one() {
        let root = aim_paths::scratch_dir("aim-init-map");
        let actual =
            aim_storage::process_namespace::ProcessIdentity::running(unsafe { libc::getpid() })
                .unwrap();
        aim_storage::process_namespace::InitRegistration::register(
            &root,
            actual,
            "actual-mount-owner",
        )
        .unwrap();
        aim_storage::process_namespace::register_mount_namespace(
            &root,
            actual,
            "actual-mount-owner",
        )
        .unwrap();
        let runtime = root
            .parent()
            .unwrap()
            .join(format!("runtime-init-map-{}", std::process::id()));
        std::fs::create_dir_all(&runtime).unwrap();
        let image = runtime.join("image");
        std::fs::create_dir(&image).unwrap();
        let mount = runtime.join("actual-mount");
        std::fs::create_dir(&mount).unwrap();
        let map = runtime.join("path-map");
        let text = format!(
            "root\t/\t{}\nrw\t/data\t{}\n",
            image.display(),
            runtime.display()
        );
        std::fs::write(&map, &text).unwrap();
        let owner =
            aim_storage::mount_namespace::Namespace::open(&runtime, "actual-mount-owner").unwrap();
        owner.initialize(&text).unwrap();
        owner
            .append(&format!(
                "rw\t/actual-init-mount\t{}\ttmpfs\ttmpfs\n",
                mount.display()
            ))
            .unwrap();
        std::fs::write(
            root.join(actual.host_pid.to_string()),
            b"actual-host-roster",
        )
        .unwrap();
        std::fs::write(
            root.join("test-paths"),
            format!("{}\n{}\n", image.display(), map.display()),
        )
        .unwrap();
        aim_storage::process_namespace::register_init_signals(&root, actual, 1u64 << (15 - 1))
            .unwrap();
        aim_storage::process_namespace::InitRegistration::read(&root)
            .unwrap()
            .activate_pid_mapping(&root)
            .unwrap();
        use std::{io::Write, process::Stdio};
        let mut child = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::pidns::registration_tests::child_mapping_probe",
                    "--ignored",
                    "--nocapture",
                ])
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let child_identity =
            aim_storage::process_namespace::ProcessIdentity::running(child.0.id() as i32).unwrap();
        aim_storage::process_namespace::register_mount_namespace(
            &root,
            child_identity,
            "actual-mount-owner",
        )
        .unwrap();
        writeln!(child.0.stdin.take().unwrap(), "{}", root.display()).unwrap();
        assert!(child.0.wait().unwrap().success());
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(runtime).unwrap();
    }

    /// The process that execs as init is guest pid 1, and clone's return
    /// value is the distinct guest pid the child observes.
    #[test]
    fn init_is_guest_pid_one_and_fork_returns_the_child_guest_pid() {
        use std::{io::Read, process::Stdio};
        let mut child = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::pidns::registration_tests::init_pid_one_probe",
                    "--ignored",
                    "--nocapture",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stdout = child.0.stdout.take().unwrap();
        let mut stderr = child.0.stderr.take().unwrap();
        let status = child.0.wait().unwrap();
        let mut out = String::new();
        let mut err = String::new();
        stdout.read_to_string(&mut out).unwrap();
        stderr.read_to_string(&mut err).unwrap();
        assert!(status.success(), "init probe failed\n{out}{err}");
    }

    #[test]
    #[ignore = "spawned by init_is_guest_pid_one_and_fork_returns_the_child_guest_pid"]
    fn init_pid_one_probe() {
        use std::{
            io::{Read, Write},
            process::Stdio,
        };
        let host = unsafe { libc::getpid() };
        let table = std::env::temp_dir().join(format!("{PRIVATE}{host}"));
        let _cleanup = DirGuard(table.clone());
        std::fs::create_dir_all(&table).unwrap();
        super::super::cred::init(
            super::super::cred::Identity::default(),
            Some(table.clone()),
        );
        assert_eq!(super::super::process::guest_getpid(), 1);
        assert_eq!(super::super::process::guest_tid(), 1);
        assert_eq!(host_pid(1).unwrap(), host);
        assert_ne!(host_pid(1).unwrap(), 1);
        assert!(!contains(1), "Darwin PID 1 must not become a host-roster member");
        assert_eq!(syscall_pid(1).unwrap(), host);
        assert_eq!(guest_pid(host).unwrap(), 1);

        let mut grand = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::pidns::registration_tests::child_guest_pid_probe",
                    "--ignored",
                    "--nocapture",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let grandchild = grand.0.id() as i32;
        let mut stdout = grand.0.stdout.take().unwrap();
        let mut stderr = grand.0.stderr.take().unwrap();
        let mut input = grand.0.stdin.take().unwrap();
        writeln!(input, "{}", table.display()).unwrap();
        let guest = assign_guest_pid(grandchild).unwrap();
        assert_ne!(guest, grandchild, "clone must not return the host pid");
        assert_ne!(guest, 1);
        assert_eq!(clone_child_pid(grandchild), guest);
        assert_eq!(syscall_pid(guest).unwrap(), grandchild);
        assert_eq!(guest_pid(grandchild).unwrap(), guest);
        writeln!(input, "go").unwrap();
        drop(input);
        let status = grand.0.wait().unwrap();
        let mut out = String::new();
        let mut err = String::new();
        stdout.read_to_string(&mut out).unwrap();
        stderr.read_to_string(&mut err).unwrap();
        assert!(status.success(), "child probe failed\n{out}{err}");
        let observed = std::fs::read_to_string(table.join("child-observed")).unwrap();
        assert_eq!(observed.trim(), format!("{guest} {guest}"));
    }

    #[test]
    #[ignore = "spawned by init_pid_one_probe"]
    fn child_guest_pid_probe() {
        use std::io::BufRead;
        let mut table = String::new();
        std::io::stdin().read_line(&mut table).unwrap();
        let mut go = String::new();
        std::io::stdin().read_line(&mut go).unwrap();
        assert_eq!(go.trim(), "go");
        super::super::cred::init(
            super::super::cred::Identity::default(),
            Some(std::path::PathBuf::from(table.trim())),
        );
        let pid = super::super::process::guest_getpid();
        let tid = super::super::process::guest_tid();
        assert_eq!(pid, tid, "gettid of the main thread is the guest pid");
        assert_ne!(pid, unsafe { libc::getpid() } as i64);
        let parent = unsafe { libc::getppid() };
        let ppid = super::super::process::getppid();
        if contains(parent) {
            assert_eq!(ppid, 1, "a child of init observes getppid 1");
        } else {
            assert_eq!(ppid, 0, "a parent the roster cannot see is 0");
        }
        std::fs::write(
            std::path::PathBuf::from(table.trim()).join("child-observed"),
            format!("{pid} {tid}\n"),
        )
        .unwrap();
    }

    /// A lone private table is pid 1. Two processes that join one map are
    /// not: the first stays pid 1, and a later process observes a different
    /// guest pid. A child of that first process observes getppid 1.
    #[test]
    fn two_members_of_one_table_are_not_both_pid_one() {
        use std::{io::Read, process::Stdio};
        let mut child = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::pidns::registration_tests::shared_init_probe",
                    "--ignored",
                    "--nocapture",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut stdout = child.0.stdout.take().unwrap();
        let mut stderr = child.0.stderr.take().unwrap();
        let status = child.0.wait().unwrap();
        let mut out = String::new();
        let mut err = String::new();
        stdout.read_to_string(&mut out).unwrap();
        stderr.read_to_string(&mut err).unwrap();
        assert!(status.success(), "shared init probe failed\n{out}{err}");
    }

    #[test]
    #[ignore = "spawned by two_members_of_one_table_are_not_both_pid_one"]
    fn shared_init_probe() {
        use std::{io::Write, process::Stdio};
        let host = unsafe { libc::getpid() };
        let table = std::env::temp_dir().join(format!("{PRIVATE}{host}"));
        let _cleanup = DirGuard(table.clone());
        std::fs::create_dir_all(&table).unwrap();
        super::super::cred::init(
            super::super::cred::Identity::default(),
            Some(table.clone()),
        );
        assert!(is_private_init(host));
        assert_eq!(
            super::super::process::guest_getpid(),
            1,
            "a lone private table is pid 1"
        );
        assert_eq!(super::super::process::guest_tid(), 1);
        let name = format!("aim.shared.{host}");
        let shared = std::env::temp_dir().join("aim-binder-pidns").join(&name);
        let _shared_cleanup = DirGuard(shared);
        join_binder_namespace(&name).unwrap();
        assert_eq!(
            super::super::process::guest_getpid(),
            1,
            "the first member of a shared map is pid 1"
        );
        assert_eq!(host_pid(1).unwrap(), host);
        assert_ne!(host_pid(1).unwrap(), 1);

        let observed = table.join("member-observed");
        let mut member = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::pidns::registration_tests::shared_member_probe",
                    "--ignored",
                    "--nocapture",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let member_host = member.0.id() as i32;
        let mut member_out = member.0.stdout.take().unwrap();
        let mut member_err = member.0.stderr.take().unwrap();
        let mut member_in = member.0.stdin.take().unwrap();
        writeln!(member_in, "{name}").unwrap();
        writeln!(member_in, "{}", table.display()).unwrap();
        drop(member_in);
        let member_status = member.0.wait().unwrap();
        let mut out = String::new();
        let mut err = String::new();
        member_out.read_to_string(&mut out).unwrap();
        member_err.read_to_string(&mut err).unwrap();
        assert!(member_status.success(), "shared member probe failed\n{out}{err}");
        let member_guest: i32 = std::fs::read_to_string(&observed)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_ne!(member_guest, 1, "a later member is not pid 1");
        assert_ne!(member_guest, member_host);
        assert_ne!(member_guest, host);
        assert_eq!(guest_pid(member_host).unwrap(), member_guest);
        assert_eq!(syscall_pid(member_guest).unwrap(), member_host);

        let mut grand = Child(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sys::pidns::registration_tests::child_guest_pid_probe",
                    "--ignored",
                    "--nocapture",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let grandchild = grand.0.id() as i32;
        let mut grand_out = grand.0.stdout.take().unwrap();
        let mut grand_err = grand.0.stderr.take().unwrap();
        let mut grand_in = grand.0.stdin.take().unwrap();
        writeln!(grand_in, "{}", table.display()).unwrap();
        let guest = assign_guest_pid(grandchild).unwrap();
        assert_ne!(guest, 1);
        assert_ne!(guest, grandchild);
        assert_ne!(guest, member_guest);
        assert_eq!(clone_child_pid(grandchild), guest);
        writeln!(grand_in, "go").unwrap();
        drop(grand_in);
        let grand_status = grand.0.wait().unwrap();
        out.clear();
        err.clear();
        grand_out.read_to_string(&mut out).unwrap();
        grand_err.read_to_string(&mut err).unwrap();
        assert!(grand_status.success(), "child of shared init failed\n{out}{err}");
        let child_observed = std::fs::read_to_string(table.join("child-observed")).unwrap();
        assert_eq!(child_observed.trim(), format!("{guest} {guest}"));
    }

    #[test]
    #[ignore = "spawned by shared_init_probe"]
    fn shared_member_probe() {
        use std::io::BufRead;
        let mut name = String::new();
        std::io::stdin().read_line(&mut name).unwrap();
        let mut report = String::new();
        std::io::stdin().read_line(&mut report).unwrap();
        let host = unsafe { libc::getpid() };
        let own = std::env::temp_dir().join(format!("{PRIVATE}{host}"));
        let _cleanup = DirGuard(own.clone());
        std::fs::create_dir_all(&own).unwrap();
        super::super::cred::init(
            super::super::cred::Identity::default(),
            Some(own),
        );
        assert!(
            is_private_init(host),
            "this process's own table would make it pid 1"
        );
        join_binder_namespace(name.trim()).unwrap();
        let pid = super::super::process::guest_getpid();
        let tid = super::super::process::guest_tid();
        assert_eq!(pid, tid);
        assert_ne!(pid, 1, "a later member of the shared map is not pid 1");
        assert_ne!(pid, host as i64);
        let parent = unsafe { libc::getppid() };
        assert!(
            contains(parent),
            "the first member is in the shared map"
        );
        assert_eq!(
            super::super::process::getppid(),
            1,
            "getppid is 1 when the parent is that init"
        );
        std::fs::write(
            std::path::PathBuf::from(report.trim()).join("member-observed"),
            format!("{pid}\n"),
        )
        .unwrap();
    }

    struct DirGuard(std::path::PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
