//! The binder device nodes `/dev/binder`, `/dev/hwbinder` and
//! `/dev/vndbinder` (#167), backed by the driver in the binder host daemon
//! (`aim-binder-host`, `linux-run --binder NAME`).
//!
//! A binder fd is a host socket whose peer is the daemon: epoll and poll see
//! it readable while a read would find work, and its last close (including
//! process exit) releases the binder process. ioctl, mmap and poll
//! registration go to the daemon. The fd table (`fdtab`) holds its file, so
//! dup'ed fds resolve and a closed one no longer does.

use std::sync::{Mutex, OnceLock};

use aim_binder_driver::Device;
use aim_binder_host::client::{BinderFile, Client, UserMemory};

use super::fdtab::Kind;
use crate::errno::{EINTR, EINVAL, ENODEV, ENOMEM, EPERM};

/// The daemon's bootstrap name, to reconnect after fork.
static NAME: OnceLock<String> = OnceLock::new();
static CLIENT: Mutex<Option<Client>> = Mutex::new(None);

/// Classification is granted by the native owner's explicit registry.
pub fn file_class(fd: i32) -> Result<u32, i32> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } < 0 {
        return Err(crate::errno::last());
    }
    // Socket carriers come from a binder host; without one there are none.
    if stat.st_mode & libc::S_IFMT == libc::S_IFSOCK && connected() {
        return super::net::classify_socket_scm(fd);
    }
    let client = CLIENT.lock().unwrap();
    match client.as_ref() {
        Some(client) => client.file_class(fd),
        None => Ok(0),
    }
}

pub(super) fn create_path(
    fd: i32,
    flags: u32,
    reference: Option<&aim_binder_host::path_file::CharacterReference>,
) -> Result<std::os::fd::OwnedFd, i32> {
    let client = CLIENT.lock().unwrap();
    client
        .as_ref()
        .ok_or(crate::errno::ENODEV)?
        .create_path(fd, flags, reference)
}

/// The files whose pages the daemon's process shares (`sharedfile`); none
/// without a daemon.
pub fn shared_files() -> Vec<aim_binder_host::wire::SharedFile> {
    CLIENT
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|c| c.shared_files().ok())
        .unwrap_or_default()
}

/// execve in place: the calling thread's client state is the old image's.
pub fn exec_reset() {
    aim_binder_host::client::forget_thread();
}

/// Connect to the daemon serving bootstrap name `name`.
pub fn init(name: &str) -> Result<(), String> {
    let client =
        Client::connect(name).ok_or_else(|| format!("binder host '{name}' is not running"))?;
    *CLIENT.lock().unwrap() = Some(client);
    super::net::reset_socket_scm();
    super::net::init_socket_carriers().map_err(|error| {
        format!(
            "socket carrier initialization: errno {error} ({})",
            super::names::errno_name(error)
        )
    })?;
    let _ = NAME.set(name.to_string());
    super::fdtab::refresh_capabilities()
        .map_err(|e| format!("binder capability registry: errno {e}"))?;
    Ok(())
}

pub(super) fn socket_carriers_configured() -> bool {
    CLIENT.lock().unwrap().is_some()
}

/// Whether a binder host serves this process (`--binder`).
pub(super) fn connected() -> bool {
    CLIENT.lock().unwrap().is_some()
}
pub(super) fn socket_scm_endpoint() -> Result<aim_binder_host::socket_scm::Endpoint, i32> {
    CLIENT
        .lock()
        .unwrap()
        .as_ref()
        .ok_or(crate::errno::ENODEV)?
        .socket_scm_endpoint()
}

pub(super) fn create_regular_scm(
    backing: i32,
    writer: Option<i32>,
    metadata: &aim_binder_host::wire::RegularMetadata,
) -> Result<aim_binder_host::regular_scm::FilePort, i32> {
    CLIENT
        .lock()
        .unwrap()
        .as_ref()
        .ok_or(crate::errno::ENODEV)?
        .create_regular_scm(backing, writer, metadata)
}
pub(super) fn resolve_regular_scm(
    carrier: i32,
) -> Result<aim_binder_host::regular_scm::Resolved, i32> {
    CLIENT
        .lock()
        .unwrap()
        .as_ref()
        .ok_or(crate::errno::ENODEV)?
        .resolve_regular_scm(carrier)
}
pub(super) fn drain_regular_scm(identity: &[u8; 36]) -> Result<(), i32> {
    CLIENT
        .lock()
        .unwrap()
        .as_ref()
        .ok_or(crate::errno::ENODEV)?
        .drain_regular_scm(identity)
}

fn lookup(fd: i32) -> Option<BinderFile> {
    match super::fdtab::get(fd)? {
        Kind::Binder(mut file) => {
            file.fd = fd;
            Some(file)
        }
        _ => None,
    }
}

#[derive(Default)]
struct Guest {
    exported: Vec<super::fdtab::ExportedFd>,
    regular: Vec<(i32, super::fdtab::RegularExport)>,
    sockets: Vec<(i32, super::net::BinderSocketExport)>,
}

impl UserMemory for Guest {
    fn read(&mut self, address: u64, len: usize) -> Result<Vec<u8>, i32> {
        super::user_memory::read_exact(address, len)
    }

    fn write(&mut self, address: u64, data: &[u8]) -> Result<(), i32> {
        super::user_memory::write_exact(address, data)
    }

    fn installed(&mut self, fd: i32) {
        // A received SEQPACKET or datagram socket (an InputChannel) or
        // memfd keeps its Linux semantics.
        super::fdtab::on_close(fd);
        super::fdtab::adopt_untyped(fd);
    }

    fn install_fileport(&mut self, fd: i32, port: aim_binder_host::mach::Port) -> Result<(), i32> {
        super::fdtab::install_fileport(fd, port)
    }
    fn installed_typed(&mut self, fd: i32, class: u32) {
        self.installed(fd);
        if class == aim_binder_host::proxy_file::CLASS {
            super::fdtab::insert(fd, Kind::ProxyFile);
        }
    }
    fn export_fd(&mut self, fd: i32) -> Result<i32, i32> {
        match super::fdtab::export_scm(fd)? {
            super::fdtab::ScmExport::Regular(regular) => {
                let number = regular.backing_fd;
                self.regular.push((fd, regular));
                Ok(number)
            }
            super::fdtab::ScmExport::Socket(source) => {
                let socket = super::net::export_binder_socket(source)?;
                let number = socket.backing();
                self.sockets.push((fd, socket));
                Ok(number)
            }
            super::fdtab::ScmExport::Other(exported) => {
                let number = exported.fd;
                self.exported.push(exported);
                Ok(number)
            }
        }
    }
    fn socket_export(
        &mut self,
        fd: i32,
    ) -> Result<Option<aim_storage::socket_inode::Receipt>, i32> {
        Ok(self
            .sockets
            .iter()
            .find(|(original, _)| *original == fd)
            .map(|(_, socket)| socket.receipt()))
    }
    fn install_socket(
        &mut self,
        fd: i32,
        receipt: aim_storage::socket_inode::Receipt,
    ) -> Result<(), i32> {
        self.installed(fd);
        super::net::install_socket_receipt(fd, receipt)?;
        super::fdtab::publish_guest(fd)
    }

    fn regular_export(
        &mut self,
        fd: i32,
    ) -> Result<Option<aim_binder_host::regular_file::Export>, i32> {
        Ok(self
            .regular
            .iter()
            .find(|(original, _)| *original == fd)
            .map(|(_, regular)| aim_binder_host::regular_file::Export {
                metadata: regular.transport.metadata.clone(),
                writer_fd: regular.transport.writer_fd,
            }))
    }
    fn install_regular(
        &mut self,
        fd: i32,
        metadata: &aim_binder_host::wire::RegularMetadata,
        writer: Option<aim_binder_host::regular_file::WriterPort>,
    ) -> Result<(), i32> {
        super::fdtab::on_close(fd);
        super::fdtab::install_regular(fd, metadata, writer)?;
        super::fdtab::publish_guest(fd)
    }
    fn install_typed(&mut self, fd: i32, class: u32) -> Result<(), i32> {
        if class == aim_binder_host::socket_scm::CLASS {
            return Err(71);
        }
        if class == aim_binder_host::path_file::CLASS {
            super::fdtab::install_path(fd)?;
        } else if class == aim_binder_host::pty_file::CLASS {
            super::fdtab::install_pty(fd)?;
        } else {
            self.installed_typed(fd, class);
        }
        super::fdtab::publish_guest(fd)
    }
    fn file_class(&mut self, fd: i32) -> u32 {
        if self.sockets.iter().any(|(original, _)| *original == fd) {
            aim_binder_host::socket_scm::CLASS
        } else if self.regular.iter().any(|(original, _)| *original == fd) {
            aim_binder_host::regular_file::CLASS
        } else if matches!(super::fdtab::get(fd), Some(Kind::Path(_))) {
            aim_binder_host::path_file::CLASS
        } else if matches!(super::fdtab::get(fd), Some(Kind::Pty(_))) {
            aim_binder_host::pty_file::CLASS
        } else if super::proxy_file::is_proxy(fd) {
            aim_binder_host::proxy_file::CLASS
        } else {
            0
        }
    }
    fn close_file(&mut self, fd: i32) -> Result<(), i32> {
        super::fdtab::close_owned_guest(fd, true)
    }
    fn closed(&mut self, fd: i32) {
        super::fdtab::on_close(fd);
    }
}

const O_NONBLOCK: u64 = 0o4000;
const O_CLOEXEC: u64 = 0o2000000;

/// `/dev/binder`, `/dev/hwbinder` and `/dev/vndbinder`. A binderfs node is
/// not one of these: it exists only after `BINDER_CTL_ADD` creates it.
fn classic(guest_path: &str) -> Option<Device> {
    Device::from_path(guest_path)
}

/// Whether `guest_path` is a binder device node that exists.
pub fn is_device(guest_path: &str) -> bool {
    if binderfs_node(guest_path).is_some() {
        return true;
    }
    CLIENT.lock().unwrap().is_some() && classic(guest_path).is_some()
}

/// `openat` of a binder device node; None for any other path. A binderfs
/// name that was not allocated is not a device, so the ordinary open
/// reports `ENOENT`.
pub fn open(guest_path: &str, flags: u64) -> Option<i64> {
    if let Some(node) = binderfs_node(guest_path) {
        return Some(match node {
            BinderfsNode::Control(mount) => open_control(&mount, flags),
            BinderfsNode::Device(device) => open_device(device, flags),
        });
    }
    let device = classic(guest_path)?;
    Some(open_device(device, flags))
}

fn open_device(device: Device, flags: u64) -> i64 {
    let client = CLIENT.lock().unwrap();
    let Some(client) = client.as_ref() else {
        return -(ENODEV as i64);
    };
    let euid = super::cred::getuid(175) as u32;
    match client.open(
        device,
        flags & O_NONBLOCK != 0,
        flags & O_CLOEXEC != 0,
        euid,
        &super::cred::seclabel(),
        super::process::guest_getpid() as i32,
    ) {
        Ok(f) => {
            super::fdtab::insert(f.fd, Kind::Binder(f));
            f.fd as i64
        }
        Err(e) => -(e as i64),
    }
}

/// `struct binderfs_device` in `include/uapi/linux/android/binderfs.h`:
/// `char name[256]`, then `__u32 major`, then `__u32 minor`. 256 + 4 + 4
/// is 264, the `0x108` in `BINDER_CTL_ADD`. The name is not at offset 8.
const BINDERFS_DEVICE: usize = 264;
const BINDERFS_NAME_LEN: usize = 256;
/// `_IOWR('b', 1, struct binderfs_device)`.
const BINDER_CTL_ADD: u32 = 0xc108_6201;
const MISC_MAJOR: u32 = 10;

enum BinderfsNode {
    Control(String),
    Device(Device),
}

/// A file `mount` of type `binder` created, then `BINDER_CTL_ADD` for a
/// context this driver has. The three contexts are `binder`, `hwbinder`
/// and `vndbinder`.
fn binderfs_node(guest: &str) -> Option<BinderfsNode> {
    let (kind, rest) = crate::vfs::fs_path(guest)?;
    if kind != "binder" {
        return None;
    }
    let name = rest.strip_prefix('/')?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let (host, _) = crate::vfs::lookup(guest);
    if !host.is_file() {
        return None;
    }
    if name == "binder-control" {
        let mount = guest.rsplit_once('/').map(|(dir, _)| dir.to_string())?;
        return Some(BinderfsNode::Control(mount));
    }
    Device::from_path(&format!("/dev/{name}")).map(BinderfsNode::Device)
}

fn numbers(name: &str) -> (u32, u32) {
    let minor = match name {
        "binder-control" => 58,
        "binder" => 59,
        "hwbinder" => 60,
        "vndbinder" => 61,
        _ => 0,
    };
    (MISC_MAJOR, minor)
}

fn char_stat(name: &str) -> libc::stat {
    let (major, minor) = numbers(name);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    st.st_mode = libc::S_IFCHR | 0o666;
    st.st_nlink = 1;
    // Darwin's dev_t; `put_stat` turns it into Linux's encoding.
    st.st_rdev = ((major as libc::dev_t) << 24) | minor as libc::dev_t;
    st.st_blksize = 4096;
    st
}

/// stat of an allocated binderfs node. None when `guest` is not one.
pub fn stat(guest: &str) -> Option<libc::stat> {
    let name = match binderfs_node(guest)? {
        BinderfsNode::Control(_) => "binder-control",
        BinderfsNode::Device(device) => device.path().rsplit('/').next().unwrap_or("binder"),
    };
    Some(char_stat(name))
}

pub fn fstat(fd: i32) -> Option<libc::stat> {
    match super::fdtab::get(fd)? {
        Kind::BinderControl(_) => Some(char_stat("binder-control")),
        _ => None,
    }
}

fn open_control(mount: &str, flags: u64) -> i64 {
    let mut host = libc::O_RDWR;
    if flags & O_CLOEXEC != 0 {
        host |= libc::O_CLOEXEC;
    }
    // SAFETY: a host null device, used only as the fd's carrier.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), host) };
    if fd < 0 {
        return -(crate::errno::last() as i64);
    }
    super::fdtab::insert(fd, Kind::BinderControl(mount.to_string()));
    fd as i64
}

/// `mount` of fstype `binder`. The directory holds `binder-control`.
/// `stats=global` is the option init passes. An unknown option is `EINVAL`.
pub(super) fn mount_fs(target: &str, data: &[u8]) -> Result<(), i64> {
    let text = std::str::from_utf8(data).map_err(|_| -(EINVAL as i64))?;
    for opt in text.split(',').filter(|opt| !opt.is_empty()) {
        if opt == "stats=global" || opt == "stats=unset" {
            continue;
        }
        if let Some(max) = opt.strip_prefix("max=") {
            if max.parse::<u32>().is_err() {
                return Err(-(EINVAL as i64));
            }
            continue;
        }
        return Err(-(EINVAL as i64));
    }
    let dir = binderfs_dir()?;
    let control = dir.join("binder-control");
    std::fs::write(&control, b"").map_err(|_| -(crate::errno::EIO as i64))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o666))
        .map_err(|_| -(crate::errno::EIO as i64))?;
    crate::vfs::add_mount(
        target,
        dir,
        crate::vfs::Area::Writable,
        "binder",
        "binder",
    )
    .map_err(|error| -(error as i64))?;
    Ok(())
}

fn binderfs_dir() -> Result<std::path::PathBuf, i64> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let base = crate::vfs::runtime_dir()
        .map(|runtime| runtime.join("binderfs"))
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "{}.{}",
        unsafe { libc::getpid() },
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|_| -(crate::errno::EIO as i64))?;
    Ok(dir)
}

/// Create `name` in the binderfs mounted at `mount`. The driver has the
/// three named contexts; another name is `ENODEV`. A `/` in the name is
/// `EINVAL`. A context whose file is already in the mount is `EEXIST`.
fn allocate(mount: &str, name: &str) -> Result<(u32, u32), i32> {
    if name.contains('/') {
        return Err(EINVAL);
    }
    if Device::from_path(&format!("/dev/{name}")).is_none() {
        return Err(ENODEV);
    }
    let guest = format!("{mount}/{name}");
    let (host, area) = crate::vfs::lookup(&guest);
    if area == crate::vfs::Area::Image {
        return Err(crate::errno::EROFS);
    }
    if host.is_file() {
        return Err(crate::errno::EEXIST);
    }
    if let Some(parent) = host.parent() {
        std::fs::create_dir_all(parent).map_err(|_| crate::errno::EIO)?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&host)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                crate::errno::EEXIST
            } else {
                crate::errno::EIO
            }
        })?;
    Ok(numbers(name))
}

/// The name at the start of `struct binderfs_device`. `EINVAL` only when
/// the first 255 bytes have no NUL, or the bytes before that NUL contain
/// `/`. A name that is not one of the three contexts is `ENODEV`,
/// including one that is not UTF-8.
fn device_name(bytes: &[u8]) -> Result<&str, i32> {
    let field = bytes.get(..BINDERFS_NAME_LEN).ok_or(EINVAL)?;
    let Some(end) = field[..255].iter().position(|byte| *byte == 0) else {
        return Err(EINVAL);
    };
    if field[..end].contains(&b'/') {
        return Err(EINVAL);
    }
    std::str::from_utf8(&field[..end]).map_err(|_| ENODEV)
}

fn control_ioctl(mount: &str, cmd: u64, arg: u64) -> i64 {
    if (cmd >> 8) & 0xff != u64::from(b'b') {
        return -(crate::errno::ENOTTY as i64);
    }
    if cmd as u32 != BINDER_CTL_ADD {
        crate::diag!(
            "[linux-abi] binder-control ioctl {cmd:#x} is not BINDER_CTL_ADD"
        );
        return -(EINVAL as i64);
    }
    let bytes = match super::user_memory::read_exact(arg, BINDERFS_DEVICE) {
        Ok(bytes) => bytes,
        Err(error) => {
            crate::diag!("[linux-abi] BINDER_CTL_ADD guest read errno {error}");
            return -(error as i64);
        }
    };
    let name = match device_name(&bytes) {
        Ok(name) => name.to_string(),
        Err(error) => {
            let reason = if error != EINVAL {
                "other"
            } else if bytes[..255].contains(&0) {
                "slash"
            } else {
                "unterminated"
            };
            let shown = bytes[..255].split(|byte| *byte == 0).next().unwrap_or(&[]);
            let shown = String::from_utf8_lossy(&shown[..shown.len().min(64)]);
            crate::diag!(
                "[linux-abi] BINDER_CTL_ADD mount={mount} name=\"{shown}\" errno={error} reason={reason} copied={BINDERFS_DEVICE} connected={}",
                u8::from(connected())
            );
            return -(error as i64);
        }
    };
    // The fd's kind is `BinderControl`, copied onto the pin `fs::ioctl`
    // takes. The host descriptor is `/dev/null`; its rdev is not 10:58.
    match allocate(mount, &name) {
        Ok((major, minor)) => {
            let mut out = bytes;
            out[BINDERFS_NAME_LEN..BINDERFS_NAME_LEN + 4].copy_from_slice(&major.to_le_bytes());
            out[BINDERFS_NAME_LEN + 4..BINDERFS_DEVICE].copy_from_slice(&minor.to_le_bytes());
            match super::user_memory::write_exact(arg, &out) {
                Ok(()) => {
                    crate::diag!(
                        "[linux-abi] BINDER_CTL_ADD mount={mount} name=\"{name}\" node={mount}/{name} major={major} minor={minor} copied={BINDERFS_DEVICE} connected={}",
                        u8::from(connected())
                    );
                    0
                }
                Err(error) => {
                    crate::diag!(
                        "[linux-abi] BINDER_CTL_ADD mount={mount} name=\"{name}\" write errno {error} connected={}",
                        u8::from(connected())
                    );
                    -(error as i64)
                }
            }
        }
        Err(error) => {
            let reason = if error == crate::errno::EEXIST {
                "exist"
            } else {
                "other"
            };
            let shown = &name[..name.len().min(64)];
            crate::diag!(
                "[linux-abi] BINDER_CTL_ADD mount={mount} name=\"{shown}\" errno={error} reason={reason} copied={BINDERFS_DEVICE} connected={}",
                u8::from(connected())
            );
            -(error as i64)
        }
    }
}

/// Binder ioctls are `_IOC(dir, 'b', nr, size)`.
pub fn ioctl(fd: i32, cmd: u64, arg: u64) -> Option<i64> {
    if let Some(Kind::BinderControl(mount)) = super::fdtab::get(fd) {
        return Some(control_ioctl(&mount, cmd, arg));
    }
    if (cmd >> 8) & 0xff != u64::from(b'b') {
        return None;
    }
    let file = lookup(fd)?;
    let tid = super::process::gettid() as i32;
    // A guest signal for this thread interrupts a read parked in the
    // daemon, as `binder_wait_for_work` returns on a pending signal; the
    // syscall layer restarts the ioctl when no handler is to run.
    let interrupt = move || {
        let _ = file.interrupt(tid);
    };
    let r = super::signal::interruptible(&interrupt, || {
        file.ioctl(tid, cmd as u32, arg, &mut Guest::default())
    });
    if matches!(r, Some(Ok(()))) && cmd as u32 == aim_binder_driver::uapi::BINDER_WRITE_READ {
        note_read(fd, arg);
    }
    Some(match r {
        None => -(EINTR as i64),
        Some(Ok(())) => 0,
        Some(Err(e)) => -(e as i64),
    })
}

/// The return commands this `BINDER_WRITE_READ` actually copied into the
/// guest buffer. A transaction to handle 0 with no context manager is
/// `BR_DEAD_REPLY` in this buffer; the line is that buffer, not a status
/// the harness invented.
fn note_read(fd: i32, arg: u64) {
    use aim_binder_driver::uapi::{WRITE_READ_SIZE, WriteRead, ioc_size, return_name};
    let Ok(header) = super::user_memory::read_exact(arg, WRITE_READ_SIZE) else {
        return;
    };
    let read = WriteRead::decode(&header);
    let consumed = read.read_consumed as usize;
    if consumed < 4 {
        return;
    }
    // The command words are at the front. A reply's payload can be large;
    // the names of the first commands are what distinguishes a dead reply
    // from a real one.
    let Ok(buf) = super::user_memory::read_exact(read.read_buffer, consumed.min(64)) else {
        return;
    };
    let mut names = Vec::new();
    let mut at = 0;
    while at + 4 <= buf.len() && names.len() < 8 {
        let code = u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
        names.push(return_name(code));
        let next = at + 4 + ioc_size(code);
        if next <= at || next > buf.len() {
            break;
        }
        at = next;
    }
    if names.is_empty() {
        return;
    }
    crate::diag!("[linux-abi] binder-read fd={fd} {}", names.join(" "));
}

const PROT_WRITE: u64 = 2;
const MAP_FIXED: u64 = 0x10;
const PAGE: u64 = 16384;

/// `mmap` of a binder fd: the read-only receive buffer.
pub fn mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: i32) -> Option<i64> {
    let file = lookup(fd)?;
    if prot & PROT_WRITE != 0 {
        return Some(-(EPERM as i64));
    }
    let len = (len + PAGE - 1) & !(PAGE - 1);
    if len == 0 {
        return Some(-(EINVAL as i64));
    }
    let hflags = libc::MAP_PRIVATE | libc::MAP_ANON;
    let base = if flags & MAP_FIXED != 0 {
        // SAFETY: reserving the range the receive buffer will replace.
        let b = unsafe {
            libc::mmap(
                addr as *mut _,
                len as usize,
                libc::PROT_NONE,
                hflags | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if b == libc::MAP_FAILED {
            return Some(-(ENOMEM as i64));
        }
        b as u64
    } else {
        match super::arena::map(
            super::arena::hint(addr, len),
            len,
            libc::PROT_NONE,
            hflags,
            -1,
            0,
        ) {
            Ok(b) => b,
            Err(_) => return Some(-(ENOMEM as i64)),
        }
    };
    Some(match file.mmap(base, len) {
        Ok(()) => base as i64,
        Err(e) => {
            // SAFETY: undoing our reservation.
            unsafe { libc::munmap(base as *mut _, len as usize) };
            -(e as i64)
        }
    })
}

/// The calling thread starts polling `fd` (epoll_ctl, poll), as Linux calls
/// `binder_poll` from those paths.
pub fn poll(fd: i32) {
    if let Some(file) = lookup(fd) {
        let _ = file.poll(super::process::gettid() as i32);
    }
}

#[cfg(test)]
mod socket_receipt_tests {
    use super::*;
    use aim_binder_driver::uapi::*;
    use std::{
        io::{Read, Write},
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    fn ioctl(file: &BinderFile, tid: i32, code: u32, arg: &mut [u8]) {
        file.ioctl(tid, code, arg.as_mut_ptr() as u64, &mut Guest::default())
            .unwrap();
    }
    fn command(out: &mut Vec<u8>, code: u32, bytes: &[u8]) {
        out.extend(code.to_le_bytes());
        out.extend(bytes);
    }
    fn exchange(file: &BinderFile, tid: i32, write: &[u8], read: bool) -> Vec<u8> {
        let mut bytes = vec![0u8; if read { 512 } else { 0 }];
        let mut request = WriteRead {
            write_size: write.len() as u64,
            write_buffer: write.as_ptr() as u64,
            read_size: bytes.len() as u64,
            read_buffer: bytes.as_mut_ptr() as u64,
            ..Default::default()
        }
        .encode();
        ioctl(file, tid, BINDER_WRITE_READ, &mut request);
        let done = WriteRead::decode(&request);
        assert_eq!(done.write_consumed, write.len() as u64);
        bytes.truncate(done.read_consumed as usize);
        bytes
    }
    fn transaction(read: &[u8], wanted: u32) -> Option<TransactionData> {
        let mut at = 0;
        while at + 4 <= read.len() {
            let code = u32::from_le_bytes(read[at..at + 4].try_into().unwrap());
            at += 4;
            if code == wanted {
                return Some(TransactionData::decode(&read[at..]));
            }
            at += ioc_size(code);
        }
        None
    }
    fn wait_transaction(
        file: &BinderFile,
        tid: i32,
        mut read: Vec<u8>,
        code: u32,
    ) -> TransactionData {
        loop {
            if let Some(tr) = transaction(&read, code) {
                return tr;
            }
            read = exchange(file, tid, &[], true);
        }
    }
    fn status(fd: i32) -> (u32, u32, u32, u64) {
        let mut bytes = [0u8; 128];
        assert_eq!(
            super::super::fs::fstat([fd as u64, bytes.as_mut_ptr() as u64, 0, 0, 0, 0]),
            0
        );
        (
            u32::from_ne_bytes(bytes[24..28].try_into().unwrap()),
            u32::from_ne_bytes(bytes[28..32].try_into().unwrap()),
            u32::from_ne_bytes(bytes[16..20].try_into().unwrap()),
            u64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
        )
    }
    fn dup(fd: i32) -> i32 {
        let copy = super::super::fs::dup([fd as u64, 0, 0, 0, 0, 0]);
        assert!(copy >= 0);
        copy as i32
    }
    fn close(fd: i32) {
        assert_eq!(super::super::fs::close([fd as u64, 0, 0, 0, 0, 0]), 0);
    }
    fn payload(fd: i32, stat: (u32, u32, u32, u64)) -> Vec<u8> {
        let mut data = vec![0; 64];
        data[0..4].copy_from_slice(&0x1235u32.to_le_bytes());
        data[8..12].copy_from_slice(&BINDER_TYPE_FD.to_le_bytes());
        data[16..20].copy_from_slice(&fd.to_le_bytes());
        data[32..36].copy_from_slice(&stat.0.to_le_bytes());
        data[36..40].copy_from_slice(&stat.1.to_le_bytes());
        data[40..44].copy_from_slice(&stat.2.to_le_bytes());
        data[48..56].copy_from_slice(&stat.3.to_le_bytes());
        data
    }
    fn received(tr: &TransactionData) -> (i32, (u32, u32, u32, u64)) {
        assert_eq!(tr.data_size, 64);
        let bytes = unsafe { std::slice::from_raw_parts(tr.buffer as *const u8, 64) };
        assert_eq!(&bytes[..4], &0x1235u32.to_le_bytes());
        let fd = i32::from_ne_bytes(bytes[16..20].try_into().unwrap());
        let expected = (
            u32::from_ne_bytes(bytes[32..36].try_into().unwrap()),
            u32::from_ne_bytes(bytes[36..40].try_into().unwrap()),
            u32::from_ne_bytes(bytes[40..44].try_into().unwrap()),
            u64::from_ne_bytes(bytes[48..56].try_into().unwrap()),
        );
        assert_eq!(status(fd), expected);
        (fd, expected)
    }
    fn free(file: &BinderFile, tid: i32, buffer: u64) {
        let mut out = vec![];
        command(&mut out, BC_FREE_BUFFER, &buffer.to_le_bytes());
        exchange(file, tid, &out, false);
    }
    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.0.try_wait().unwrap().is_none() {
                self.0.kill().unwrap();
            }
            self.0.wait().unwrap();
        }
    }
    fn child(role: &str, root: &std::path::Path, name: &str) -> OwnedChild {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sys::binder::socket_receipt_tests::binder_socket_controlled_child",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(
            child.stdin.take().unwrap(),
            "{role}\n{}\n{name}",
            root.display()
        )
        .unwrap();
        OwnedChild(child)
    }
    fn finish(child: &mut OwnedChild) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.0.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                child.0.kill().unwrap();
                let mut err = String::new();
                child
                    .0
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut err)
                    .unwrap();
                panic!("owned Binder child exceeded deadline: {err}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut out = String::new();
        let mut err = String::new();
        child
            .0
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        assert!(child.0.wait().unwrap().success(), "{out}\n{err}");
        assert!(out.contains("BINDER_SOCKET_CHILD_EXECUTED"), "{out}");
    }
    #[test]
    fn two_process_binder_socket_receipt_preserves_identity_payload_duplicates_and_final_eof() {
        let (_view, root) = crate::vfs::test_view();
        let name = format!("dev.aim.test.binder-socket.{}", std::process::id());
        let _server = aim_binder_host::server::Server::start(&name).unwrap();
        let ready = root.join("binder-socket-ready");
        let _ = std::fs::remove_file(&ready);
        let mut receiver = child("receiver", root, &name);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(receiver.0.try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut sender = child("sender", root, &name);
        finish(&mut sender);
        finish(&mut receiver);
        std::fs::remove_file(ready).unwrap();
    }
    #[test]
    #[ignore = "controlled process body, executed by its owning two-process test"]
    fn binder_socket_controlled_child() {
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        let mut lines = input.lines();
        let role = lines.next().unwrap();
        let root = std::path::PathBuf::from(lines.next().unwrap());
        let name = lines.next().unwrap();
        crate::vfs::init(&root.join("root"), Some(&root.join("run/path-map"))).unwrap();
        let mut id = super::super::cred::Identity::default();
        id.uid = [if role == "sender" { 1073 } else { 10151 }; 4];
        id.gid = [1234; 4];
        super::super::cred::init(id, None);
        init(name).unwrap();
        let client = Client::connect(name).unwrap();
        let file = client
            .open(
                Device::Binder,
                false,
                true,
                super::super::cred::current().uid[1],
                "u:r:shell:s0",
            )
            .unwrap();
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                1 << 20,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(map, libc::MAP_FAILED);
        file.mmap(map as u64, 1 << 20).unwrap();
        let tid = std::process::id() as i32;
        if role == "receiver" {
            let mut object = FlatBinderObject {
                kind: BINDER_TYPE_BINDER,
                flags: FLAT_BINDER_FLAG_ACCEPTS_FDS,
                binder: 0x1235,
                cookie: 0x5678,
            }
            .encode();
            ioctl(&file, tid, BINDER_SET_CONTEXT_MGR_EXT, &mut object);
            let mut enter = vec![];
            command(&mut enter, BC_ENTER_LOOPER, &[]);
            exchange(&file, tid, &enter, false);
            std::fs::write(root.join("binder-socket-ready"), b"ready").unwrap();
            let tr = wait_transaction(&file, tid, exchange(&file, tid, &[], true), BR_TRANSACTION);
            let (fd, expected) = received(&tr);
            assert_eq!(
                (expected.0, expected.1, expected.2 & 0o777),
                (1073, 1234, 0o777)
            );
            let duplicate = dup(fd);
            assert_eq!(status(duplicate), expected);
            let data = payload(duplicate, expected);
            let offsets = 8u64.to_le_bytes();
            let reply = TransactionData {
                data_size: data.len() as u64,
                offsets_size: 8,
                buffer: data.as_ptr() as u64,
                offsets: offsets.as_ptr() as u64,
                ..Default::default()
            };
            let mut write = vec![];
            command(&mut write, BC_REPLY, &reply.encode());
            exchange(&file, tid, &write, false);
            free(&file, tid, tr.buffer);
            close(fd);
            close(duplicate);
        } else {
            let mut pair = [-1; 2];
            assert_eq!(
                super::super::net::socketpair([1, 1, 0, pair.as_mut_ptr() as u64, 0, 0]),
                0
            );
            let expected = status(pair[0]);
            let data = payload(pair[0], expected);
            let offsets = 8u64.to_le_bytes();
            let tr = TransactionData {
                flags: TF_ACCEPT_FDS,
                data_size: data.len() as u64,
                offsets_size: 8,
                buffer: data.as_ptr() as u64,
                offsets: offsets.as_ptr() as u64,
                ..Default::default()
            };
            let mut write = vec![];
            command(&mut write, BC_TRANSACTION, &tr.encode());
            let reply = wait_transaction(&file, tid, exchange(&file, tid, &write, true), BR_REPLY);
            let (fd, got) = received(&reply);
            assert_eq!(got, expected);
            let duplicate = dup(fd);
            free(&file, tid, reply.buffer);
            close(fd);
            close(pair[0]);
            assert_eq!(
                super::super::fs::write([pair[1] as u64, b"payload".as_ptr() as u64, 7, 0, 0, 0]),
                7
            );
            let mut bytes = [0u8; 7];
            assert_eq!(
                super::super::fs::read([duplicate as u64, bytes.as_mut_ptr() as u64, 7, 0, 0, 0]),
                7
            );
            assert_eq!(&bytes, b"payload");
            close(duplicate);
            super::super::net::drain_socket_carriers().unwrap();
            let mut byte = 0u8;
            assert_eq!(
                super::super::fs::read([pair[1] as u64, &mut byte as *mut u8 as u64, 1, 0, 0, 0]),
                0
            );
            close(pair[1]);
        }
        assert_eq!(unsafe { libc::close(file.fd) }, 0);
        println!("BINDER_SOCKET_CHILD_EXECUTED {role}");
    }
}

#[cfg(test)]
mod close_alias_tests {
    use super::super::{fdtab, fs};
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    fn pair() -> (OwnedFd, OwnedFd) {
        let mut p = [-1; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, p.as_mut_ptr()) },
            0
        );
        unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
    }
    #[test]
    fn public_duplicate_and_hidden_pin_lookup_use_actual_alias_after_original_replacement() {
        if fdtab::isolated_kernel_test(
            "sys::binder::close_alias_tests::public_duplicate_and_hidden_pin_lookup_use_actual_alias_after_original_replacement",
        ) {
            return;
        }
        fdtab::install_storage_registrar().unwrap();
        let (a, b) = pair();
        let fd = a.as_raw_fd();
        fdtab::insert(fd, fdtab::Kind::Binder(BinderFile { port: 0, fd }));
        fdtab::publish_guest(fd).unwrap();
        let duplicate = fs::dup([fd as u64, 0, 0, 0, 0, 0]);
        assert!(duplicate >= 0);
        let duplicate = duplicate as i32;
        let pin = fdtab::pin_guest(duplicate).unwrap();
        let pinned = pin.descriptor().as_raw_fd();
        assert!(fdtab::is_hidden(pinned));
        assert_eq!(lookup(pinned).unwrap().fd, pinned);
        assert_eq!(lookup(duplicate).unwrap().fd, duplicate);
        assert_eq!(
            fdtab::close_owned_guest(pinned, true),
            Err(crate::errno::EBADF)
        );
        assert!(unsafe { libc::fcntl(pinned, libc::F_GETFD) } >= 0);
        fdtab::on_close(fd);
        fdtab::withdraw_guest(fd).unwrap();
        drop(a);
        let replacement = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(unsafe { libc::dup2(replacement.as_raw_fd(), fd) }, fd);
        assert_eq!(
            unsafe { libc::send(b.as_raw_fd(), b"x".as_ptr().cast(), 1, 0) },
            1
        );
        let mut byte = 0;
        assert_eq!(
            unsafe {
                libc::recv(
                    lookup(pinned).unwrap().fd,
                    (&mut byte as *mut u8).cast(),
                    1,
                    libc::MSG_DONTWAIT,
                )
            },
            1
        );
        assert_eq!(byte, b'x');
        assert_eq!(lookup(pinned).unwrap().port, 0);
        drop(pin);
        if replacement.as_raw_fd() != fd {
            assert_eq!(unsafe { libc::close(fd) }, 0);
        }
        drop(replacement);
        fdtab::on_close(duplicate);
        fdtab::withdraw_guest(duplicate).unwrap();
        assert_eq!(unsafe { libc::close(duplicate) }, 0);
        drop(b);
    }
    #[test]
    fn replacement_flush_failure_preserves_actual_dup3_and_reserved_cleanup() {
        if fdtab::isolated_kernel_test(
            "sys::binder::close_alias_tests::replacement_flush_failure_preserves_actual_dup3_and_reserved_cleanup",
        ) {
            return;
        }
        fdtab::install_storage_registrar().unwrap();
        let (a, b) = pair();
        let (c, d) = pair();
        let old = a.as_raw_fd();
        let target = c.as_raw_fd();
        fdtab::publish_guest(old).unwrap();
        fdtab::insert(
            target,
            fdtab::Kind::Binder(BinderFile {
                port: 0,
                fd: target,
            }),
        );
        fdtab::publish_guest(target).unwrap();
        assert_eq!(
            fs::dup3([old as u64, target as u64, 0, 0, 0, 0]),
            target as i64
        );
        assert!(lookup(target).is_none());
        assert_eq!(
            unsafe { libc::send(b.as_raw_fd(), b"y".as_ptr().cast(), 1, 0) },
            1
        );
        let mut byte = 0;
        assert_eq!(
            unsafe { libc::recv(target, (&mut byte as *mut u8).cast(), 1, 0) },
            1
        );
        assert_eq!(byte, b'y');
        for fd in [old, target] {
            fdtab::withdraw_guest(fd).unwrap();
            fdtab::on_close(fd);
        }
        drop(a);
        drop(c);
        drop(b);
        drop(d);
        let (e, f) = pair();
        use std::os::fd::IntoRawFd;
        let reserved = e.into_raw_fd();
        fdtab::insert(
            reserved,
            fdtab::Kind::Binder(BinderFile {
                port: 0,
                fd: reserved,
            }),
        );
        assert!(!fdtab::visible(reserved));
        fdtab::close_owned_guest(reserved, true).unwrap();
        assert_eq!(unsafe { libc::fcntl(reserved, libc::F_GETFD) }, -1);
        drop(f);
        let (g, h) = pair();
        let own = g.into_raw_fd();
        fdtab::insert(own, fdtab::Kind::Binder(BinderFile { port: 0, fd: own }));
        fdtab::publish_guest(own).unwrap();
        assert_eq!(
            fs::close([own as u64, 0, 0, 0, 0, 0]),
            -(crate::errno::EIO as i64)
        );
        assert_eq!(unsafe { libc::fcntl(own, libc::F_GETFD) }, -1);
        drop(h);
    }
}

#[cfg(test)]
mod binderfs_tests {
    use std::ffi::CString;

    fn mount_binder(target: &str, options: &str) -> i64 {
        let target = CString::new(target).unwrap();
        let fstype = CString::new("binder").unwrap();
        let data = CString::new(options).unwrap();
        crate::sys::mount::mount([
            0,
            target.as_ptr() as u64,
            fstype.as_ptr() as u64,
            0,
            data.as_ptr() as u64,
            0,
        ])
    }

    fn ctl(fd: i32, buf: &mut [u8; super::BINDERFS_DEVICE]) -> i64 {
        crate::sys::fs::ioctl([
            fd as u64,
            super::BINDER_CTL_ADD as u64,
            buf.as_mut_ptr() as u64,
            0,
            0,
            0,
        ])
    }

    /// `BINDER_CTL_ADD` through `fs::ioctl`. The buffer is 0xA5 with the
    /// name and its NUL at offset 0, a `/` after that NUL, and `0xFF` in
    /// the major and minor. A copy-back changes only those eight bytes.
    fn add_device(fd: i32, name: &str) -> (i64, [u8; super::BINDERFS_DEVICE]) {
        let mut buf = [0xA5u8; super::BINDERFS_DEVICE];
        assert!(name.len() < 255, "{}", name.len());
        buf[..name.len()].copy_from_slice(name.as_bytes());
        buf[name.len()] = 0;
        if !name.as_bytes().contains(&b'/') {
            buf[name.len() + 1] = b'/';
        }
        buf[super::BINDERFS_NAME_LEN..].fill(0xFF);
        let before = buf;
        let rc = ctl(fd, &mut buf);
        if rc != 0 {
            assert_eq!(buf, before, "a failed add must not copy back");
        }
        (rc, buf)
    }

    fn guest_open(path: &str) -> i64 {
        let path = CString::new(path).unwrap();
        crate::sys::fs::openat([
            crate::vfs::LINUX_AT_FDCWD as u64,
            path.as_ptr() as u64,
            2,
            0,
            0,
            0,
        ])
    }

    fn guest_readlink(path: &str) -> Vec<u8> {
        let path = CString::new(path).unwrap();
        let mut buf = vec![0u8; 64];
        let n = crate::sys::fs::readlinkat([
            crate::vfs::LINUX_AT_FDCWD as u64,
            path.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            0,
            0,
        ]);
        assert!(n > 0, "{path:?} readlink {n}");
        buf.truncate(n as usize);
        buf
    }

    /// Linux `st_rdev` of a path, following a symlink.
    fn guest_rdev(path: &str) -> u64 {
        let path = CString::new(path).unwrap();
        let mut buf = [0u8; 128];
        let rc = crate::sys::fs::newfstatat([
            crate::vfs::LINUX_AT_FDCWD as u64,
            path.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            0,
            0,
            0,
        ]);
        assert_eq!(rc, 0, "{path:?} stat {rc}");
        let mode = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        assert_eq!(mode & libc::S_IFMT, libc::S_IFCHR, "{path:?} mode {mode:#o}");
        u64::from_le_bytes(buf[32..40].try_into().unwrap())
    }

    fn linux_rdev(major: u64, minor: u64) -> u64 {
        (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12) | ((major & !0xfff) << 32)
    }

    fn symlink(target: &str, path: &str) {
        let target = CString::new(target).unwrap();
        let path = CString::new(path).unwrap();
        assert_eq!(
            super::super::fsops::symlinkat([
                target.as_ptr() as u64,
                crate::vfs::LINUX_AT_FDCWD as u64,
                path.as_ptr() as u64,
                0,
                0,
                0,
            ]),
            0,
            "{path:?}"
        );
    }

    #[test]
    fn binderfs_allocates_only_the_three_contexts() {
        assert_eq!((super::BINDER_CTL_ADD >> 16) & 0x3fff, 0x108);
        assert_eq!(super::BINDERFS_DEVICE, 0x108);
        let (_view, root) = crate::vfs::test_view();
        // `/` is the image and read-only. A tmpfs on `/dev` is where init's
        // symlinks live; the mount point has to exist in the image first.
        std::fs::create_dir_all(root.join("root/dev")).unwrap();
        std::fs::create_dir_all(root.join("data/binderfs-bad")).unwrap();
        assert_eq!(mount_binder("/data/binderfs-bad", "nope"), -(libc::EINVAL as i64));
        let tmpfs = CString::new("tmpfs").unwrap();
        let dev = CString::new("/dev").unwrap();
        let mode = CString::new("mode=0755").unwrap();
        assert_eq!(
            crate::sys::mount::mount([
                tmpfs.as_ptr() as u64,
                dev.as_ptr() as u64,
                tmpfs.as_ptr() as u64,
                0,
                mode.as_ptr() as u64,
                0,
            ]),
            0
        );
        let binderfs = CString::new("/dev/binderfs").unwrap();
        assert_eq!(
            super::super::fsops::mkdirat([
                crate::vfs::LINUX_AT_FDCWD as u64,
                binderfs.as_ptr() as u64,
                0o755,
                0,
                0,
                0,
            ]),
            0
        );
        assert_eq!(mount_binder("/dev/binderfs", "stats=global"), 0);
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                for path in ["/dev/binderfs", "/dev"] {
                    let mounted = CString::new(path).unwrap();
                    let _ = crate::sys::mount::umount2([mounted.as_ptr() as u64, 0, 0, 0, 0, 0]);
                }
                let _ = std::fs::remove_dir_all(self.0.join("root/dev"));
            }
        }
        let _cleanup = Cleanup(root.to_path_buf());
        assert_eq!(guest_open("/dev/binderfs/hwbinder"), -(libc::ENOENT as i64));
        let fd = guest_open("/dev/binderfs/binder-control");
        assert!(fd >= 0, "{fd}");
        let st = super::fstat(fd as i32).unwrap();
        assert_eq!(st.st_rdev as u64 & 0xff_ffff, 58);

        let mut trace_pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(trace_pipe.as_mut_ptr()) }, 0);
        let previous_log = crate::diag::log_fd();
        crate::diag::log_to(trace_pipe[1]);
        let trace = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // A NUL at offset 0 is an empty name. The bytes at offset 8 are
            // not the name, and an empty name is not EINVAL.
            let mut shifted = [0xA5u8; super::BINDERFS_DEVICE];
            shifted[0] = 0;
            shifted[8..14].copy_from_slice(b"binder");
            shifted[super::BINDERFS_NAME_LEN..].fill(0xFF);
            let before = shifted;
            assert_eq!(ctl(fd as i32, &mut shifted), -(libc::ENODEV as i64));
            assert_eq!(shifted, before);
            assert_eq!(super::device_name(&shifted).unwrap(), "");

            // No NUL in the first 255 bytes. A NUL at index 255 does not count.
            let mut bare = [0xA5u8; super::BINDERFS_DEVICE];
            bare[..255].fill(b'n');
            bare[255] = 0;
            let before = bare;
            assert_eq!(ctl(fd as i32, &mut bare), -(libc::EINVAL as i64));
            assert_eq!(bare, before);
            // A NUL at index 254 is inside the 255-byte limit, so this is a
            // name, not EINVAL. It is not one of the three contexts.
            let mut long = [0xA5u8; super::BINDERFS_DEVICE];
            long[..254].fill(b'q');
            long[254] = 0;
            let before = long;
            assert_eq!(ctl(fd as i32, &mut long), -(libc::ENODEV as i64));
            assert_eq!(long, before);

            let (rc, buf) = add_device(fd as i32, "a/b");
            assert_eq!(rc, -(libc::EINVAL as i64));
            assert_eq!(&buf[..4], b"a/b\0");
            for name in ["", ".", "..", "binder-control", "not-a-context"] {
                assert_eq!(add_device(fd as i32, name).0, -(libc::ENODEV as i64), "{name}");
            }
            let mut raw = [0xA5u8; super::BINDERFS_DEVICE];
            raw[0] = 0xff;
            raw[1] = 0;
            let before = raw;
            assert_eq!(ctl(fd as i32, &mut raw), -(libc::ENODEV as i64));
            assert_eq!(raw, before);

            // Init's symlinks exist before binder_alloc. A dangling one is
            // ENOENT; after the add it resolves to the node.
            symlink("/dev/binderfs/binder", "/dev/binder");
            symlink("/dev/binderfs/hwbinder", "/dev/hwbinder");
            symlink("/dev/binderfs/vndbinder", "/dev/vndbinder");
            assert_eq!(guest_open("/dev/binder"), -(libc::ENOENT as i64));

            let (rc, buf) = add_device(fd as i32, "binder");
            assert_eq!(rc, 0, "{rc}");
            assert_eq!(&buf[..8], b"binder\0/");
            assert!(buf[8..super::BINDERFS_NAME_LEN].iter().all(|byte| *byte == 0xA5));
            assert_eq!(u32::from_le_bytes(buf[256..260].try_into().unwrap()), 10);
            assert_eq!(u32::from_le_bytes(buf[260..264].try_into().unwrap()), 59);
            let (rc, buf) = add_device(fd as i32, "hwbinder");
            assert_eq!(rc, 0, "{rc}");
            assert_eq!(u32::from_le_bytes(buf[260..264].try_into().unwrap()), 60);
            let (rc, buf) = add_device(fd as i32, "vndbinder");
            assert_eq!(rc, 0, "{rc}");
            assert_eq!(u32::from_le_bytes(buf[260..264].try_into().unwrap()), 61);
            let (rc, buf) = add_device(fd as i32, "binder");
            assert_eq!(rc, -(libc::EEXIST as i64));
            assert_eq!(&buf[256..264], &[0xFF; 8]);
        }));
        crate::diag::log_to(previous_log);
        unsafe { libc::close(trace_pipe[1]) };
        let mut logged = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(trace_pipe[0], chunk.as_mut_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            logged.extend_from_slice(&chunk[..n as usize]);
        }
        unsafe { libc::close(trace_pipe[0]) };
        let logged = String::from_utf8(logged).unwrap();
        if let Err(payload) = trace {
            eprintln!("{logged}");
            std::panic::resume_unwind(payload);
        }
        assert!(
            logged.contains(
                "BINDER_CTL_ADD mount=/dev/binderfs name=\"\" errno=19 reason=other copied=264"
            ),
            "{logged}"
        );
        let unterminated = format!(
            "name=\"{}\" errno=22 reason=unterminated",
            "n".repeat(64)
        );
        assert!(logged.contains(&unterminated), "{logged}");
        let long = format!("name=\"{}\" errno=19 reason=other", "q".repeat(64));
        assert!(logged.contains(&long), "{logged}");
        assert!(
            logged.contains("name=\"a/b\" errno=22 reason=slash copied=264"),
            "{logged}"
        );
        assert!(
            logged.contains("name=\"binder\" node=/dev/binderfs/binder major=10 minor=59 copied=264"),
            "{logged}"
        );
        assert!(
            logged.contains("name=\"hwbinder\" node=/dev/binderfs/hwbinder major=10 minor=60 copied=264"),
            "{logged}"
        );
        assert!(
            logged.contains(
                "name=\"vndbinder\" node=/dev/binderfs/vndbinder major=10 minor=61 copied=264"
            ),
            "{logged}"
        );
        assert!(
            logged.contains("name=\"binder\" errno=17 reason=exist copied=264"),
            "{logged}"
        );

        let (host, _) = crate::vfs::lookup("/dev/binderfs");
        let mut names: Vec<String> = std::fs::read_dir(&host)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["binder", "binder-control", "hwbinder", "vndbinder"]);
        assert_eq!(guest_readlink("/dev/binder"), b"/dev/binderfs/binder");
        assert_eq!(guest_readlink("/dev/hwbinder"), b"/dev/binderfs/hwbinder");
        assert_eq!(guest_readlink("/dev/vndbinder"), b"/dev/binderfs/vndbinder");
        assert_eq!(guest_open("/dev/binder"), -(libc::ENODEV as i64));
        assert_eq!(guest_open("/dev/hwbinder"), -(libc::ENODEV as i64));
        assert_eq!(guest_open("/dev/vndbinder"), -(libc::ENODEV as i64));
        assert_eq!(guest_open("/dev/binderfs/binder"), -(libc::ENODEV as i64));
        assert_eq!(guest_rdev("/dev/binder"), linux_rdev(10, 59));
        assert_eq!(guest_rdev("/dev/hwbinder"), linux_rdev(10, 60));
        assert_eq!(guest_rdev("/dev/vndbinder"), linux_rdev(10, 61));
        let st = super::stat("/dev/binderfs/binder").unwrap();
        assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFCHR);
        assert_eq!(st.st_rdev as u64 >> 24, 10);
        assert_eq!(st.st_rdev as u64 & 0xff_ffff, 59);
        unsafe { libc::close(fd as i32) };
        let mounted = CString::new("/dev/binderfs").unwrap();
        assert_eq!(
            crate::sys::mount::umount2([mounted.as_ptr() as u64, 0, 0, 0, 0, 0]),
            0
        );
    }
}
