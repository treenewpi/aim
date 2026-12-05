//! Cgroup create and bind hooks in the INET socket owner.
//! A bounded interpreter for the image's read-only programs; no
//! program/map names or permission policy live in this owner. Linux sources:
//! kernel/bpf/cgroup.c and net/ipv4/af_inet.c / net/ipv6/af_inet6.c.
use super::*;
use crate::errno::{EACCES, EOPNOTSUPP, Errno};
use std::path::{Path, PathBuf};

const SOCK: u32 = 9;
pub(super) const ATTACH: u32 = 2;

fn io(error: std::io::Error) -> Errno {
    errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
}
fn open(path: &Path) -> Result<PrivateFile, Errno> {
    PrivateFile::allocate(|| std::fs::File::open(path)).map_err(io)
}

/// Resolve pseudo map FDs while the loader owns them. Object files last for
/// the boot, so their names retain map identity after close, unpin and exec.
pub(super) fn prepare(a: &[u32]) -> Result<Vec<u8>, i64> {
    if a[1] == 0 {
        return Err(-(EINVAL as i64));
    }
    if a[1] > 4096 {
        return Err(-(E2BIG as i64));
    }
    let pointer = a[2] as u64 | (a[3] as u64) << 32;
    let mut code = guest_bytes(pointer, a[1] as usize * 8)?;
    let mut refs = Vec::new();
    let mut pc = 0;
    while pc < code.len() {
        if code[pc] == 0x18 {
            if pc + 16 > code.len() {
                return Err(-(EINVAL as i64));
            }
            if code[pc + 1] >> 4 == 1 {
                let fd = i32::from_ne_bytes(code[pc + 4..pc + 8].try_into().unwrap());
                let pin = fdtab::pin_guest(fd).map_err(|e| -(e as i64))?;
                let fd = pin.descriptor().as_raw_fd();
                let (header, _) = read_header(fd).ok_or(-(EINVAL as i64))?;
                if header.kind != KIND_MAP {
                    return Err(-(EINVAL as i64));
                }
                // A map's file keeps its one name in the objects for the boot.
                let name = object_name(fd).ok_or(-(EBADF as i64))?;
                let name = name.as_bytes();
                refs.extend_from_slice(&(name.len() as u32).to_ne_bytes());
                refs.extend_from_slice(name);
                // The reference table is indexed by instruction, not guest FD.
                code[pc + 4..pc + 8].copy_from_slice(&(pc as u32).to_ne_bytes());
            }
            pc += 8;
        }
        pc += 8;
    }
    code.extend(refs);
    Ok(code)
}

struct Program {
    code: Vec<u8>,
    maps: HashMap<usize, Kernel>,
}
impl Program {
    fn read(file: &PrivateFile) -> Result<Self, Errno> {
        let (h, _) = read_header(file.as_raw_fd()).ok_or(EINVAL)?;
        if h.kind != KIND_PROG || !matches!(h.ty, SOCK | 18) || h.max_entries > 4096 {
            return Err(EINVAL);
        }
        let mut data = vec![0; h.data_len as usize];
        if unsafe { libc::pread(file.as_raw_fd(), data.as_mut_ptr().cast(), data.len(), 0) }
            != data.len() as isize
        {
            return Err(errno::EIO);
        }
        let size = h.max_entries as usize * 8;
        let code = data.get(..size).ok_or(EINVAL)?.to_vec();
        let mut refs = data.get(size..).ok_or(EINVAL)?;
        let mut maps = HashMap::new();
        for (pc, insn) in code.chunks_exact(8).enumerate() {
            if insn[0] != 0x18 || insn[1] >> 4 != 1 {
                continue;
            }
            let len = u32::from_ne_bytes(refs.get(..4).ok_or(EINVAL)?.try_into().unwrap()) as usize;
            let name = refs.get(4..4 + len).ok_or(EINVAL)?;
            refs = &refs[4 + len..];
            let path = objects_dir().join(std::ffi::OsStr::from_bytes(name));
            // Kernel map access needs the shared header's write lock even
            // for lookups. A read-only fd cannot back that writable mapping.
            let map = PrivateFile::allocate(|| {
                std::fs::File::options()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_CLOEXEC)
                    .open(&path)
            })
            .map_err(io)?;
            let map = mapped(map.as_raw_fd()).map_err(|error| (-error) as Errno)?;
            maps.insert(pc * 8, Kernel(map));
        }
        let p = Self { code, maps };
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<(), Errno> {
        let count = self.code.len() / 8;
        let mut pc = 0;
        while pc < count {
            let i = &self.code[pc * 8..pc * 8 + 8];
            if i[1] & 15 > 10 || i[1] >> 4 > 10 {
                return Err(EINVAL);
            }
            let imm = i32::from_ne_bytes(i[4..8].try_into().unwrap());
            match i[0] {
                0x18 if pc + 1 < count && self.code[(pc + 1) * 8] == 0 => pc += 1,
                0x07 | 0x57 | 0x5f | 0x67 | 0x6f | 0x77 | 0x7f | 0x97 | 0xa7 | 0xb7 | 0xbf
                | 0x63 | 0x61 | 0x71 | 0x79 | 0x95 => {}
                0x85 if matches!(imm, 1 | 15) => {}
                0x05 | 0x15 | 0x25 | 0x55 | 0x65 => {
                    let off = i16::from_ne_bytes(i[2..4].try_into().unwrap());
                    if off < 0 || pc + 1 + off as usize >= count {
                        return Err(EINVAL);
                    }
                }
                _ => return Err(EOPNOTSUPP),
            }
            pc += 1;
        }
        Ok(())
    }

    fn run(&self, uid: u32, gid: u32, context: &[u8]) -> Result<u64, Errno> {
        // Virtual offsets only: no register can address host/guest memory.
        // Offset 0 is NULL. r10 points one past the 512-byte BPF stack.
        let mut memory = Vec::with_capacity(1024);
        memory.resize(513, 0);
        let mut r = [0u64; 11];
        r[10] = 513;
        r[1] = 513;
        memory.extend_from_slice(context);
        let mut pc = 0usize;
        for _ in 0..4096 {
            let i = self.code.get(pc * 8..pc * 8 + 8).ok_or(EINVAL)?;
            let (dst, src) = ((i[1] & 15) as usize, (i[1] >> 4) as usize);
            let off = i16::from_ne_bytes(i[2..4].try_into().unwrap()) as i64;
            let imm = i32::from_ne_bytes(i[4..8].try_into().unwrap()) as i64 as u64;
            pc += 1;
            match i[0] {
                0x18 => {
                    let hi = self.code.get(pc * 8 + 4..pc * 8 + 8).ok_or(EINVAL)?;
                    r[dst] = imm as u32 as u64
                        | (u32::from_ne_bytes(hi.try_into().unwrap()) as u64) << 32;
                    pc += 1;
                }
                0xb7 => r[dst] = imm,
                0xbf => r[dst] = r[src],
                0x07 => r[dst] = r[dst].wrapping_add(imm),
                0x57 => r[dst] &= imm,
                0x5f => r[dst] &= r[src],
                0x67 => r[dst] <<= imm & 63,
                0x6f => r[dst] <<= r[src] & 63,
                0x77 => r[dst] >>= imm & 63,
                0x7f => r[dst] >>= r[src] & 63,
                0xa7 => r[dst] ^= imm,
                0x97 => {
                    if imm != 0 {
                        r[dst] %= imm;
                    }
                }
                0x63 | 0x61 | 0x71 | 0x79 => {
                    let at = r[dst_if_load(i[0], dst, src)].wrapping_add_signed(off) as usize;
                    if at == 0 {
                        return Err(EACCES);
                    }
                    if i[0] == 0x63 {
                        // STX W is permitted only on the BPF stack.
                        memory
                            .get_mut(at..at.checked_add(4).ok_or(EACCES)?)
                            .filter(|_| at + 4 <= 513)
                            .ok_or(EACCES)?
                            .copy_from_slice(&(r[src] as u32).to_ne_bytes());
                    } else {
                        let size = match i[0] {
                            0x61 => 4,
                            0x79 => 8,
                            _ => 1,
                        };
                        let bytes = memory
                            .get(at..at.checked_add(size).ok_or(EACCES)?)
                            .ok_or(EACCES)?;
                        let mut value = [0; 8];
                        value[..size].copy_from_slice(bytes);
                        r[dst] = u64::from_ne_bytes(value);
                    }
                }
                0x05 => pc += off as usize,
                0x15 | 0x25 | 0x55 | 0x65 => {
                    let jump = match i[0] {
                        0x15 => r[dst] == imm,
                        0x25 => r[dst] > imm,
                        0x55 => r[dst] != imm,
                        _ => (r[dst] as i64) > (imm as i64),
                    };
                    if jump {
                        pc += off as usize;
                    }
                }
                0x85 if imm == 15 => r[0] = uid as u64 | (gid as u64) << 32,
                0x85 if imm == 1 => {
                    let map = self.maps.get(&(r[1] as usize)).ok_or(EINVAL)?;
                    let at = usize::try_from(r[2]).map_err(|_| EACCES)?;
                    let len = map.0.params().key_size as usize;
                    if at == 0 {
                        return Err(EACCES);
                    }
                    let key = memory
                        .get(at..at.checked_add(len).ok_or(EACCES)?)
                        .ok_or(EACCES)?;
                    r[0] = match map.lookup(key) {
                        None => 0,
                        Some(value) => {
                            let pointer = memory.len() as u64;
                            memory.extend(value);
                            pointer
                        }
                    };
                }
                0x95 => return Ok(r[0]),
                _ => return Err(EINVAL),
            }
        }
        Err(E2BIG)
    }
}
fn dst_if_load(op: u8, dst: usize, src: usize) -> usize {
    if op != 0x63 { src } else { dst }
}

fn identity(group: &Path, root: &Path) -> Result<String, Errno> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    group.strip_prefix(root).map_err(|_| EBADF)?;
    let stat = std::fs::metadata(group).map_err(io)?;
    let file = std::fs::File::open(group).map_err(io)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: local stat of an open directory.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(io(std::io::Error::last_os_error()));
    }
    let (born, born_nsec) = aim_storage::host::birth(&st);
    // Cgroup identity, rather than its reusable pathname. Birth time also
    // distinguishes a removed directory if Darwin reuses its inode.
    Ok(format!("{}-{}-{}-{}", stat.dev(), stat.ino(), born, born_nsec))
}

fn attachment(group: &Path, root: &Path, hook: u32) -> Result<PathBuf, Errno> {
    Ok(directory(hook).join(identity(group, root)?))
}

/// The cgroup2 directory behind `fd`, and the hierarchy root. Linux's
/// `cgroup_get_from_fd`: a missing fd or a file that is not a cgroup
/// directory is `EBADF`.
fn cgroup_of(fd: i32) -> Result<(PathBuf, PathBuf), Errno> {
    let root = vfs::kernel_fs_root("cgroup2").ok_or(EBADF)?;
    let root = root.canonicalize().map_err(io)?;
    let path = object_path(fd).ok_or(EBADF)?;
    let group = Path::new(std::ffi::OsStr::from_bytes(path.as_bytes()))
        .canonicalize()
        .map_err(io)?;
    if !group.is_dir() || !group.starts_with(&root) {
        return Err(EBADF);
    }
    Ok((group, root))
}

fn attachments_lock(operation: i32) -> Result<PrivateFile, Errno> {
    let lock = PrivateFile::allocate(|| {
        std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(objects_dir().join("sock-create.lock"))
    })
    .map_err(io)?;
    if unsafe { libc::flock(lock.as_raw_fd(), operation) } != 0 {
        return Err(errno::last());
    }
    Ok(lock)
}
fn directory(hook: u32) -> PathBuf {
    objects_dir().join(if hook == ATTACH {
        "sock-create".into()
    } else {
        format!("sock-{hook}")
    })
}

/// flags=0 is Linux's single, non-overridable attachment mode. Other modes
/// are explicitly unsupported; they must not report a successful attachment.
pub(super) fn attach(a: &[u32], detach: bool) -> Result<(), Errno> {
    let hook = a[2];
    if a[3] & !7 != 0 {
        return Err(EINVAL);
    }
    if a[3] != 0 {
        return Err(EOPNOTSUPP);
    }
    let target = fdtab::pin_guest(a[0] as i32)?;
    let (group, root) = cgroup_of(target.descriptor().as_raw_fd())?;
    let path = attachment(&group, &root, hook)?;
    // Serialize replacement/hierarchy checks across processes; execution sees
    // either immutable program through the atomic rename.
    let _lock = attachments_lock(libc::LOCK_EX)?;
    let program = if a[1] != 0 || !detach {
        Some(fdtab::pin_guest(a[1] as i32)?)
    } else {
        None
    };
    if detach {
        if let Some(p) = program {
            let (a, _) = read_header(p.descriptor().as_raw_fd()).ok_or(EINVAL)?;
            let (b, _) = read_header(open(&path)?.as_raw_fd()).ok_or(EINVAL)?;
            if a.id != b.id {
                return Err(ENOENT);
            }
        }
        return std::fs::remove_file(path).map_err(io);
    }
    let program = program.unwrap();
    let fd = program.descriptor().as_raw_fd();
    let (header, _) = read_header(fd).ok_or(EINVAL)?;
    let expected = u32::from_ne_bytes(header._pad[..4].try_into().unwrap());
    let Some(ty) = prog_type(hook) else {
        return Err(EINVAL);
    };
    if header.kind != KIND_PROG || header.ty != ty || !expected_ok(ty, expected, hook) {
        return Err(EINVAL);
    }
    // Socket-create and bind are the hooks this layer runs. A hook that
    // only shares their program type, including socket-release, is
    // recorded so a later query sees this program. It is not interpreted
    // (#2268).
    if matches!(hook, ATTACH | 8 | 9) {
        let file = open(Path::new(std::ffi::OsStr::from_bytes(
            object_path(fd).ok_or(EBADF)?.as_bytes(),
        )))?;
        Program::read(&file)?;
    }
    for ancestor in group
        .ancestors()
        .skip(1)
        .take_while(|p| p.starts_with(&root))
    {
        if attachment(ancestor, &root, hook)?
            .try_exists()
            .map_err(io)?
        {
            return Err(EPERM);
        }
    }
    fn has_program(group: &Path, root: &Path, hook: u32) -> Result<bool, Errno> {
        for entry in std::fs::read_dir(group).map_err(io)? {
            let entry = entry.map_err(io)?;
            if entry.file_type().map_err(io)?.is_dir()
                && (attachment(&entry.path(), root, hook)?
                    .try_exists()
                    .map_err(io)?
                    || has_program(&entry.path(), root, hook)?)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    if has_program(&group, &root, hook)? {
        return Err(EPERM);
    }
    let dir = path.parent().unwrap();
    std::fs::create_dir_all(dir).map_err(io)?;
    let temporary = dir.join("next");
    let source = object_path(fd).ok_or(EBADF)?;
    // A failed previous replacement cannot leave an attachment in place.
    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    std::fs::hard_link(std::ffi::OsStr::from_bytes(source.as_bytes()), &temporary).map_err(io)?;
    std::fs::rename(temporary, path).map_err(io)
}

/// Program type `attach_type_to_prog_type` requires for a cgroup hook.
fn prog_type(hook: u32) -> Option<u32> {
    Some(match hook {
        0 | 1 => 8,                               // CGROUP_SKB
        2 | 12 | 13 | 34 => SOCK,                 // CGROUP_SOCK
        3 => 13,                                  // SOCK_OPS
        6 => 15,                                  // CGROUP_DEVICE
        8 | 9 | 10 | 11 | 14 | 15 | 19 | 20 | 29 | 30 | 31 | 32 | 49 | 50 | 51 | 52 | 53 => 18, // CGROUP_SOCK_ADDR
        18 => 23,                                 // CGROUP_SYSCTL
        21 | 22 => 25,                            // CGROUP_SOCKOPT
        43 => 29,                                 // LSM
        _ => return None,
    })
}

/// `bpf_prog_attach_check_attach_type`. Socket-create still accepts the
/// loader's unset expected type.
fn expected_ok(ty: u32, expected: u32, hook: u32) -> bool {
    match ty {
        SOCK => (hook == ATTACH && expected == 0) || expected == hook,
        18 | 25 => expected == hook,
        _ => expected == 0 || expected == hook,
    }
}

/// `__MAX_BPF_ATTACH_TYPE` in Linux 6.12. A known type this layer does not
/// attach is `EOPNOTSUPP`. An unknown type is `EINVAL`.
pub(super) fn unimplemented_attach(hook: u32) -> i64 {
    if hook < 57 {
        -(EOPNOTSUPP as i64)
    } else {
        -(EINVAL as i64)
    }
}

/// Every cgroup attach type `prog_type` knows, including socket-release
/// (34) and the getpeername, getsockname, LSM and UNIX hooks. Query and
/// attach use this one set, so a type that can be recorded can be queried.
pub(super) fn cgroup_query_type(hook: u32) -> bool {
    prog_type(hook).is_some()
}

/// The program a completed attach stored for this cgroup and hook, if any.
fn recorded_id(group: &Path, root: &Path, hook: u32) -> Result<Option<u32>, Errno> {
    let path = attachment(group, root, hook)?;
    let file = match open(&path) {
        Ok(file) => file,
        Err(ENOENT) => return Ok(None),
        Err(error) => return Err(error),
    };
    let (header, _) = read_header(file.as_raw_fd()).ok_or(EINVAL)?;
    if header.kind != KIND_PROG {
        return Err(EINVAL);
    }
    Ok(Some(header.id))
}

/// `BPF_F_QUERY_EFFECTIVE` is the program that would run: with the only
/// supported attach mode, the nearest recorded program from this cgroup
/// toward the root. A direct query is only this cgroup's own program.
fn recorded_ids(group: &Path, root: &Path, hook: u32, effective: bool) -> Result<Vec<u32>, Errno> {
    let mut ids = Vec::new();
    if effective {
        for dir in group.ancestors().take_while(|dir| dir.starts_with(root)) {
            if let Some(id) = recorded_id(dir, root, hook)? {
                ids.push(id);
                break;
            }
        }
    } else if let Some(id) = recorded_id(group, root, hook)? {
        ids.push(id);
    }
    Ok(ids)
}

/// Copy `found` into the caller's buffer. A short buffer is `ENOSPC` after
/// the caller has already published the real count, and the ids that fit
/// are still written (`__cgroup_bpf_query`).
fn copy_prog_ids(
    found: &[u32],
    user_cnt: u32,
    prog_ids: u64,
    prog_attach_flags: u64,
    flags: u32,
) -> Result<(), Errno> {
    if user_cnt == 0 || prog_ids == 0 || found.is_empty() {
        return Ok(());
    }
    let short = (user_cnt as usize) < found.len();
    let n = if short { user_cnt as usize } else { found.len() };
    let bytes: Vec<u8> = found[..n].iter().flat_map(|id| id.to_ne_bytes()).collect();
    super::super::user_memory::write_exact(prog_ids, &bytes)?;
    if prog_attach_flags != 0 {
        let flag_bytes: Vec<u8> = (0..n).flat_map(|_| flags.to_ne_bytes()).collect();
        super::super::user_memory::write_exact(prog_attach_flags, &flag_bytes)?;
    }
    if short { Err(errno::ENOSPC) } else { Ok(()) }
}

/// `bpf_prog_query` for a cgroup target (`kernel/bpf/syscall.c`,
/// `kernel/bpf/cgroup.c`). `sizeof(union bpf_attr)` on this ABI is 152.
/// The id written back is the loaded object's id. A type this path does
/// not record stays a count of zero.
pub(super) fn query(attr: u64, size: usize, u32s: &[u32]) -> i64 {
    const ATTR_SIZE: usize = 152;
    const QUERY_END: usize = 64;
    const PROG_CNT_END: usize = 28;
    const CAP_NET_ADMIN: u32 = 12;
    const CAP_SYS_ADMIN: u32 = 21;
    const BPF_F_QUERY_EFFECTIVE: u32 = 1;
    const LSM_CGROUP: u32 = 43;
    if size > 4096 {
        return -(errno::E2BIG as i64);
    }
    if size > ATTR_SIZE {
        match super::super::user_memory::read_exact(attr + ATTR_SIZE as u64, size - ATTR_SIZE) {
            Ok(extra) if extra.iter().all(|byte| *byte == 0) => {}
            Ok(_) => return -(errno::E2BIG as i64),
            Err(error) => return -(error as i64),
        }
    }
    if !super::super::cred::capable(CAP_NET_ADMIN) && !super::super::cred::capable(CAP_SYS_ADMIN) {
        return -(EPERM as i64);
    }
    if size < PROG_CNT_END {
        return -(EINVAL as i64);
    }
    let tail = size.min(ATTR_SIZE);
    if tail > QUERY_END {
        let from = QUERY_END / 4;
        let to = tail.div_ceil(4);
        if (from..to).any(|word| u32s.get(word).copied().unwrap_or(0) != 0) {
            return -(EINVAL as i64);
        }
    }
    let hook = u32s[1];
    let query_flags = u32s[2];
    if query_flags & !BPF_F_QUERY_EFFECTIVE != 0 || !cgroup_query_type(hook) {
        return -(EINVAL as i64);
    }
    let effective = query_flags & BPF_F_QUERY_EFFECTIVE != 0;
    let prog_ids = u32s[4] as u64 | (u32s[5] as u64) << 32;
    let user_cnt = u32s[6];
    let prog_attach_flags = if size >= 40 {
        u32s[8] as u64 | (u32s[9] as u64) << 32
    } else {
        0
    };
    let target = match fdtab::pin_guest(u32s[0] as i32) {
        Ok(pin) => pin,
        Err(error) => return -(error as i64),
    };
    let (group, root) = match cgroup_of(target.descriptor().as_raw_fd()) {
        Ok(found) => found,
        Err(error) => return -(error as i64),
    };
    if effective && prog_attach_flags != 0 {
        return -(EINVAL as i64);
    }
    // A non-effective LSM query that asks for ids must also ask for the
    // per-program flags (`__cgroup_bpf_query`).
    if hook == LSM_CGROUP
        && !effective
        && user_cnt != 0
        && prog_ids != 0
        && prog_attach_flags == 0
    {
        return -(EINVAL as i64);
    }
    let _lock = match attachments_lock(libc::LOCK_SH) {
        Ok(lock) => lock,
        Err(error) => return -(error as i64),
    };
    let found = match recorded_ids(&group, &root, hook, effective) {
        Ok(ids) => ids,
        Err(error) => return -(error as i64),
    };
    let count = found.len() as u32;
    // Effective queries report attach_flags 0. The only recorded mode is
    // flags 0, so a direct query does too.
    if let Err(error) = super::super::user_memory::write_exact(attr + 12, &0u32.to_ne_bytes()) {
        return -(error as i64);
    }
    if let Err(error) = super::super::user_memory::write_exact(attr + 24, &count.to_ne_bytes()) {
        return -(error as i64);
    }
    match copy_prog_ids(&found, user_cnt, prog_ids, if effective { 0 } else { prog_attach_flags }, 0)
    {
        Ok(()) => 0,
        Err(error) => -(error as i64),
    }
}

pub(crate) fn check() -> Result<(), Errno> {
    let Some(root) = vfs::kernel_fs_root("cgroup2") else {
        return Ok(());
    };
    let root = root.canonicalize().map_err(io)?;
    let membership = super::super::cgroup::proc_cgroup(0, super::super::thread::gettid() as i32);
    let group = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(EINVAL)?;
    let group = root.join(group.trim_start_matches('/'));
    let (uid, gid) = super::super::attrs::ids(super::super::attrs::REAL);
    for group in group.ancestors().take_while(|p| p.starts_with(&root)) {
        let path = attachment(group, &root, ATTACH)?;
        let file = match open(&path) {
            Ok(file) => file,
            Err(ENOENT) => continue,
            Err(e) => return Err(e),
        };
        return if Program::read(&file)?.run(uid, gid, &[])? == 1 {
            Ok(())
        } else {
            Err(EPERM)
        };
    }
    Ok(())
}

/// Socket cgroup ancestry is fixed at creation (sock_cgroup_ptr), even if
/// the task migrates or passes the socket to a different process.
pub(crate) fn membership() -> Result<Vec<String>, Errno> {
    let Some(root) = vfs::kernel_fs_root("cgroup2") else {
        return Ok(Vec::new());
    };
    let root = root.canonicalize().map_err(io)?;
    let membership = super::super::cgroup::proc_cgroup(0, super::super::thread::gettid() as i32);
    let group = membership
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or(EINVAL)?;
    root.join(group.trim_start_matches('/'))
        .ancestors()
        .take_while(|p| p.starts_with(&root))
        .map(|p| identity(p, &root))
        .collect()
}

// Immutable program files are replaced atomically. Cache decoded programs by
// file identity, never the pin's pathname; map contents remain live. A warm
// bind takes one stat per cgroup, no open/read/validation or map remapping.
static BIND_PROGRAMS: Mutex<Option<HashMap<(u64, u64), Program>>> = Mutex::new(None);

pub(crate) fn bind(
    groups: &[String],
    family: u32,
    protocol: u32,
    ty: u32,
    address: &[u8],
) -> Result<(), Errno> {
    use std::os::unix::fs::MetadataExt;
    let hook = match family {
        2 => 8,
        10 => 9,
        _ => return Err(EINVAL),
    };
    // bpf_sock_addr UAPI. user_port is a zero-extended __be16, not ntohs.
    let mut context = [0; 72];
    context[..4].copy_from_slice(
        &(u16::from_ne_bytes(address[..2].try_into().unwrap()) as u32).to_ne_bytes(),
    );
    if family == 2 {
        context[4..8].copy_from_slice(&address[4..8]);
    } else {
        context[8..24].copy_from_slice(&address[8..24]);
    }
    context[24..28].copy_from_slice(
        &(u16::from_ne_bytes(address[2..4].try_into().unwrap()) as u32).to_ne_bytes(),
    );
    for (offset, value) in [(28, family), (32, ty), (36, protocol)] {
        context[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }
    let dir = directory(hook);
    for group in groups {
        let path = dir.join(group);
        let stat = match std::fs::metadata(&path) {
            Ok(stat) => stat,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io(e)),
        };
        let mut cache = BIND_PROGRAMS.lock().unwrap();
        let programs = cache.get_or_insert_with(HashMap::new);
        let mut key = (stat.dev(), stat.ino());
        if !programs.contains_key(&key) {
            let file = open(&path)?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0 {
                return Err(errno::last());
            }
            key = (stat.st_dev as u64, stat.st_ino);
            if programs.len() >= 64 {
                programs.clear();
            }
            programs.insert(key, Program::read(&file)?);
        }
        // Linux sock_addr returns EPERM unless bit 0 allows the operation.
        let (uid, gid) = super::super::attrs::ids(super::super::attrs::REAL);
        return if programs[&key].run(uid, gid, &context)? & 1 != 0 {
            Ok(())
        } else {
            Err(EPERM)
        };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{cred, fs, net};

    fn call(command: u64, a: &[u32]) -> i64 {
        bpf([
            command,
            a.as_ptr() as u64,
            std::mem::size_of_val(a) as u64,
            0,
            0,
            0,
        ])
    }
    fn load(code: &[u8]) -> i64 {
        load_hook(code, SOCK, 0)
    }
    fn load_hook(code: &[u8], ty: u32, hook: u32) -> i64 {
        let mut a = [0; 24];
        a[0] = ty;
        a[1] = code.len() as u32 / 8;
        a[2] = code.as_ptr() as u64 as u32;
        a[3] = (code.as_ptr() as u64 >> 32) as u32;
        a[17] = hook;
        call(PROG_LOAD, &a)
    }
    fn close(fd: i64) {
        assert_eq!(fs::close([fd as u64, 0, 0, 0, 0, 0]), 0);
    }
    fn socket(family: u64, ty: u64) -> i64 {
        net::socket([family, ty, 0, 0, 0, 0])
    }
    fn setup() -> (std::sync::MutexGuard<'static, ()>, &'static Path, i64) {
        let (guard, dir) = vfs::test_view();
        let root = dir.join("data/cgroup");
        std::fs::create_dir_all(&root).unwrap();
        vfs::add_mount(
            "/sys/fs/cgroup",
            root,
            vfs::Area::Writable,
            "cgroup2",
            "cgroup2",
        )
        .unwrap();
        let fd = fs::openat([
            (-100i64) as u64,
            c"/sys/fs/cgroup".as_ptr() as u64,
            0o200000 | 0o2000000,
            0,
            0,
            0,
        ]);
        assert!(fd >= 0, "open cgroup: {fd}");
        (guard, dir, fd)
    }
    fn attach_at(target: i64, program: i64, detach: bool) -> i64 {
        call(
            if detach { PROG_DETACH } else { PROG_ATTACH },
            &[target as u32, program as u32, ATTACH, 0],
        )
    }
    fn constant(value: u8) -> Vec<u8> {
        vec![0xb7, 0, 0, 0, value, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0]
    }

    #[test]
    fn boot_mount_table_finds_cgroup_before_attaching_loader_pin() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::boot_mount_table_finds_cgroup_before_attaching_loader_pin",
        ) {
            return;
        }
        let (_view, dir) = vfs::test_view();
        let runtime = vfs::runtime_dir().unwrap();
        let namespace = aim_storage::mount_namespace::Namespace::open(
            runtime,
            &vfs::mount_namespace_id().unwrap(),
        )
        .unwrap();
        let cgroup = dir.join("data/boot-cgroup");
        let bpf_root = dir.join("data/boot-bpf");
        std::fs::create_dir_all(&cgroup).unwrap();
        std::fs::create_dir_all(bpf_root.join("netd_shared")).unwrap();
        // guest-init's Layout publishes three-field path-map entries, not
        // mount(2) events with explicit source/type fields.
        let base = format!(
            "{}\ncgroup2\t/sys/fs/cgroup\t{}\nbpf\t/sys/fs/bpf\t{}\n",
            namespace.read().unwrap().base,
            cgroup.display(),
            bpf_root.display()
        );
        namespace.update_base(&base).unwrap();
        vfs::refresh_fuse_mounts().unwrap();
        let read = |path: &str| {
            let fd = crate::sys::procfs::open(path, 0, libc::O_RDONLY).unwrap();
            assert!(fd >= 0, "{path}: {fd}");
            let mut data = vec![0; 65536];
            let n = unsafe { libc::pread(fd as i32, data.as_mut_ptr().cast(), data.len(), 0) };
            assert!(n >= 0);
            data.truncate(n as usize);
            close(fd);
            String::from_utf8(data).unwrap()
        };
        let mounts = read("/proc/mounts");
        assert_eq!(mounts, read("/proc/self/mounts"));
        // This is how netd finds its attachment target. A directory that
        // exists but is reported as tmpfs is not a cgroup mount.
        let mount = mounts.lines().find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields[2] == "cgroup2").then_some(fields[1])
        });
        assert_eq!(mount, Some("/sys/fs/cgroup"), "{mounts}");
        assert!(mounts.contains("bpf /sys/fs/bpf bpf "), "{mounts}");
        let info = read("/proc/self/mountinfo");
        assert!(info.contains(" - cgroup2 none rw\n"), "{info}");
        assert!(info.contains(" - bpf bpf rw\n"), "{info}");
        let mount = CString::new(mount.unwrap()).unwrap();
        let target = fs::openat([
            vfs::LINUX_AT_FDCWD as u64,
            mount.as_ptr() as u64,
            0o200000,
            0,
            0,
            0,
        ]);
        assert!(target >= 0, "open cgroup: {target}");
        let path = c"/sys/fs/bpf/netd_shared/prog_netd_cgroupsock_inet_create";
        let get = [path.as_ptr() as u64, 0u64];
        assert_eq!(
            bpf([OBJ_GET, get.as_ptr() as u64, 16, 0, 0, 0]),
            -(ENOENT as i64)
        );
        let program = load(&constant(0));
        assert!(program >= 0);
        let pin = [path.as_ptr() as u64, program as u64];
        assert_eq!(bpf([OBJ_PIN, pin.as_ptr() as u64, 16, 0, 0, 0]), 0);
        close(program);
        // Loading and pinning precede attachment; neither enables policy.
        close(socket(2, 2));
        let program = bpf([OBJ_GET, get.as_ptr() as u64, 16, 0, 0, 0]);
        assert!(program >= 0, "reopen loader pin: {program}");
        assert_eq!(attach_at(target, program, false), 0);
        // The attachment is another name of the program's file; a pin of
        // the attached program still names its object.
        let again = c"/sys/fs/bpf/netd_shared/prog_attached";
        let pin = [again.as_ptr() as u64, program as u64];
        assert_eq!(bpf([OBJ_PIN, pin.as_ptr() as u64, 16, 0, 0, 0]), 0);
        let get_again = [again.as_ptr() as u64, 0u64];
        let reopened = bpf([OBJ_GET, get_again.as_ptr() as u64, 16, 0, 0, 0]);
        assert!(reopened >= 0, "reopen attached pin: {reopened}");
        close(reopened);
        close(program);
        assert_eq!(socket(2, 2), -(EPERM as i64));
        assert_eq!(attach_at(target, 0, true), 0);
        close(target);
    }

    #[test]
    fn socket_create_attach_replace_detach_and_family_scope() {
        if let Some(dir) =
            std::env::args().find_map(|a| a.strip_prefix("bpf-shared-root=").map(PathBuf::from))
        {
            vfs::init(&dir.join("root"), Some(&dir.join("run/path-map"))).unwrap();
            assert_eq!(socket(2, 2), -(EPERM as i64));
            return;
        }
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::socket_create_attach_replace_detach_and_family_scope",
        ) {
            return;
        }
        let (_view, _dir, target) = setup();
        let deny = load(&constant(0));
        assert!(deny >= 0);
        // A merely loaded program cannot affect sockets.
        close(socket(2, 2));
        assert_eq!(attach_at(target, deny, false), 0);
        // An exec'd process in the same boot must see this attachment too.
        use std::io::Write;
        writeln!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(_dir.join("run/path-map"))
                .unwrap(),
            "cgroup2\t/sys/fs/cgroup\t{}",
            _dir.join("data/cgroup").display()
        )
        .unwrap();
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                if self.0.try_wait().unwrap().is_none() {
                    self.0.kill().unwrap();
                }
                self.0.wait().unwrap();
            }
        }
        let mut child = Child(std::process::Command::new(std::env::current_exe().unwrap()).args([
            "--exact", "sys::bpf::sock_create::tests::socket_create_attach_replace_detach_and_family_scope",
            "--skip", "isolated-kernel-instance", "--skip", &format!("bpf-shared-root={}", _dir.display()),
        ]).spawn().unwrap());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::fs::create_dir(_dir.join("data/cgroup/child")).unwrap();
        let sub = fs::openat([
            (-100i64) as u64,
            c"/sys/fs/cgroup/child".as_ptr() as u64,
            0o200000,
            0,
            0,
            0,
        ]);
        assert!(sub >= 0);
        assert_eq!(attach_at(sub, deny, false), -(EPERM as i64));
        close(deny); // attachment, rather than the loader's FD, owns the program
        let before = fdtab::open_fds().len();
        for domain in [2, 10] {
            for ty in [1, 2, 2 | 0o4000 | 0o2000000] {
                assert_eq!(socket(domain, ty), -(EPERM as i64));
            }
        }
        assert_eq!(fdtab::open_fds().len(), before);
        close(socket(1, 1)); // UNIX sockets do not reach this hook
        assert_eq!(socket(0xffff, 2), -97);
        assert_eq!(socket(2, 5), -93);
        let allow = load(&constant(1));
        assert_eq!(attach_at(target, allow, false), 0);
        assert!(object_path(allow as i32).is_some(), "before socket");
        close(socket(2, 2));
        assert!(object_path(allow as i32).is_some(), "after socket4");
        close(socket(10, 2));
        assert!(object_path(allow as i32).is_some(), "after socket6");
        assert_eq!(attach_at(target, 0, true), 0);
        assert_eq!(attach_at(target, 0, true), -(ENOENT as i64));
        close(socket(2, 2));
        assert_eq!(attach_at(sub, allow, false), 0);
        assert_eq!(attach_at(target, allow, false), -(EPERM as i64));
        std::fs::remove_dir(_dir.join("data/cgroup/child")).unwrap();
        std::fs::create_dir(_dir.join("data/cgroup/child")).unwrap();
        // A new cgroup at the same pathname has no old attachment.
        assert_eq!(attach_at(target, allow, false), 0);
        assert_eq!(attach_at(target, 0, true), 0);
        close(sub);
        close(allow);
        // Non-cgroup target and wrong program FDs must not attach successfully.
        assert_eq!(attach_at(target, target, false), -(EINVAL as i64));
        assert_eq!(attach_at(-1, target, false), -(EBADF as i64));
        close(target);
    }

    fn image_sections(root: &Path) -> HashMap<String, Vec<u8>> {
        let elf = std::fs::read(root.join("apex/com.android.tethering/etc/bpf/netd_shared/netd.o"))
            .unwrap();
        let word = |at| u64::from_le_bytes(elf[at..at + 8].try_into().unwrap()) as usize;
        let half = |at| u16::from_le_bytes(elf[at..at + 2].try_into().unwrap()) as usize;
        let table = word(40);
        let strings = table + half(62) * 64;
        let names = &elf[word(strings + 24)..][..word(strings + 32)];
        let mut sections = HashMap::new();
        for i in 0..half(60) {
            let section = table + i * 64;
            let name = u32::from_le_bytes(elf[section..section + 4].try_into().unwrap()) as usize;
            let end = names[name..].iter().position(|b| *b == 0).unwrap() + name;
            sections.insert(
                String::from_utf8(names[name..end].to_vec()).unwrap(),
                elf[word(section + 24)..][..word(section + 32)].to_vec(),
            );
        }
        sections
    }

    fn image_program(root: &Path) -> Vec<u8> {
        image_sections(root)
            .remove("cgroupsock/inet_create")
            .unwrap()
    }

    fn load_bind(sections: &HashMap<String, Vec<u8>>, map: i64, section: &str, hook: u32) -> i64 {
        let mut code = sections[section].clone();
        let relocations = &sections[&format!(".rel{section}")];
        assert_eq!(relocations.len(), 16);
        let offset = u64::from_le_bytes(relocations[..8].try_into().unwrap()) as usize;
        let info = u64::from_le_bytes(relocations[8..].try_into().unwrap());
        assert_eq!(info as u32, 1);
        let symbol = &sections[".symtab"][(info >> 32) as usize * 24..][..24];
        let name = u32::from_le_bytes(symbol[..4].try_into().unwrap()) as usize;
        assert!(sections[".strtab"][name..].starts_with(b"blocked_ports_map\0"));
        let value = u64::from_le_bytes(symbol[8..16].try_into().unwrap()) as usize;
        let definition: Vec<_> = sections["maps"][value..value + 20]
            .chunks_exact(4)
            .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
            .collect();
        assert_eq!(definition, [ARRAY, 4, 8, 1024, 0]);
        code[offset + 1] |= 0x10;
        code[offset + 4..offset + 8].copy_from_slice(&(map as i32).to_ne_bytes());
        let mut attr = [0u32; 38];
        attr[0] = 18; // BPF_PROG_TYPE_CGROUP_SOCK_ADDR
        attr[1] = code.len() as u32 / 8;
        attr[2] = code.as_ptr() as u64 as u32;
        attr[3] = (code.as_ptr() as u64 >> 32) as u32;
        attr[4] = sections["license"].as_ptr() as u64 as u32;
        attr[5] = (sections["license"].as_ptr() as u64 >> 32) as u32;
        attr[17] = hook;
        let fd = call(PROG_LOAD, &attr);
        assert!(fd >= 0, "load {section}: {fd}");
        fd
    }

    fn port_policy(map: &Kernel, port: u16, blocked: bool) {
        let raw = port.to_be() as u32;
        assert!(map.update(&(raw >> 6).to_ne_bytes(), |v| {
            let mut bits = u64::from_ne_bytes(v.try_into().unwrap());
            if blocked {
                bits |= 1 << (raw & 63);
            } else {
                bits &= !(1 << (raw & 63));
            }
            v.copy_from_slice(&bits.to_ne_bytes());
        }));
    }

    fn bind_address(family: u32, port: u16) -> Vec<u8> {
        let mut address = vec![0; if family == 2 { 16 } else { 28 }];
        address[..2].copy_from_slice(&(family as u16).to_ne_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        if family == 2 {
            address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        } else {
            address[23] = 1;
        }
        address
    }

    fn bind_socket(fd: i64, address: &[u8]) -> i64 {
        net::bind([
            fd as u64,
            address.as_ptr() as u64,
            address.len() as u64,
            0,
            0,
            0,
        ])
    }

    #[test]
    fn concurrent_cold_binds_do_not_deadlock_fork_snapshot() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::concurrent_cold_binds_do_not_deadlock_fork_snapshot",
        ) {
            return;
        }
        let (_view, _dir, target) = setup();
        let program = load_hook(&constant(0), 18, 8);
        assert!(program >= 0);
        assert_eq!(call(PROG_ATTACH, &[target as u32, program as u32, 8, 0]), 0);
        let sockets: Vec<_> = (0..8).map(|_| socket(2, 2)).collect();
        assert!(sockets.iter().all(|&fd| fd >= 0));
        let start = std::sync::Arc::new(std::sync::Barrier::new(sockets.len() + 1));
        let workers: Vec<_> = sockets
            .iter()
            .map(|&fd| {
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    for _ in 0..128 {
                        // Exercise private program opens, rather than only
                        // the warm interpreter path, while fork saves sockets.
                        *BIND_PROGRAMS.lock().unwrap() = None;
                        assert_eq!(bind_socket(fd, &bind_address(2, 0)), -(EPERM as i64));
                    }
                })
            })
            .collect();
        start.wait();
        for _ in 0..128 {
            // The real fork parent holds this admission lock across fd state
            // serialization. A bind must not hold socket state while opening
            // a private program descriptor under the same admission lock.
            let _fds = fdtab::lifecycle();
            let mut writer = crate::sys::fork_state::Writer::default();
            fdtab::fork_save(&mut writer);
        }
        for worker in workers {
            worker.join().unwrap();
        }
        for fd in sockets {
            close(fd);
        }
        assert_eq!(call(PROG_DETACH, &[target as u32, 0, 8, 0]), 0);
        close(program);
        close(target);
    }

    #[test]
    fn image_bind_programs_pin_reopen_attach_and_enforce_live_blocked_ports() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::image_bind_programs_pin_reopen_attach_and_enforce_live_blocked_ports",
        ) {
            return;
        }
        let Some(image) =
            aim_paths::original_image_with("apex/com.android.tethering/etc/bpf/netd_shared/netd.o")
        else {
            return;
        };
        let (_view, dir, target) = setup();
        std::fs::create_dir_all(dir.join("data/bpf/netd_shared")).unwrap();
        vfs::add_mount(
            "/sys/fs/bpf",
            dir.join("data/bpf"),
            vfs::Area::Writable,
            "bpf",
            "bpf",
        )
        .unwrap();
        let sections = image_sections(&image);
        let map = call(MAP_CREATE, &[ARRAY, 4, 8, 1024, 0]);
        assert!(map >= 0);
        let map_path = c"/sys/fs/bpf/netd_shared/map_netd_blocked_ports_map";
        let pin = [map_path.as_ptr() as u64, map as u64];
        assert_eq!(bpf([OBJ_PIN, pin.as_ptr() as u64, 16, 0, 0, 0]), 0);
        for (section, path, hook) in [
            (
                "bind4/inet4_bind",
                c"/sys/fs/bpf/netd_shared/prog_netd_bind4_inet4_bind",
                8,
            ),
            (
                "bind6/inet6_bind",
                c"/sys/fs/bpf/netd_shared/prog_netd_bind6_inet6_bind",
                9,
            ),
        ] {
            let program = load_bind(&sections, map, section, hook);
            let pin = [path.as_ptr() as u64, program as u64];
            assert_eq!(bpf([OBJ_PIN, pin.as_ptr() as u64, 16, 0, 0, 0]), 0);
            close(program);
        }
        close(map);
        assert!(
            MAPPED
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(HashMap::is_empty)
        );
        let before = socket(2, 2); // sockets created before attachment see it too
        for (path, hook) in [
            (c"/sys/fs/bpf/netd_shared/prog_netd_bind4_inet4_bind", 8),
            (c"/sys/fs/bpf/netd_shared/prog_netd_bind6_inet6_bind", 9),
        ] {
            let get = [path.as_ptr() as u64, 8u64 << 32]; // original BpfHandler's BPF_F_RDONLY
            let program = bpf([OBJ_GET, get.as_ptr() as u64, 16, 0, 0, 0]);
            assert!(program >= 0);
            assert_eq!(
                call(
                    PROG_ATTACH,
                    &[
                        target as u32,
                        program as u32,
                        if hook == 8 { 9 } else { 8 },
                        0
                    ]
                ),
                -(EINVAL as i64)
            );
            assert_eq!(
                call(PROG_ATTACH, &[target as u32, program as u32, hook, 0]),
                0
            );
            close(program);
        }
        let get = [map_path.as_ptr() as u64, 0];
        let map = bpf([OBJ_GET, get.as_ptr() as u64, 16, 0, 0, 0]);
        let kernel = Kernel::of(map as i32).unwrap();
        close(map);
        for key in 0u32..1024 {
            assert_eq!(kernel.lookup(&key.to_ne_bytes()), Some(vec![0; 8]));
        }
        // inet bind hooks cannot reject the Unix sockets used by zygote and
        // app startup, even with every bitmap bit set.
        for key in 0u32..1024 {
            assert!(kernel.update(&key.to_ne_bytes(), |value| value.fill(0xff)));
        }
        let unix = socket(1, 1);
        let mut address = 1u16.to_ne_bytes().to_vec();
        address.extend_from_slice(b"\0zygote-bind-scope");
        assert_eq!(bind_socket(unix, &address), 0);
        close(unix);
        for key in 0u32..1024 {
            assert!(kernel.update(&key.to_ne_bytes(), |value| value.fill(0)));
        }
        // Neither descriptors nor pins are the attachment's map ownership.
        std::fs::remove_file(dir.join("data/bpf/netd_shared/map_netd_blocked_ports_map")).unwrap();
        port_policy(&kernel, 0x1234, true);
        assert_eq!(
            bind_socket(before, &bind_address(2, 0x1234)),
            -(EPERM as i64)
        );
        close(before);
        for family in [2, 10] {
            for (ty, protocol) in [(1, 0), (2, 0), (1, 6), (2, 17)] {
                let fd = net::socket([family as u64, ty, protocol, 0, 0, 0]);
                assert!(fd >= 0, "socket {family}/{ty}/{protocol}: {fd}");
                // Warm cache still reads policy on each bind. Denial leaves
                // the socket unbound; ephemeral binds bypass blocked port 0.
                for _ in 0..3 {
                    assert_eq!(
                        bind_socket(fd, &bind_address(family, 0x1234)),
                        -(EPERM as i64)
                    );
                }
                port_policy(&kernel, 0, true);
                assert_eq!(bind_socket(fd, &bind_address(family, 0)), 0);
                assert_eq!(
                    bind_socket(fd, &bind_address(family, 0x1234)),
                    -(EPERM as i64)
                );
                close(fd);
            }
        }
        // The actual code recognizes these protocols; unknown protocols pass.
        let groups = membership().unwrap();
        let address = bind_address(2, 0x1234);
        let key = ((0x1234u16.to_be() as u32) >> 6).to_ne_bytes();
        let saved = kernel.lookup(&key);
        let start = std::time::Instant::now();
        for _ in 0..2048 {
            assert_eq!(bind(&groups, 2, 17, 2, &address), Err(EPERM));
        }
        eprintln!("warm bind BPF hook: {:?}/call", start.elapsed() / 2048);
        assert_eq!(
            kernel.lookup(&key),
            saved,
            "bind bytecode does not write its map"
        );
        for family in [2, 10] {
            for protocol in [6, 17, 33, 132, 136, 262] {
                assert_eq!(
                    bind(&groups, family, protocol, 2, &bind_address(family, 0x1234)),
                    Err(EPERM)
                );
            }
            for protocol in [0, 1, 58, 255, 263] {
                assert_eq!(
                    bind(&groups, family, protocol, 2, &bind_address(family, 0x1234)),
                    Ok(())
                );
            }
        }
        // Reserve an actual UDP port to verify byte order and error ordering.
        let reserved = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = reserved.local_addr().unwrap().port();
        port_policy(&kernel, port, true);
        let fd = socket(2, 2);
        assert_eq!(bind_socket(fd, &bind_address(2, port)), -(EPERM as i64));
        port_policy(&kernel, port, false);
        assert_eq!(bind_socket(fd, &bind_address(2, port)), -98);
        if port != port.swap_bytes() {
            port_policy(&kernel, port.swap_bytes(), true);
            assert_eq!(bind_socket(fd, &bind_address(2, port)), -98);
        }
        drop(reserved);
        assert_eq!(bind_socket(fd, &bind_address(2, port)), 0);
        close(fd);
        let fd = socket(2, 2);
        let mut wrong = bind_address(2, 0x1234);
        wrong[..2].copy_from_slice(&10u16.to_ne_bytes());
        assert_eq!(bind_socket(fd, &wrong), -(EPERM as i64)); // hook precedes family checks
        assert_eq!(bind_socket(fd, &wrong[..4]), -(EINVAL as i64));
        assert_eq!(net::bind([fd as u64, 1, 16, 0, 0, 0]), -(EFAULT as i64));
        close(fd);
        // IPv4 detach leaves IPv6 active, and cached IPv4 policy disappears.
        assert_eq!(call(PROG_DETACH, &[target as u32, 0, 8, 0]), 0);
        assert_eq!(bind(&groups, 2, 17, 2, &bind_address(2, 0x1234)), Ok(()));
        assert_eq!(
            bind(&groups, 10, 17, 2, &bind_address(10, 0x1234)),
            Err(EPERM)
        );
        assert_eq!(call(PROG_DETACH, &[target as u32, 0, 9, 0]), 0);
        close(target);
    }

    #[test]
    fn image_bind_keeps_socket_cgroup_on_migration_fork_and_receipt_adoption() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::image_bind_keeps_socket_cgroup_on_migration_fork_and_receipt_adoption",
        ) {
            return;
        }
        let Some(image) =
            aim_paths::original_image_with("apex/com.android.tethering/etc/bpf/netd_shared/netd.o")
        else {
            return;
        };
        let (_view, dir, target) = setup();
        let child = c"/sys/fs/cgroup/child";
        aim_storage::cgroup_v2::populate(&dir.join("data/cgroup"), true).unwrap();
        assert_eq!(
            crate::sys::fsops::mkdirat([(-100i64) as u64, child.as_ptr() as u64, 0o755, 0, 0, 0]),
            0
        );
        let sub = fs::openat([(-100i64) as u64, child.as_ptr() as u64, 0o200000, 0, 0, 0]);
        assert!(sub >= 0);
        let migrate = |path: &std::ffi::CStr| {
            let fd = fs::openat([(-100i64) as u64, path.as_ptr() as u64, 1, 0, 0, 0]);
            assert!(fd >= 0, "open cgroup.procs: {fd}");
            assert_eq!(fs::write([fd as u64, c"0".as_ptr() as u64, 1, 0, 0, 0]), 1);
            close(fd);
        };
        migrate(c"/sys/fs/cgroup/child/cgroup.procs");
        let original_groups = membership().unwrap();
        let original = socket(2, 2);
        assert!(original >= 0);
        let sections = image_sections(&image);
        let map = call(MAP_CREATE, &[ARRAY, 4, 8, 1024, 0]);
        let kernel = Kernel::of(map as i32).unwrap();
        port_policy(&kernel, 0x1234, true);
        let program = load_bind(&sections, map, "bind4/inet4_bind", 8);
        assert_eq!(call(PROG_ATTACH, &[sub as u32, program as u32, 8, 0]), 0);
        assert_eq!(
            call(PROG_ATTACH, &[target as u32, program as u32, 8, 0]),
            -(EPERM as i64)
        );
        let address = bind_address(2, 0x1234);
        assert_eq!(bind_socket(original, &address), -(EPERM as i64));
        migrate(c"/sys/fs/cgroup/cgroup.procs");
        assert_eq!(bind_socket(original, &address), -(EPERM as i64));
        let fresh = socket(2, 2);
        assert_eq!(bind_socket(fresh, &bind_address(2, 0)), 0);
        close(fresh);
        // Fork/exec's serialized socket state retains the creating cgroup.
        let Some(fdtab::Kind::Sock(socket)) = fdtab::get(original as i32) else {
            panic!();
        };
        let mut writer = crate::sys::fork_state::Writer::default();
        net::save_sock(&socket, &mut writer);
        let bytes = writer.into_bytes();
        let restored = net::load_sock(&mut crate::sys::fork_state::Reader::new(&bytes));
        let alias = fs::dup([original as u64, 0, 0, 0, 0, 0]);
        fdtab::insert(alias as i32, fdtab::Kind::Sock(restored));
        assert_eq!(bind_socket(alias, &address), -(EPERM as i64));
        close(alias);
        // A transported open description is adopted through its allocation
        // receipt, as socket_scm::adopt does after resolving SCM_RIGHTS.
        let export = net::export_socket_pinned(fdtab::pin_guest(original as i32).unwrap()).unwrap();
        let adopted = unsafe { libc::dup(export.backing_fd) };
        assert!(adopted >= 0);
        net::adopt(adopted);
        net::install_socket_receipt(adopted, export.receipt).unwrap();
        fdtab::publish_guest(adopted).unwrap();
        assert_eq!(bind_socket(adopted as i64, &address), -(EPERM as i64));
        close(adopted as i64);
        drop(export);
        // Replacing the program changes a warm cache immediately; its new
        // map identity must not be confused with the old live blocked map.
        let empty = call(MAP_CREATE, &[ARRAY, 4, 8, 1024, 0]);
        let allow = load_bind(&sections, empty, "bind4/inet4_bind", 8);
        assert_eq!(call(PROG_ATTACH, &[sub as u32, allow as u32, 8, 0]), 0);
        assert_eq!(bind_socket(original, &bind_address(2, 0)), 0);
        assert_eq!(call(PROG_ATTACH, &[sub as u32, program as u32, 8, 0]), 0);
        assert_eq!(bind(&original_groups, 2, 17, 2, &address), Err(EPERM));
        assert_eq!(bind_socket(original, &address), -(EPERM as i64));
        assert_eq!(
            call(PROG_DETACH, &[sub as u32, allow as u32, 8, 0]),
            -(ENOENT as i64)
        );
        assert_eq!(call(PROG_DETACH, &[sub as u32, program as u32, 8, 0]), 0);
        assert_eq!(call(PROG_DETACH, &[sub as u32, 0, 8, 0]), -(ENOENT as i64));
        close(original);
        close(program);
        close(allow);
        close(map);
        close(empty);
        close(sub);
        close(target);
        assert!(dir.join("data/cgroup/child").is_dir());
    }

    #[test]
    fn netbpfload_image_pin_attaches_with_uncached_permission_map() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::netbpfload_image_pin_attaches_with_uncached_permission_map",
        ) {
            return;
        }
        let Some(image) =
            aim_paths::original_image_with("apex/com.android.tethering/etc/bpf/netd_shared/netd.o")
        else {
            return;
        };
        let (_view, dir, target) = setup();
        std::fs::create_dir_all(dir.join("data/bpf/netd_shared")).unwrap();
        vfs::add_mount(
            "/sys/fs/bpf",
            dir.join("data/bpf"),
            vfs::Area::Writable,
            "bpf",
            "bpf",
        )
        .unwrap();
        let sections = image_sections(&image);
        let mut code = sections["cgroupsock/inet_create"].clone();
        // NetBpfLoad::applyRelo resolves the ELF relocation's map symbol,
        // creates its real definition and writes BPF_PSEUDO_MAP_FD + fd.
        let rel = &sections[".relcgroupsock/inet_create"];
        assert_eq!(rel.len(), 16);
        let offset = u64::from_le_bytes(rel[..8].try_into().unwrap()) as usize;
        let info = u64::from_le_bytes(rel[8..].try_into().unwrap());
        assert_eq!(info as u32, 1); // R_BPF_64_64
        let sym = &sections[".symtab"][(info >> 32) as usize * 24..][..24];
        let name = u32::from_le_bytes(sym[..4].try_into().unwrap()) as usize;
        assert!(sections[".strtab"][name..].starts_with(b"uid_permission_map\0"));
        let value = u64::from_le_bytes(sym[8..16].try_into().unwrap()) as usize;
        let def = &sections["maps"][value..];
        // The image's loader passes sizeof(bpf_attr)=152 (also visible at
        // its BPF_PROG_LOAD syscall site), with all unused fields zero.
        let mut attr = [0u32; 38];
        for (word, bytes) in attr[..5].iter_mut().zip(def.chunks_exact(4)) {
            *word = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        assert_eq!(&attr[..5], &[HASH, 4, 1, 4000, 0]);
        for (word, bytes) in attr[7..11]
            .iter_mut()
            .zip(b"uid_permission_\0".chunks_exact(4))
        {
            *word = u32::from_ne_bytes(bytes.try_into().unwrap());
        }
        let map = call(MAP_CREATE, &attr);
        assert!(map >= 0, "BPF_MAP_CREATE: {map}");
        // Do not map/lookup/update it in this process before attachment:
        // the loader and netd have separate in-process mapping caches.
        let map_path = c"/sys/fs/bpf/netd_shared/map_netd_uid_permission_map";
        let ptr = |p: *const u8| [p as u64 as u32, (p as u64 >> 32) as u32];
        attr.fill(0);
        attr[..2].copy_from_slice(&ptr(map_path.as_ptr().cast()));
        attr[2] = map as u32;
        assert_eq!(call(OBJ_PIN, &attr), 0);
        assert_eq!(code[offset], 0x18);
        code[offset + 1] = (code[offset + 1] & 15) | 0x10;
        code[offset + 4..offset + 8].copy_from_slice(&(map as i32).to_ne_bytes());
        let license = &sections["license"];
        let mut log = vec![0u8; 1 << 20];
        attr.fill(0);
        attr[0] = SOCK;
        attr[1] = code.len() as u32 / 8;
        attr[2..4].copy_from_slice(&ptr(code.as_ptr()));
        attr[4..6].copy_from_slice(&ptr(license.as_ptr()));
        attr[6] = 1;
        attr[7] = log.len() as u32;
        attr[8..10].copy_from_slice(&ptr(log.as_mut_ptr()));
        attr[10] = (6 << 24) | (12 << 16); // NetBpfLoad's kernelVersion()
        let name = b"cgroupsock_inet\0";
        for (word, bytes) in attr[12..16].iter_mut().zip(name.chunks_exact(4)) {
            *word = u32::from_ne_bytes(bytes.try_into().unwrap());
        }
        // NetBpfLoad's cgroupsock/ entry leaves expected_attach_type=0.
        assert_eq!(attr[17], 0);
        let program = call(PROG_LOAD, &attr);
        assert!(program >= 0, "NetBpfLoad BPF_PROG_LOAD: {program}");
        let path = c"/sys/fs/bpf/netd_shared/prog_netd_cgroupsock_inet_create";
        attr.fill(0);
        attr[..2].copy_from_slice(&ptr(path.as_ptr().cast()));
        attr[2] = program as u32;
        assert_eq!(call(OBJ_PIN, &attr), 0);
        close(program);
        close(map);
        let get = [path.as_ptr() as u64, 0u64];
        let program = bpf([OBJ_GET, get.as_ptr() as u64, 16, 0, 0, 0]);
        assert!(program >= 0, "netd BPF_OBJ_GET: {program}");
        let held = fdtab::pin_guest(target as i32).unwrap();
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::fstat(held.descriptor().as_raw_fd(), &mut stat) },
            0
        );
        assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFDIR);
        drop(held);
        assert!(
            MAPPED
                .lock()
                .unwrap()
                .as_ref()
                .is_none_or(HashMap::is_empty)
        );
        assert_eq!(attach_at(target, program, false), 0, "netd BPF_PROG_ATTACH");
        close(program);
        // Original BpfHandler uses BPF_F_RDONLY and a full attr union;
        // compact zero-extended attrs used by replacement netd are valid too.
        attr.fill(0);
        attr[..2].copy_from_slice(&ptr(path.as_ptr().cast()));
        attr[3] = 8; // BPF_F_RDONLY
        let program = call(OBJ_GET, &attr);
        assert!(program >= 0, "BpfHandler BPF_OBJ_GET: {program}");
        attr.fill(0);
        attr[..4].copy_from_slice(&[target as u32, program as u32, ATTACH, 0]);
        assert_eq!(call(PROG_ATTACH, &attr), 0, "BpfHandler BPF_PROG_ATTACH");
        close(program);
        // Attachment owns the program/map, and the actual image code sees
        // both an empty map and subsequent policy writes.
        close(socket(2, 2));
        let get = [map_path.as_ptr() as u64, 0u64];
        let map = bpf([OBJ_GET, get.as_ptr() as u64, 16, 0, 0, 0]);
        assert!(map >= 0);
        let uid = cred::current().uid[0] % 100000;
        let kernel = Kernel::of(map as i32).unwrap();
        assert!(kernel.update(&uid.to_ne_bytes(), |v| v[0] = 0));
        assert_eq!(socket(2, 2), -(EPERM as i64));
        assert!(kernel.update(&uid.to_ne_bytes(), |v| v[0] = 4));
        close(socket(10, 1));
        assert_eq!(attach_at(target, 0, true), 0);
        close(map);
        close(target);
    }

    #[test]
    fn loaded_image_permissions_use_real_uid_live_map_and_retained_map_identity() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::loaded_image_permissions_use_real_uid_live_map_and_retained_map_identity",
        ) {
            return;
        }
        let Some(image) =
            aim_paths::original_image_with("apex/com.android.tethering/etc/bpf/netd_shared/netd.o")
        else {
            return;
        };
        let (_view, _dir, target) = setup();
        std::fs::create_dir_all(_dir.join("data/bpf")).unwrap();
        vfs::add_mount(
            "/sys/fs/bpf",
            _dir.join("data/bpf"),
            vfs::Area::Writable,
            "bpf",
            "bpf",
        )
        .unwrap();
        let map = call(MAP_CREATE, &[HASH, 4, 1, 16, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(map >= 0);
        let kernel = Kernel::of(map as i32).unwrap();
        let name = CString::new("/sys/fs/bpf/map-pin").unwrap();
        let pin = [name.as_ptr() as u64, map as u64, 0];
        assert_eq!(bpf([OBJ_PIN, pin.as_ptr() as u64, 24, 0, 0, 0]), 0);
        close(map);
        let get = [name.as_ptr() as u64, 0, 0];
        let map = bpf([OBJ_GET, get.as_ptr() as u64, 24, 0, 0, 0]);
        assert!(map >= 0);
        let mut code = image_program(&image);
        let mut references = 0;
        for i in code.chunks_exact_mut(8) {
            if i[0] == 0x18 {
                i[1] |= 0x10; // Linux loader's BPF_PSEUDO_MAP_FD relocation
                i[4..8].copy_from_slice(&(map as i32).to_ne_bytes());
                references += 1;
            }
        }
        assert_eq!(references, 1);
        let program = load(&code);
        assert!(program >= 0, "load: {program}");
        assert_eq!(attach_at(target, program, false), 0);
        close(program);
        close(map);
        std::fs::remove_file(_dir.join("data/bpf/map-pin")).unwrap();
        // Another map, irrespective of any FD reuse, cannot replace this map.
        let unrelated = call(MAP_CREATE, &[HASH, 4, 1, 16, 0, 0, 0, 0, 0, 0, 0, 0]);
        Kernel::of(unrelated as i32)
            .unwrap()
            .update(&10123u32.to_ne_bytes(), |v| v[0] = 4);
        let mut identity = cred::current();
        for uid in [10123, 110123] {
            identity.uid = [uid, 0, 0, 0]; // real UID differs from effective/fs UID
            cred::init(identity.clone(), None);
            if uid == 10123 {
                close(socket(2, 2));
            } // missing entry defaults to INTERNET
            assert!(kernel.update(&10123u32.to_ne_bytes(), |v| v[0] = 0));
            for permission in [0, 1, 2, 3, 8, 0xff & !4] {
                assert!(kernel.update(&10123u32.to_ne_bytes(), |v| v[0] = permission));
                assert_eq!(socket(2, 2), -(EPERM as i64));
                assert_eq!(socket(10, 1), -(EPERM as i64));
            }
            assert!(kernel.update(&10123u32.to_ne_bytes(), |v| v[0] = 4));
            let existing = socket(2, 2);
            assert!(existing >= 0);
            assert!(kernel.update(&10123u32.to_ne_bytes(), |v| v[0] = 0));
            // Creation policy does not retroactively revoke an open socket.
            let address = [2u8, 0, 0, 0, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
            assert_eq!(
                net::bind([existing as u64, address.as_ptr() as u64, 16, 0, 0, 0]),
                0
            );
            close(existing);
        }
        // The executed program is read-only: no other UID permission appears.
        assert_eq!(kernel.lookup(&0u32.to_ne_bytes()), None);
        assert_eq!(attach_at(target, 0, true), 0);
        close(socket(2, 2));
        close(unrelated);
        close(target);
    }

    fn query_at(target: i64, hook: u32, cnt: u32, flags: u32, ids: *mut u32) -> (i64, u32, u32) {
        let mut attr = [0u32; 38];
        attr[0] = target as u32;
        attr[1] = hook;
        attr[2] = flags;
        let pointer = ids as u64;
        attr[4] = pointer as u32;
        attr[5] = (pointer >> 32) as u32;
        attr[6] = cnt;
        let result = bpf([
            PROG_QUERY,
            attr.as_mut_ptr() as u64,
            std::mem::size_of_val(&attr) as u64,
            0,
            0,
            0,
        ]);
        (result, attr[6], attr[3])
    }

    /// A completed attach is visible to a later query of that cgroup and
    /// hook. An empty cgroup is a count of zero. A bad type is `EINVAL`;
    /// a fd that is not a cgroup is `EBADF`.
    #[test]
    fn a_query_returns_the_program_a_completed_attach_recorded() {
        if fdtab::isolated_kernel_test(
            "sys::bpf::sock_create::tests::a_query_returns_the_program_a_completed_attach_recorded",
        ) {
            return;
        }
        let (_guard, dir, target) = setup();
        let mut ids = [0u32; 4];
        let (empty, cnt, _) = query_at(target, ATTACH, 4, 0, ids.as_mut_ptr());
        assert_eq!(empty, 0);
        assert_eq!(cnt, 0);
        assert_eq!(ids, [0; 4]);

        // An unimplemented attach type is an error, so a later query is
        // empty because nothing was attached.
        assert_eq!(call(PROG_ATTACH, &[target as u32, 0, 99, 0]), -(EINVAL as i64));
        assert_eq!(call(PROG_ATTACH, &[target as u32, 0, 16, 0]), -(EOPNOTSUPP as i64));
        ids = [9; 4];
        let (unrecorded, cnt, _) = query_at(target, 0, 4, 0, ids.as_mut_ptr());
        assert_eq!(unrecorded, 0);
        assert_eq!(cnt, 0);
        assert_eq!(ids, [9; 4]);
        let wrong = load_hook(&constant(1), SOCK, 0);
        assert!(wrong >= 0);
        assert_eq!(call(PROG_ATTACH, &[target as u32, wrong as u32, 0, 0]), -(EINVAL as i64));
        let (rejected, cnt, _) = query_at(target, 0, 4, 0, ids.as_mut_ptr());
        assert_eq!(rejected, 0);
        assert_eq!(cnt, 0);
        close(wrong);

        for (hook, ty) in [
            (0u32, 8u32),
            (1, 8),
            (ATTACH, SOCK),
            (8, 18),
            (9, 18),
            (3, 13),
            (10, 18),
            (34, SOCK),
            (30, 18),
            (49, 18),
        ] {
            let program = load_hook(&constant(1), ty, hook);
            assert!(program >= 0, "load {hook}: {program}");
            let id = read_header(fdtab::pin_guest(program as i32).unwrap().descriptor().as_raw_fd())
                .unwrap()
                .0
                .id;
            assert_ne!(id, 0);
            assert_eq!(
                call(PROG_ATTACH, &[target as u32, program as u32, hook, 0]),
                0
            );
            ids = [0; 4];
            let (ok, cnt, flags) = query_at(target, hook, 4, 0, ids.as_mut_ptr());
            assert_eq!(ok, 0, "query {hook}");
            assert_eq!(cnt, 1);
            assert_eq!(flags, 0);
            assert_eq!(ids[0], id);
            let (count_only, cnt, _) = query_at(target, hook, 0, 0, std::ptr::null_mut());
            assert_eq!(count_only, 0);
            assert_eq!(cnt, 1);
            assert_eq!(
                call(PROG_DETACH, &[target as u32, program as u32, hook, 0]),
                0
            );
            let (gone, cnt, _) = query_at(target, hook, 4, 0, ids.as_mut_ptr());
            assert_eq!(gone, 0);
            assert_eq!(cnt, 0);
            close(program);
        }

        // An instruction the interpreter rejects still records on a hook
        // that is not executed. Socket-create keeps rejecting it.
        let unsupported = [0x04u8, 0, 0, 0, 0, 0, 0, 0];
        let blocked = load_hook(&unsupported, SOCK, ATTACH);
        assert!(blocked >= 0, "load unsupported create: {blocked}");
        assert_eq!(
            call(PROG_ATTACH, &[target as u32, blocked as u32, ATTACH, 0]),
            -(EOPNOTSUPP as i64)
        );
        let (blocked_query, cnt, _) = query_at(target, ATTACH, 4, 0, ids.as_mut_ptr());
        assert_eq!(blocked_query, 0);
        assert_eq!(cnt, 0);
        close(blocked);
        let release = load_hook(&unsupported, SOCK, 34);
        assert!(release >= 0, "load unsupported release: {release}");
        let release_id =
            read_header(fdtab::pin_guest(release as i32).unwrap().descriptor().as_raw_fd())
                .unwrap()
                .0
                .id;
        assert_eq!(call(PROG_ATTACH, &[target as u32, release as u32, 34, 0]), 0);
        ids = [0; 4];
        let (recorded, cnt, _) = query_at(target, 34, 4, 0, ids.as_mut_ptr());
        assert_eq!(recorded, 0);
        assert_eq!(cnt, 1);
        assert_eq!(ids[0], release_id);
        assert_eq!(call(PROG_DETACH, &[target as u32, release as u32, 34, 0]), 0);
        close(release);

        let program = load(&constant(1));
        assert!(program >= 0);
        let id = read_header(fdtab::pin_guest(program as i32).unwrap().descriptor().as_raw_fd())
            .unwrap()
            .0
            .id;
        assert_eq!(
            call(PROG_ATTACH, &[target as u32, program as u32, ATTACH, 0]),
            0
        );
        std::fs::create_dir(dir.join("data/cgroup/sub")).unwrap();
        let sub = fs::openat([
            (-100i64) as u64,
            c"/sys/fs/cgroup/sub".as_ptr() as u64,
            0o200000 | 0o2000000,
            0,
            0,
            0,
        ]);
        assert!(sub >= 0, "open child cgroup: {sub}");
        ids = [0; 4];
        let (direct, cnt, _) = query_at(sub, ATTACH, 4, 0, ids.as_mut_ptr());
        assert_eq!(direct, 0);
        assert_eq!(cnt, 0);
        let (effective, cnt, _) = query_at(sub, ATTACH, 4, 1, ids.as_mut_ptr());
        assert_eq!(effective, 0);
        assert_eq!(cnt, 1);
        assert_eq!(ids[0], id);
        let mut flagged = [0u32; 38];
        flagged[0] = sub as u32;
        flagged[1] = ATTACH;
        flagged[2] = 1;
        flagged[8] = 1;
        assert_eq!(
            bpf([
                PROG_QUERY,
                flagged.as_mut_ptr() as u64,
                std::mem::size_of_val(&flagged) as u64,
                0,
                0,
                0,
            ]),
            -(EINVAL as i64)
        );

        let (bad_type, _, _) = query_at(target, 99, 1, 0, ids.as_mut_ptr());
        assert_eq!(bad_type, -(EINVAL as i64));
        let (bad_flags, _, _) = query_at(target, ATTACH, 1, 2, ids.as_mut_ptr());
        assert_eq!(bad_flags, -(EINVAL as i64));
        let mut short = [target as u32, ATTACH, 0, 0];
        assert_eq!(
            bpf([
                PROG_QUERY,
                short.as_mut_ptr() as u64,
                16,
                0,
                0,
                0,
            ]),
            -(EINVAL as i64)
        );
        let (bad_fd, _, _) = query_at(program, ATTACH, 1, 0, ids.as_mut_ptr());
        assert_eq!(bad_fd, -(EBADF as i64));
        // One recorded program cannot overflow a one-id buffer. Two ids
        // still follow `__cgroup_bpf_query`: the real count is published
        // by the caller, and a short buffer is ENOSPC after the ids that fit.
        let found = [11u32, 22];
        let mut stored = [0u32; 2];
        let error = copy_prog_ids(&found, 1, stored.as_mut_ptr() as u64, 0, 0).unwrap_err();
        assert_eq!(error, errno::ENOSPC);
        assert_eq!(stored[0], 11);
        assert_eq!(stored[1], 0);
        close(program);
        close(sub);
        close(target);
    }
}
