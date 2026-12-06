//! IPv4 and IPv6 xtables (`net/ipv4/netfilter/ip_tables.c`,
//! `net/ipv6/netfilter/ip6_tables.c`).
//!
//! `socket(AF_INET or AF_INET6, SOCK_RAW, IPPROTO_RAW)` is the control
//! socket. Its table state is recorded here and is what a later get
//! returns. A built-in table is created, with the kernel's initial policy
//! entries, the first time it is named. Nothing else is seeded: a name
//! the kernel does not register is ENOENT, and a replace stores the
//! entries the guest sent. The host does not see this socket, and packet
//! filtering is not claimed. The source-chain loop walk is not repeated;
//! a blob is recorded when its offsets, hooks, underflow verdicts and
//! terminating ERROR entry are the ones `translate_table` checks first.

use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;

use super::netif;
use crate::errno::{self, Errno, EAGAIN, EFAULT, EINVAL, ENOENT, ENOMEM, EPERM};

const ENOPROTOOPT: Errno = 92;
const EPROTONOSUPPORT: Errno = 93;
/// `CAP_NET_ADMIN`.
const CAP_NET_ADMIN: u32 = 12;

pub(super) const MAX_BYTES: usize = 8 * 1024 * 1024 + 256;

const INFO: usize = 84;
const GET_ENTRIES: usize = 40;
const REPLACE: usize = 96;
const COUNTERS: usize = 40;
const REVISION: usize = 30;

const NF_DROP: i32 = 0;
const NF_ACCEPT: i32 = 1;

struct Layout {
    header: usize,
    ip_len: usize,
    flags_at: usize,
    inv_at: usize,
    target_off_at: usize,
    next_off_at: usize,
    counters_at: usize,
}

const V4: Layout = Layout {
    header: 112,
    ip_len: 84,
    flags_at: 82,
    inv_at: 83,
    target_off_at: 88,
    next_off_at: 90,
    counters_at: 96,
};
const V6: Layout = Layout {
    header: 168,
    ip_len: 136,
    flags_at: 131,
    inv_at: 132,
    target_off_at: 140,
    next_off_at: 142,
    counters_at: 152,
};

fn layout(family: u8) -> &'static Layout {
    if family == 10 {
        &V6
    } else {
        &V4
    }
}

/// `filter`, `nat`, `mangle`, `raw` and `security`, the tables the IPv4
/// and IPv6 netfilter modules register. The mask is `valid_hooks`.
fn builtin(name: &str) -> Option<u32> {
    Some(match name {
        "filter" | "security" => (1 << 1) | (1 << 2) | (1 << 3),
        "nat" => (1 << 0) | (1 << 3) | (1 << 4),
        "mangle" => (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4),
        "raw" => (1 << 0) | (1 << 3),
        _ => return None,
    })
}

fn c_name(name: &[u8; 32]) -> Option<&str> {
    let end = name.iter().position(|b| *b == 0).unwrap_or(32);
    let head = &name[..end];
    if head.is_empty() || !head.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    std::str::from_utf8(head).ok()
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

#[derive(Clone)]
struct Table {
    family: u8,
    name: [u8; 32],
    valid_hooks: u32,
    num_entries: u32,
    size: u32,
    hook_entry: [u32; 5],
    underflow: [u32; 5],
    entries: Vec<u8>,
}

impl Table {
    fn initial(family: u8, name: [u8; 32], hooks: u32) -> Self {
        let l = layout(family);
        let mut entries = Vec::new();
        let mut hook_entry = [0u32; 5];
        let mut underflow = [0u32; 5];
        let mut num_entries = 0u32;
        for hook in 0..5 {
            if hooks & (1 << hook) == 0 {
                continue;
            }
            let at = entries.len() as u32;
            hook_entry[hook] = at;
            underflow[hook] = at;
            entries.extend(policy_entry(l));
            num_entries += 1;
        }
        entries.extend(error_entry(l));
        num_entries += 1;
        Self {
            family,
            name,
            valid_hooks: hooks,
            num_entries,
            size: entries.len() as u32,
            hook_entry,
            underflow,
            entries,
        }
    }

    fn counters(&self) -> Vec<u8> {
        let l = layout(self.family);
        let mut out = Vec::with_capacity(self.num_entries as usize * 16);
        let mut off = 0;
        while off < self.entries.len() {
            let at = off + l.counters_at;
            out.extend_from_slice(&self.entries[at..at + 16]);
            off += u16_at(&self.entries, off + l.next_off_at) as usize;
        }
        out
    }

    fn add_counters(&mut self, extra: &[u8]) {
        let l = layout(self.family);
        let mut off = 0;
        let mut index = 0;
        while off < self.entries.len() {
            let at = off + l.counters_at;
            for half in 0..2 {
                let was = u64::from_le_bytes(
                    self.entries[at + half * 8..at + half * 8 + 8]
                        .try_into()
                        .unwrap(),
                );
                let add = u64::from_le_bytes(
                    extra[index * 16 + half * 8..index * 16 + half * 8 + 8]
                        .try_into()
                        .unwrap(),
                );
                self.entries[at + half * 8..at + half * 8 + 8]
                    .copy_from_slice(&was.wrapping_add(add).to_le_bytes());
            }
            index += 1;
            off += u16_at(&self.entries, off + l.next_off_at) as usize;
        }
    }
}

fn policy_entry(l: &Layout) -> Vec<u8> {
    let next = l.header + 40;
    let mut e = vec![0u8; next];
    e[l.target_off_at..l.target_off_at + 2].copy_from_slice(&(l.header as u16).to_le_bytes());
    e[l.next_off_at..l.next_off_at + 2].copy_from_slice(&(next as u16).to_le_bytes());
    e[l.header..l.header + 2].copy_from_slice(&40u16.to_le_bytes());
    // `-NF_ACCEPT`: the unconditional policy.
    e[l.header + 32..l.header + 36].copy_from_slice(&(-NF_ACCEPT).to_le_bytes());
    e
}

fn error_entry(l: &Layout) -> Vec<u8> {
    let next = l.header + 64;
    let mut e = vec![0u8; next];
    e[l.target_off_at..l.target_off_at + 2].copy_from_slice(&(l.header as u16).to_le_bytes());
    e[l.next_off_at..l.next_off_at + 2].copy_from_slice(&(next as u16).to_le_bytes());
    e[l.header..l.header + 2].copy_from_slice(&64u16.to_le_bytes());
    e[l.header + 2..l.header + 7].copy_from_slice(b"ERROR");
    e[l.header + 32..l.header + 37].copy_from_slice(b"ERROR");
    e
}

fn check_entries(
    family: u8,
    valid_hooks: u32,
    num_entries: u32,
    hook_entry: &[u32; 5],
    underflow: &[u32; 5],
    entries: &[u8],
) -> Result<(), Errno> {
    let l = layout(family);
    if entries.len() > MAX_BYTES || num_entries as usize > MAX_BYTES / 16 {
        return Err(ENOMEM);
    }
    let mut off = 0;
    let mut starts = Vec::new();
    while off < entries.len() {
        if off % 8 != 0 || off + l.header > entries.len() {
            return Err(EINVAL);
        }
        if entries[off + l.flags_at] & !0x03 != 0 || entries[off + l.inv_at] & !0x7f != 0 {
            return Err(EINVAL);
        }
        let target_off = u16_at(entries, off + l.target_off_at) as usize;
        let next = u16_at(entries, off + l.next_off_at) as usize;
        if next < l.header + 32 || next % 8 != 0 || off + next > entries.len() {
            return Err(EINVAL);
        }
        if target_off < l.header || target_off + 32 > next {
            return Err(EINVAL);
        }
        let target_size = u16_at(entries, off + target_off) as usize;
        if target_size < 32 || target_size % 8 != 0 || target_off + target_size > next {
            return Err(EINVAL);
        }
        starts.push(off as u32);
        off += next;
    }
    if off != entries.len() || starts.len() != num_entries as usize || starts.is_empty() {
        return Err(EINVAL);
    }
    let last = *starts.last().unwrap() as usize;
    let last_target = u16_at(entries, last + l.target_off_at) as usize;
    if &entries[last + last_target + 2..last + last_target + 8] != b"ERROR\0" {
        return Err(EINVAL);
    }
    for hook in 0..5 {
        if valid_hooks & (1 << hook) == 0 {
            continue;
        }
        if !starts.contains(&hook_entry[hook]) || !starts.contains(&underflow[hook]) {
            return Err(EINVAL);
        }
        let at = underflow[hook] as usize;
        if entries[at..at + l.ip_len].iter().any(|b| *b != 0) {
            return Err(EINVAL);
        }
        let target = u16_at(entries, at + l.target_off_at) as usize;
        if entries[at + target + 2..at + target + 31]
            .iter()
            .any(|b| *b != 0)
        {
            return Err(EINVAL);
        }
        let verdict = i32::from_le_bytes(
            entries[at + target + 32..at + target + 36]
                .try_into()
                .unwrap(),
        );
        let mapped = -verdict - 1;
        if mapped != NF_DROP && mapped != NF_ACCEPT {
            return Err(EINVAL);
        }
    }
    Ok(())
}

struct Ext {
    name: &'static str,
    revs: &'static [u8],
    target: bool,
    /// Bit 0: AF_INET. Bit 1: AF_INET6.
    fam: u8,
}

const EXTS: &[Ext] = &[
    Ext {
        name: "tcp",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "udp",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "udplite",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "icmp",
        revs: &[0],
        target: false,
        fam: 1,
    },
    Ext {
        name: "icmp6",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "esp",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "ah",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "sctp",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "dccp",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "mh",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "frag",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "rt",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "hbh",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "dst",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "hl",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "ipv6header",
        revs: &[0],
        target: false,
        fam: 2,
    },
    Ext {
        name: "mark",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "connmark",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "owner",
        revs: &[0, 1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "multiport",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "state",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "conntrack",
        revs: &[1, 3],
        target: false,
        fam: 3,
    },
    Ext {
        name: "limit",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "comment",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "pkttype",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "length",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "statistic",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "socket",
        revs: &[0, 1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "bpf",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "quota",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "quota2",
        revs: &[0, 3],
        target: false,
        fam: 3,
    },
    Ext {
        name: "nfacct",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "policy",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "helper",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "addrtype",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "iprange",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "recent",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "hashlimit",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "tos",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "ecn",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "dscp",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "realm",
        revs: &[0],
        target: false,
        fam: 1,
    },
    Ext {
        name: "cpu",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "cgroup",
        revs: &[0, 1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "devgroup",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "time",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "string",
        revs: &[1],
        target: false,
        fam: 3,
    },
    Ext {
        name: "u32",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "physdev",
        revs: &[0],
        target: false,
        fam: 3,
    },
    Ext {
        name: "REJECT",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "MARK",
        revs: &[0, 1, 2],
        target: true,
        fam: 3,
    },
    Ext {
        name: "CONNMARK",
        revs: &[0, 1, 2],
        target: true,
        fam: 3,
    },
    Ext {
        name: "TRACE",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "LOG",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "TCPMSS",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "CLASSIFY",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "NFLOG",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "NFQUEUE",
        revs: &[0, 1, 2, 3],
        target: true,
        fam: 3,
    },
    Ext {
        name: "IDLETIMER",
        revs: &[0, 1],
        target: true,
        fam: 3,
    },
    Ext {
        name: "TPROXY",
        revs: &[0, 1],
        target: true,
        fam: 3,
    },
    Ext {
        name: "MASQUERADE",
        revs: &[0, 1],
        target: true,
        fam: 3,
    },
    Ext {
        name: "SNAT",
        revs: &[0, 1, 2],
        target: true,
        fam: 3,
    },
    Ext {
        name: "DNAT",
        revs: &[0, 1, 2],
        target: true,
        fam: 3,
    },
    Ext {
        name: "REDIRECT",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "NETMAP",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "CHECKSUM",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "CT",
        revs: &[0, 1, 2],
        target: true,
        fam: 3,
    },
    Ext {
        name: "HMARK",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "SET",
        revs: &[0, 1, 2, 3],
        target: true,
        fam: 3,
    },
    Ext {
        name: "AUDIT",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "SYNPROXY",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "DSCP",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "ECN",
        revs: &[0],
        target: true,
        fam: 3,
    },
    Ext {
        name: "HL",
        revs: &[0],
        target: true,
        fam: 2,
    },
    Ext {
        name: "TTL",
        revs: &[0],
        target: true,
        fam: 1,
    },
    Ext {
        name: "TOS",
        revs: &[1],
        target: true,
        fam: 3,
    },
];

fn revision_of(family: u8, target: bool, name: &str, want: u8) -> Result<u8, Errno> {
    let bit = if family == 10 { 2 } else { 1 };
    let Some(ext) = EXTS
        .iter()
        .find(|e| e.target == target && e.name == name && e.fam & bit != 0)
    else {
        return Err(ENOENT);
    };
    ext.revs
        .iter()
        .copied()
        .filter(|r| *r <= want)
        .max()
        .ok_or(EPROTONOSUPPORT)
}

struct Tables {
    list: Vec<Table>,
}

impl Tables {
    fn find(&self, family: u8, name: &[u8; 32]) -> Option<&Table> {
        self.list
            .iter()
            .find(|t| t.family == family && t.name == *name)
    }
    fn ensure(&mut self, family: u8, name: &[u8; 32]) -> Result<&Table, Errno> {
        if self.find(family, name).is_some() {
            return Ok(self.find(family, name).unwrap());
        }
        let hooks = builtin(c_name(name).unwrap_or("")).ok_or(ENOENT)?;
        self.list.push(Table::initial(family, *name, hooks));
        Ok(self.list.last().unwrap())
    }
    fn insert(&mut self, table: Table) {
        if let Some(slot) = self
            .list
            .iter_mut()
            .find(|t| t.family == table.family && t.name == table.name)
        {
            *slot = table;
        } else {
            self.list.push(table);
        }
    }
}

fn parse(bytes: &[u8]) -> Result<Tables, Errno> {
    if bytes.is_empty() {
        return Ok(Tables { list: Vec::new() });
    }
    if !bytes.starts_with(b"XT1") {
        return Err(EINVAL);
    }
    let mut i = 3;
    let mut list = Vec::new();
    while i < bytes.len() {
        if i + 1 + 32 + 52 > bytes.len() {
            return Err(EINVAL);
        }
        let family = bytes[i];
        i += 1;
        let mut name = [0u8; 32];
        name.copy_from_slice(&bytes[i..i + 32]);
        i += 32;
        let valid_hooks = u32_at(bytes, i);
        let num_entries = u32_at(bytes, i + 4);
        let size = u32_at(bytes, i + 8);
        i += 12;
        let mut hook_entry = [0u32; 5];
        let mut underflow = [0u32; 5];
        for hook in 0..5 {
            hook_entry[hook] = u32_at(bytes, i + hook * 4);
            underflow[hook] = u32_at(bytes, i + 20 + hook * 4);
        }
        i += 40;
        if size as usize > MAX_BYTES || i + size as usize > bytes.len() {
            return Err(EINVAL);
        }
        let entries = bytes[i..i + size as usize].to_vec();
        i += size as usize;
        list.push(Table {
            family,
            name,
            valid_hooks,
            num_entries,
            size,
            hook_entry,
            underflow,
            entries,
        });
    }
    Ok(Tables { list })
}

fn render(tables: &Tables) -> Vec<u8> {
    let mut out = b"XT1".to_vec();
    for t in &tables.list {
        out.push(t.family);
        out.extend_from_slice(&t.name);
        out.extend_from_slice(&t.valid_hooks.to_le_bytes());
        out.extend_from_slice(&t.num_entries.to_le_bytes());
        out.extend_from_slice(&t.size.to_le_bytes());
        for hook in t.hook_entry {
            out.extend_from_slice(&hook.to_le_bytes());
        }
        for hook in t.underflow {
            out.extend_from_slice(&hook.to_le_bytes());
        }
        out.extend_from_slice(&t.entries);
    }
    out
}

fn access(f: impl FnOnce(&mut Tables) -> Result<(), Errno>) -> Result<(), Errno> {
    let path = netif::kernel_dir("net").join("xtables");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(io)?;
    // SAFETY: locking our open file; released when it closes.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(errno::last());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io)?;
    let mut tables = parse(&bytes)?;
    f(&mut tables)?;
    let new = render(&tables);
    if new != bytes {
        file.set_len(0).map_err(io)?;
        file.rewind().map_err(io)?;
        file.write_all(&new).map_err(io)?;
    }
    Ok(())
}

fn io(error: std::io::Error) -> Errno {
    errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
}

fn family_byte(domain: u16) -> u8 {
    if domain == 10 {
        10
    } else {
        2
    }
}

pub(super) fn gets(domain: u16, level: u64, opt: u64) -> bool {
    match (domain, level) {
        (2, 0) => matches!(opt, 64 | 65 | 66 | 67),
        (10, 41) => matches!(opt, 64 | 65 | 68 | 69),
        _ => false,
    }
}

pub(super) fn sets(domain: u16, level: u64, opt: u64) -> bool {
    match (domain, level) {
        (2, 0) | (10, 41) => matches!(opt, 64 | 65),
        _ => false,
    }
}

pub(super) fn get(domain: u16, opt: u64, buf: &mut [u8]) -> Result<(), Errno> {
    let family = family_byte(domain);
    match (domain, opt) {
        (2 | 10, 64) => get_info(family, buf),
        (2 | 10, 65) => get_entries(family, buf),
        (2, 66) | (10, 68) => revision(family, false, buf),
        (2, 67) | (10, 69) => revision(family, true, buf),
        _ => Err(ENOPROTOOPT),
    }
}

pub(super) fn set(domain: u16, opt: u64, buf: &[u8]) -> Result<(), Errno> {
    if !super::cred::capable(CAP_NET_ADMIN) {
        return Err(EPERM);
    }
    let family = family_byte(domain);
    match opt {
        64 => {
            if buf.len() < REPLACE {
                return Err(EINVAL);
            }
            let ptr = u64::from_le_bytes(buf[88..96].try_into().unwrap());
            replace(family, buf, |old| super::user_memory::write_exact(ptr, old))
        }
        65 => add_counters(family, buf),
        _ => Err(ENOPROTOOPT),
    }
}

fn get_info(family: u8, buf: &mut [u8]) -> Result<(), Errno> {
    if buf.len() != INFO {
        return Err(EINVAL);
    }
    let mut name = [0u8; 32];
    name.copy_from_slice(&buf[..32]);
    let mut info = [0u8; INFO];
    access(|tables| {
        let table = tables.ensure(family, &name)?.clone();
        info[..32].copy_from_slice(&name);
        info[32..36].copy_from_slice(&table.valid_hooks.to_le_bytes());
        for hook in 0..5 {
            info[36 + hook * 4..40 + hook * 4]
                .copy_from_slice(&table.hook_entry[hook].to_le_bytes());
            info[56 + hook * 4..60 + hook * 4]
                .copy_from_slice(&table.underflow[hook].to_le_bytes());
        }
        info[76..80].copy_from_slice(&table.num_entries.to_le_bytes());
        info[80..84].copy_from_slice(&table.size.to_le_bytes());
        Ok(())
    })?;
    buf.copy_from_slice(&info);
    Ok(())
}

fn get_entries(family: u8, buf: &mut [u8]) -> Result<(), Errno> {
    if buf.len() < GET_ENTRIES {
        return Err(EINVAL);
    }
    let size = u32_at(buf, 32) as usize;
    if buf.len() != GET_ENTRIES + size {
        return Err(EINVAL);
    }
    let mut name = [0u8; 32];
    name.copy_from_slice(&buf[..32]);
    let mut entries = Vec::new();
    access(|tables| {
        let table = tables.ensure(family, &name)?;
        if table.size as usize != size {
            return Err(EAGAIN);
        }
        entries = table.entries.clone();
        Ok(())
    })?;
    buf[GET_ENTRIES..].copy_from_slice(&entries);
    Ok(())
}

fn replace(
    family: u8,
    buf: &[u8],
    write_old: impl FnOnce(&[u8]) -> Result<(), Errno>,
) -> Result<(), Errno> {
    if buf.len() < REPLACE {
        return Err(EINVAL);
    }
    let num_counters = u32_at(buf, 84);
    if num_counters == 0 {
        return Err(EINVAL);
    }
    let ptr = u64::from_le_bytes(buf[88..96].try_into().unwrap());
    if ptr == 0 {
        return Err(EFAULT);
    }
    let mut name = [0u8; 32];
    name.copy_from_slice(&buf[..32]);
    let valid_hooks = u32_at(buf, 32);
    let num_entries = u32_at(buf, 36);
    let size = u32_at(buf, 40);
    if size as usize > MAX_BYTES || buf.len() < REPLACE + size as usize {
        return Err(if size as usize > MAX_BYTES {
            ENOMEM
        } else {
            EINVAL
        });
    }
    let hooks = builtin(c_name(&name).unwrap_or("")).ok_or(ENOENT)?;
    if valid_hooks != hooks {
        return Err(EINVAL);
    }
    let mut hook_entry = [0u32; 5];
    let mut underflow = [0u32; 5];
    for hook in 0..5 {
        hook_entry[hook] = u32_at(buf, 44 + hook * 4);
        underflow[hook] = u32_at(buf, 64 + hook * 4);
    }
    let entries = buf[REPLACE..REPLACE + size as usize].to_vec();
    check_entries(
        family,
        valid_hooks,
        num_entries,
        &hook_entry,
        &underflow,
        &entries,
    )?;
    let new = Table {
        family,
        name,
        valid_hooks,
        num_entries,
        size,
        hook_entry,
        underflow,
        entries,
    };
    access(|tables| {
        let old = tables.ensure(family, &name)?.clone();
        if num_counters != old.num_entries {
            return Err(EINVAL);
        }
        write_old(&old.counters())?;
        tables.insert(new.clone());
        Ok(())
    })
}

fn add_counters(family: u8, buf: &[u8]) -> Result<(), Errno> {
    if buf.len() < COUNTERS {
        return Err(EINVAL);
    }
    let num = u32_at(buf, 32) as usize;
    if num == 0 || buf.len() < COUNTERS + num * 16 {
        return Err(EINVAL);
    }
    let mut name = [0u8; 32];
    name.copy_from_slice(&buf[..32]);
    if builtin(c_name(&name).unwrap_or("")).is_none() {
        return Err(ENOENT);
    }
    let extra = buf[COUNTERS..COUNTERS + num * 16].to_vec();
    access(|tables| {
        let old = tables.ensure(family, &name)?;
        if num != old.num_entries as usize {
            return Err(EINVAL);
        }
        let mut updated = old.clone();
        updated.add_counters(&extra);
        tables.insert(updated);
        Ok(())
    })
}

fn revision(family: u8, target: bool, buf: &mut [u8]) -> Result<(), Errno> {
    if buf.len() != REVISION {
        return Err(EINVAL);
    }
    let end = buf[..29].iter().position(|b| *b == 0).unwrap_or(29);
    let name = std::str::from_utf8(&buf[..end]).map_err(|_| EINVAL)?;
    if name.is_empty() {
        return Err(ENOENT);
    }
    buf[29] = revision_of(family, target, name, buf[29])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recorded_replace_is_what_a_later_get_returns() {
        if super::super::fdtab::isolated_kernel_test(
            "sys::xtables::tests::a_recorded_replace_is_what_a_later_get_returns",
        ) {
            return;
        }
        let (_view, _) = crate::vfs::test_view();
        access(|t| {
            t.list.clear();
            Ok(())
        })
        .unwrap();

        let mut info = [0u8; INFO];
        info[..6].copy_from_slice(b"filter");
        get_info(2, &mut info).unwrap();
        assert_eq!(u32_at(&info, 32), 0x0e);
        assert_eq!(u32_at(&info, 36 + 4), 0);
        assert_eq!(u32_at(&info, 36 + 8), 152);
        assert_eq!(u32_at(&info, 36 + 12), 304);
        let num = u32_at(&info, 76);
        let size = u32_at(&info, 80);
        assert_eq!((num, size), (4, 632));

        let mut got = vec![0u8; GET_ENTRIES + size as usize];
        got[..6].copy_from_slice(b"filter");
        got[32..36].copy_from_slice(&size.to_le_bytes());
        get_entries(2, &mut got).unwrap();
        assert_eq!(
            &got[GET_ENTRIES + 144..GET_ENTRIES + 148],
            &(-1i32).to_le_bytes()
        );
        assert_eq!(
            &got[got.len() - 176 + 112 + 2..got.len() - 176 + 112 + 7],
            b"ERROR"
        );
        let mut again = got.clone();
        again[GET_ENTRIES..].fill(0xff);
        get_entries(2, &mut again).unwrap();
        assert_eq!(got, again);

        let stored = render(
            &parse(&std::fs::read(netif::kernel_dir("net").join("xtables")).unwrap()).unwrap(),
        );
        assert!(stored.windows(6).any(|w| w == b"filter"));
        assert!(!stored.windows(4).any(|w| w == b"nat\0"));

        let mut v6 = [0u8; INFO];
        v6[..6].copy_from_slice(b"filter");
        get_info(10, &mut v6).unwrap();
        assert_eq!(u32_at(&v6, 80), 856);
        assert_eq!(u32_at(&v6, 36 + 8), 208);

        let mut old = vec![0u8; num as usize * 16];
        let mut repl = vec![0u8; REPLACE + size as usize];
        repl[..32].copy_from_slice(&info[..32]);
        repl[32..36].copy_from_slice(&0x0eu32.to_le_bytes());
        repl[36..40].copy_from_slice(&num.to_le_bytes());
        repl[40..44].copy_from_slice(&size.to_le_bytes());
        repl[44..64].copy_from_slice(&info[36..56]);
        repl[64..84].copy_from_slice(&info[56..76]);
        repl[84..88].copy_from_slice(&num.to_le_bytes());
        repl[88..96].copy_from_slice(&1u64.to_le_bytes());
        repl[REPLACE..].copy_from_slice(&got[GET_ENTRIES..]);
        replace(2, &repl, |bytes| {
            old.copy_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        assert!(old.iter().all(|b| *b == 0));

        let mut add = vec![0u8; COUNTERS + num as usize * 16];
        add[..6].copy_from_slice(b"filter");
        add[32..36].copy_from_slice(&num.to_le_bytes());
        add[COUNTERS..COUNTERS + 8].copy_from_slice(&1u64.to_le_bytes());
        add_counters(2, &add).unwrap();
        got[GET_ENTRIES..].fill(0);
        get_entries(2, &mut got).unwrap();
        assert_eq!(
            u64::from_le_bytes(got[GET_ENTRIES + 96..GET_ENTRIES + 104].try_into().unwrap()),
            1
        );

        repl[32..36].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(replace(2, &repl, |_| Ok(())), Err(EINVAL));
        let mut still = got.clone();
        still[GET_ENTRIES..].fill(0);
        get_entries(2, &mut still).unwrap();
        assert_eq!(got, still);

        repl[32..36].copy_from_slice(&0x0eu32.to_le_bytes());
        repl[84..88].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(replace(2, &repl, |_| Ok(())), Err(EINVAL));
        get_entries(2, &mut still).unwrap();
        assert_eq!(got, still);

        let mut missing = [0u8; INFO];
        missing[..4].copy_from_slice(b"nope");
        assert_eq!(get_info(2, &mut missing), Err(ENOENT));
        let mut short = vec![0u8; GET_ENTRIES + 8];
        short[..6].copy_from_slice(b"filter");
        short[32..36].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(get_entries(2, &mut short), Err(EAGAIN));

        let mut rev = [0u8; REVISION];
        rev[..3].copy_from_slice(b"tcp");
        revision(2, false, &mut rev).unwrap();
        assert_eq!(rev[29], 0);
        rev[..4].copy_from_slice(b"mark");
        rev[29] = 0;
        assert_eq!(revision(2, false, &mut rev), Err(EPROTONOSUPPORT));
        rev[29] = 5;
        revision(2, false, &mut rev).unwrap();
        assert_eq!(rev[29], 1);
        rev[..7].copy_from_slice(b"missing");
        rev[29] = 0;
        assert_eq!(revision(2, false, &mut rev), Err(ENOENT));
        let mut icmp6 = [0u8; REVISION];
        icmp6[..5].copy_from_slice(b"icmp6");
        assert_eq!(revision(2, false, &mut icmp6), Err(ENOENT));
        revision(10, false, &mut icmp6).unwrap();
        assert_eq!(icmp6[29], 0);

        assert!(!gets(2, 0, 80));
        assert!(!sets(2, 0, 66));
        assert!(!gets(10, 41, 66));

        let fd = super::super::net::socket([2, 3 | 0x80000, 255, 0, 0, 0]);
        assert!(fd >= 0, "{fd}");
        let fd6 = super::super::net::socket([10, 3 | 0x80000, 255, 0, 0, 0]);
        assert!(fd6 >= 0, "{fd6}");
    }
}
