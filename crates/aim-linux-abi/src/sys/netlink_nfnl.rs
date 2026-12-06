//! NETLINK_NETFILTER and NETLINK_NFLOG (`net/netfilter/nfnetlink.c`,
//! `nfnetlink_log.c`). The ulog subsystem records what a completed config
//! command stored. A later `NFULNL_MSG_CONFIG` dump returns that record.
//! A request without `NLM_F_ACK` gets no ack. An ack follows only a
//! command that was recorded, or the error of one that was not.
//! `NFULNL_MSG_PACKET` and any other ulog type are `EOPNOTSUPP`. A
//! subsystem this kernel does not register is `EINVAL`.

use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;

use super::netlink::{self, NLM_F_DUMP, NLM_F_MULTI, NLMSG_DONE};
use crate::errno::{self, EBUSY, EINVAL, ENODEV, EOPNOTSUPP, EPERM, Errno};

const CAP_NET_ADMIN: u32 = 12;
/// `(NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG`.
const CONFIG: u16 = (4 << 8) | 1;

const CMD_NONE: u8 = 0;
const CMD_BIND: u8 = 1;
const CMD_UNBIND: u8 = 2;
const CMD_PF_BIND: u8 = 3;
const CMD_PF_UNBIND: u8 = 4;

const ATTR_CMD: u16 = 1;
const ATTR_MODE: u16 = 2;
const ATTR_NLBUFSIZ: u16 = 3;
const ATTR_TIMEOUT: u16 = 4;
const ATTR_QTHRESH: u16 = 5;
const ATTR_FLAGS: u16 = 6;

const COPY_NONE: u8 = 0;
const COPY_META: u8 = 1;
const COPY_PACKET: u8 = 2;
const COPY_RANGE_MAX: u32 = 0xffff - 4;
const NLBUFSIZ_DEFAULT: u32 = 8192;
const TIMEOUT_DEFAULT: u32 = 100;
const QTHRESH_DEFAULT: u32 = 100;
const CFG_F_CONNTRACK: u16 = 0x4;
/// `NFPROTO_NUMPROTO`.
const NFPROTO_NUMPROTO: u8 = 13;

struct Inst {
    group: u16,
    portid: u32,
    mode: u8,
    range: u32,
    timeout: u32,
    qthresh: u32,
    nlbufsiz: u32,
    flags: u16,
}

struct Ulog {
    pf: Vec<u8>,
    inst: Vec<Inst>,
}

/// One nfnetlink request. Replies, including `NLMSG_DONE` for a dump, go
/// to `out`. The errno is what an ack reports (0: the command was recorded,
/// or the dump was).
pub fn request(
    ty: u16,
    flags: u16,
    seq: u32,
    portid: u32,
    body: &[u8],
    out: &mut Vec<Vec<u8>>,
) -> Errno {
    // `nfnetlink_rcv_msg`: shorter than `nfgenmsg` is ignored.
    if body.len() < 4 {
        return 0;
    }
    if !super::cred::capable(CAP_NET_ADMIN) {
        return EPERM;
    }
    let subsys = (ty >> 8) as u8;
    let kind = (ty & 0xff) as u8;
    if subsys != 4 {
        return EINVAL;
    }
    if kind == 0 {
        return EOPNOTSUPP;
    }
    if kind != 1 {
        return EINVAL;
    }
    let family = body[0];
    let group = u16::from_be_bytes([body[2], body[3]]);
    let owned = body.to_vec();
    let attrs = netlink::attrs(&owned, 4);
    let cmd = attrs.iter().find(|(t, _)| *t == ATTR_CMD).map(|(_, v)| *v);
    let mode = attrs.iter().find(|(t, _)| *t == ATTR_MODE).map(|(_, v)| *v);
    // `nla_parse` rejects a short attribute before the callback runs.
    if cmd.is_some_and(|v| v.is_empty()) || mode.is_some_and(|v| v.len() < 6) {
        return EINVAL;
    }
    let command = cmd.map(|v| v[0]);
    let flags_attr = match attr_u16(&attrs, ATTR_FLAGS) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let timeout = match attr_u32(&attrs, ATTR_TIMEOUT) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let qthresh = match attr_u32(&attrs, ATTR_QTHRESH) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let nlbufsiz = match attr_u32(&attrs, ATTR_NLBUFSIZ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let query = flags & NLM_F_DUMP != 0
        && command.is_none()
        && mode.is_none()
        && timeout.is_none()
        && qthresh.is_none()
        && nlbufsiz.is_none()
        && flags_attr.is_none();
    if query {
        return dump(seq, portid, out);
    }
    // PF bind and unbind return before the instance and the flag check.
    match command {
        Some(CMD_PF_BIND) => {
            if family >= NFPROTO_NUMPROTO {
                return EINVAL;
            }
            return done(update(|u| {
                if !u.pf.contains(&family) {
                    u.pf.push(family);
                    u.pf.sort_unstable();
                }
                Ok(())
            }));
        }
        Some(CMD_PF_UNBIND) => {
            if family >= NFPROTO_NUMPROTO {
                return 0;
            }
            return done(update(|u| {
                u.pf.retain(|pf| *pf != family);
                Ok(())
            }));
        }
        _ => {}
    }
    done(update(|u| {
        let slot = u.inst.iter().position(|i| i.group == group);
        if let Some(i) = slot
            && u.inst[i].portid != portid
        {
            return Err(EPERM);
        }
        if flags_attr.is_some_and(|f| f & CFG_F_CONNTRACK != 0) {
            return Err(EOPNOTSUPP);
        }
        match command {
            Some(CMD_BIND) => {
                if slot.is_some() {
                    return Err(EBUSY);
                }
                u.inst.push(Inst {
                    group,
                    portid,
                    mode: COPY_PACKET,
                    range: COPY_RANGE_MAX,
                    timeout: TIMEOUT_DEFAULT,
                    qthresh: QTHRESH_DEFAULT,
                    nlbufsiz: NLBUFSIZ_DEFAULT,
                    flags: 0,
                });
            }
            Some(CMD_UNBIND) => {
                let Some(i) = slot else {
                    return Err(ENODEV);
                };
                u.inst.remove(i);
                return Ok(());
            }
            None => {
                if slot.is_none() {
                    return Err(ENODEV);
                }
            }
            Some(CMD_NONE) => return Err(EOPNOTSUPP),
            Some(_) => return Err(EOPNOTSUPP),
        }
        let inst = u.inst.iter_mut().find(|i| i.group == group).ok_or(ENODEV)?;
        if let Some(raw) = mode {
            apply_mode(inst, raw)?;
        }
        if let Some(v) = timeout {
            inst.timeout = v;
        }
        if let Some(v) = qthresh {
            inst.qthresh = v;
        }
        if let Some(v) = nlbufsiz
            && (NLBUFSIZ_DEFAULT..=131_072).contains(&v)
        {
            inst.nlbufsiz = v;
        }
        if let Some(v) = flags_attr {
            inst.flags = v;
        }
        Ok(())
    }))
}

fn done(result: Result<(), Errno>) -> Errno {
    result.err().unwrap_or(0)
}

fn apply_mode(inst: &mut Inst, raw: &[u8]) -> Result<(), Errno> {
    if raw.len() < 6 {
        return Err(EINVAL);
    }
    let range = u32::from_be_bytes(raw[..4].try_into().unwrap());
    match raw[4] {
        COPY_NONE | COPY_META => {
            inst.mode = raw[4];
            inst.range = 0;
        }
        COPY_PACKET => {
            inst.mode = COPY_PACKET;
            inst.range = if range == 0 {
                COPY_RANGE_MAX
            } else {
                range.min(COPY_RANGE_MAX)
            };
        }
        // `nfulnl_set_mode` rejects it and `nfulnl_recv_config` ignores
        // that failure, so the instance stays as it was.
        _ => {}
    }
    Ok(())
}

fn attr_u32(attrs: &[(u16, &[u8])], ty: u16) -> Result<Option<u32>, Errno> {
    match attrs.iter().find(|(t, _)| *t == ty) {
        Some((_, v)) if v.len() >= 4 => Ok(Some(u32::from_be_bytes(v[..4].try_into().unwrap()))),
        Some(_) => Err(EINVAL),
        None => Ok(None),
    }
}

fn attr_u16(attrs: &[(u16, &[u8])], ty: u16) -> Result<Option<u16>, Errno> {
    match attrs.iter().find(|(t, _)| *t == ty) {
        Some((_, v)) if v.len() >= 2 => Ok(Some(u16::from_be_bytes(v[..2].try_into().unwrap()))),
        Some(_) => Err(EINVAL),
        None => Ok(None),
    }
}

fn dump(seq: u32, portid: u32, out: &mut Vec<Vec<u8>>) -> Errno {
    read(|u| {
        for pf in &u.pf {
            let mut b = vec![*pf, 0, 0, 0];
            netlink::attr(&mut b, ATTR_CMD, &[CMD_PF_BIND]);
            out.push(netlink::nlmsg(CONFIG, NLM_F_MULTI, seq, portid, &b));
        }
        let mut inst = u.inst.iter().collect::<Vec<_>>();
        inst.sort_by_key(|i| i.group);
        for i in inst {
            let mut b = vec![0, 0, (i.group >> 8) as u8, i.group as u8];
            netlink::attr(&mut b, ATTR_CMD, &[CMD_BIND]);
            let mut mode = i.range.to_be_bytes().to_vec();
            mode.push(i.mode);
            mode.push(0);
            netlink::attr(&mut b, ATTR_MODE, &mode);
            if i.timeout != TIMEOUT_DEFAULT {
                netlink::attr(&mut b, ATTR_TIMEOUT, &i.timeout.to_be_bytes());
            }
            if i.qthresh != QTHRESH_DEFAULT {
                netlink::attr(&mut b, ATTR_QTHRESH, &i.qthresh.to_be_bytes());
            }
            if i.nlbufsiz != NLBUFSIZ_DEFAULT {
                netlink::attr(&mut b, ATTR_NLBUFSIZ, &i.nlbufsiz.to_be_bytes());
            }
            if i.flags != 0 {
                netlink::attr(&mut b, ATTR_FLAGS, &i.flags.to_be_bytes());
            }
            out.push(netlink::nlmsg(CONFIG, NLM_F_MULTI, seq, portid, &b));
        }
        out.push(netlink::nlmsg(
            NLMSG_DONE,
            NLM_F_MULTI,
            seq,
            portid,
            &0i32.to_le_bytes(),
        ));
        Ok(())
    })
    .err()
    .unwrap_or(0)
}

fn read<R>(f: impl FnOnce(&Ulog) -> Result<R, Errno>) -> Result<R, Errno> {
    access(false, |u| f(u))
}

fn update<R>(f: impl FnOnce(&mut Ulog) -> Result<R, Errno>) -> Result<R, Errno> {
    access(true, f)
}

fn access<R>(write: bool, f: impl FnOnce(&mut Ulog) -> Result<R, Errno>) -> Result<R, Errno> {
    let path = super::netif::kernel_dir("net").join("nflog");
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(io)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(errno::last());
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(io)?;
    let mut ulog = Ulog::parse(&text)?;
    let result = f(&mut ulog)?;
    if write {
        let new = ulog.render();
        if new != text {
            file.set_len(0).map_err(io)?;
            file.rewind().map_err(io)?;
            file.write_all(new.as_bytes()).map_err(io)?;
        }
    }
    Ok(result)
}

fn io(error: std::io::Error) -> Errno {
    errno::from_darwin(error.raw_os_error().unwrap_or(libc::EIO))
}

impl Ulog {
    fn parse(text: &str) -> Result<Self, Errno> {
        let mut ulog = Self {
            pf: Vec::new(),
            inst: Vec::new(),
        };
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let w: Vec<&str> = line.split(' ').collect();
            match w.as_slice() {
                ["pf", pf] => ulog.pf.push(pf.parse().map_err(|_| EINVAL)?),
                ["inst", g, p, mode, range, timeout, qthresh, buf, flags] => {
                    ulog.inst.push(Inst {
                        group: g.parse().map_err(|_| EINVAL)?,
                        portid: p.parse().map_err(|_| EINVAL)?,
                        mode: mode.parse().map_err(|_| EINVAL)?,
                        range: range.parse().map_err(|_| EINVAL)?,
                        timeout: timeout.parse().map_err(|_| EINVAL)?,
                        qthresh: qthresh.parse().map_err(|_| EINVAL)?,
                        nlbufsiz: buf.parse().map_err(|_| EINVAL)?,
                        flags: flags.parse().map_err(|_| EINVAL)?,
                    });
                }
                _ => return Err(EINVAL),
            }
        }
        Ok(ulog)
    }

    fn render(&self) -> String {
        let mut s = String::new();
        for pf in &self.pf {
            s.push_str(&format!("pf {pf}\n"));
        }
        let mut inst = self.inst.iter().collect::<Vec<_>>();
        inst.sort_by_key(|i| i.group);
        for i in inst {
            s.push_str(&format!(
                "inst {} {} {} {} {} {} {} {}\n",
                i.group, i.portid, i.mode, i.range, i.timeout, i.qthresh, i.nlbufsiz, i.flags
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::netlink::{NETLINK_NETFILTER, NETLINK_NFLOG, nlmsg};

    const REQ: u16 = 1;
    const ACK: u16 = 4;
    const META: usize = crate::sys::netlink::META;

    fn nonblock(fd: i32) {
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFL);
            libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }

    fn drain(fd: i32) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            let n =
                unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
            if n < 0 {
                break;
            }
            out.push(buf[..n as usize].to_vec());
        }
        out
    }

    fn errno_at(msg: &[u8]) -> i32 {
        i32::from_le_bytes(msg[META + 16..META + 20].try_into().unwrap())
    }

    fn ty_at(msg: &[u8]) -> u16 {
        u16::from_le_bytes([msg[META + 4], msg[META + 5]])
    }

    fn config(
        family: u8,
        group: u16,
        flags: u16,
        cmd: Option<u8>,
        mode: Option<(u8, u32)>,
    ) -> Vec<u8> {
        let mut b = vec![family, 0, (group >> 8) as u8, group as u8];
        if let Some(cmd) = cmd {
            netlink::attr(&mut b, ATTR_CMD, &[cmd]);
        }
        if let Some((mode, range)) = mode {
            let mut raw = range.to_be_bytes().to_vec();
            raw.push(mode);
            raw.push(0);
            netlink::attr(&mut b, ATTR_MODE, &raw);
        }
        nlmsg(CONFIG, flags, 1, 0, &b)
    }

    fn send(sock: &crate::sys::netlink::Socket, fd: i32, msg: &[u8]) -> Vec<Vec<u8>> {
        let n = crate::sys::netlink::send(fd, sock, msg, None, 0);
        assert_eq!(n, msg.len() as i64, "send");
        drain(fd)
    }

    fn modes(msgs: &[Vec<u8>]) -> Vec<(u16, u8, u32)> {
        msgs.iter()
            .filter(|m| ty_at(m) == CONFIG)
            .filter_map(|m| {
                let body = &m[META + 16..];
                let group = u16::from_be_bytes([body[2], body[3]]);
                let attrs = netlink::attrs(body, 4);
                let mode = attrs.iter().find(|(t, _)| *t == ATTR_MODE)?;
                let range = u32::from_be_bytes(mode.1[..4].try_into().unwrap());
                Some((group, mode.1[4], range))
            })
            .collect()
    }

    fn families(msgs: &[Vec<u8>]) -> Vec<u8> {
        msgs.iter()
            .filter(|m| ty_at(m) == CONFIG)
            .filter(|m| {
                netlink::attrs(&m[META + 16..], 4)
                    .iter()
                    .any(|(t, v)| *t == ATTR_CMD && *v == [CMD_PF_BIND])
            })
            .map(|m| m[META + 16])
            .collect()
    }

    /// A completed ulog config is what a later socket's dump returns.
    /// Nothing was pre-seeded. No ack is queued unless `NLM_F_ACK` was set
    /// or the command failed.
    #[test]
    fn a_later_socket_reads_the_ulog_config() {
        if crate::sys::fdtab::isolated_kernel_test(
            "sys::netlink_nfnl::tests::a_later_socket_reads_the_ulog_config",
        ) {
            return;
        }
        let (_view, _) = crate::vfs::test_view();
        match crate::sys::netlink::socket(2, 3) {
            Err(error) => assert_eq!(error, -93),
            Ok(_) => panic!("unlisted protocol"),
        }
        let typed = 2 | 0x800 | 0x80000;
        let live = crate::sys::net::socket([16, typed, NETLINK_NETFILTER, 0, 0, 0]);
        assert!(live >= 0, "netfilter socket {live}");
        let flags = unsafe { libc::fcntl(live as i32, libc::F_GETFL) };
        let fdflags = unsafe { libc::fcntl(live as i32, libc::F_GETFD) };
        assert_ne!(flags & libc::O_NONBLOCK, 0);
        assert_ne!(fdflags & libc::FD_CLOEXEC, 0);
        let one = 1i32;
        let buf = 1 << 20i32;
        for (level, opt, val) in [(1u64, 29u64, &one), (1, 16, &one), (1, 33, &buf)] {
            assert_eq!(
                crate::sys::net::setsockopt([
                    live as u64,
                    level,
                    opt,
                    val as *const i32 as u64,
                    4,
                    0,
                ]),
                0,
                "setsockopt {opt}"
            );
        }
        let mut addr = [0u8; 12];
        addr[..2].copy_from_slice(&16u16.to_ne_bytes());
        assert_eq!(
            crate::sys::net::bind([live as u64, addr.as_ptr() as u64, 12, 0, 0, 0,]),
            0
        );
        assert_eq!(
            crate::sys::net::connect([live as u64, addr.as_ptr() as u64, 12, 0, 0, 0,]),
            0
        );
        let (nflog_fd, nflog) = crate::sys::netlink::socket(2, NETLINK_NFLOG).unwrap();
        nonblock(nflog_fd);

        let root = crate::sys::cred::current();
        let mut unpriv = root.clone();
        unpriv.cap_eff = 0;
        crate::sys::cred::init(unpriv, None);
        let (fd, sock) = crate::sys::netlink::socket(2, NETLINK_NETFILTER).unwrap();
        nonblock(fd);
        let denied = send(&sock, fd, &config(2, 0, REQ, Some(CMD_PF_BIND), None));
        assert_eq!(denied.len(), 1);
        assert_eq!(errno_at(&denied[0]), -(EPERM as i32));
        crate::sys::cred::init(root, None);
        let still = send(
            &nflog,
            nflog_fd,
            &config(0, 0, REQ | NLM_F_DUMP, None, None),
        );
        assert!(families(&still).is_empty());
        assert!(modes(&still).is_empty());

        let quiet = send(&sock, fd, &config(2, 0, REQ, Some(CMD_PF_BIND), None));
        assert!(quiet.is_empty(), "success without ACK queued {quiet:?}");
        let acked = send(
            &sock,
            fd,
            &config(10, 0, REQ | ACK, Some(CMD_PF_BIND), None),
        );
        assert_eq!(acked.len(), 1);
        assert_eq!(ty_at(&acked[0]), 2);
        assert_eq!(errno_at(&acked[0]), 0);

        let bound = send(&sock, fd, &config(0, 7, REQ, Some(CMD_BIND), None));
        assert!(bound.is_empty());
        let again = send(&sock, fd, &config(0, 7, REQ, Some(CMD_BIND), None));
        assert_eq!(errno_at(&again[0]), -(EBUSY as i32));
        let mode = send(&sock, fd, &config(0, 7, REQ, None, Some((COPY_PACKET, 64))));
        assert!(mode.is_empty());
        let missing = send(&sock, fd, &config(0, 9, REQ, None, Some((COPY_META, 0))));
        assert_eq!(errno_at(&missing[0]), -(ENODEV as i32));
        let packet = nlmsg(4 << 8, REQ, 1, 0, &[0, 0, 0, 0]);
        let unsupported = send(&sock, fd, &packet);
        assert_eq!(errno_at(&unsupported[0]), -(EOPNOTSUPP as i32));
        let other = nlmsg((1 << 8) | 1, REQ, 1, 0, &[0, 0, 0, 0]);
        let unknown = send(&sock, fd, &other);
        assert_eq!(errno_at(&unknown[0]), -(EINVAL as i32));

        let seen = send(
            &nflog,
            nflog_fd,
            &config(0, 0, REQ | NLM_F_DUMP, None, None),
        );
        assert_eq!(families(&seen), vec![2, 10]);
        assert_eq!(modes(&seen), vec![(7, COPY_PACKET, 64)]);
        assert_eq!(ty_at(seen.last().unwrap()), NLMSG_DONE);

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = later();
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "{status}");
        assert_eq!(libc::WEXITSTATUS(status), 0, "{status}");

        let (other_fd, other) = crate::sys::netlink::socket(2, NETLINK_NETFILTER).unwrap();
        nonblock(other_fd);
        let foreign = send(&other, other_fd, &config(0, 7, REQ, Some(CMD_BIND), None));
        assert_eq!(errno_at(&foreign[0]), -(EPERM as i32));
        let gone = send(&sock, fd, &config(0, 7, REQ | ACK, Some(CMD_UNBIND), None));
        assert_eq!(errno_at(&gone[0]), 0);
        let twice = send(&sock, fd, &config(0, 7, REQ, Some(CMD_UNBIND), None));
        assert_eq!(errno_at(&twice[0]), -(ENODEV as i32));
        let cleared = send(&sock, fd, &config(2, 0, REQ, Some(CMD_PF_UNBIND), None));
        assert!(cleared.is_empty());
        let after = send(
            &nflog,
            nflog_fd,
            &config(0, 0, REQ | NLM_F_DUMP, None, None),
        );
        assert_eq!(families(&after), vec![10]);
        assert!(modes(&after).is_empty());
    }

    fn later() -> i32 {
        let Ok((fd, sock)) = crate::sys::netlink::socket(2, NETLINK_NETFILTER) else {
            return 10;
        };
        nonblock(fd);
        let msg = config(0, 0, REQ | NLM_F_DUMP, None, None);
        if crate::sys::netlink::send(fd, &sock, &msg, None, 0) != msg.len() as i64 {
            return 11;
        }
        let got = drain(fd);
        if modes(&got) != vec![(7, COPY_PACKET, 64)] || families(&got) != vec![2, 10] {
            return 12;
        }
        0
    }
}
