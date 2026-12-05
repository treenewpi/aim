//! FIB rules and routes (`net/core/fib_rules.c`, `net/ipv4/fib_frontend.c`,
//! `net/ipv6/route.c`). A completed add is a record a later dump returns.
//! Nothing is seeded: an empty table dumps as an empty list. The host
//! still routes every socket; this is the guest-visible table only.
//! Address-configuration IPv6 routes stay in the device state and are not
//! removed here.

use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;

use super::netif;
use crate::errno::{self, EEXIST, EINVAL, ENODEV, ENOENT, EPERM, Errno};

const EAFNOSUPPORT: Errno = 97;
const RT_TABLE_MAIN: u32 = 254;
/// What an 8-bit table field says for a table above 255.
const RT_TABLE_COMPAT: u8 = 252;
const FIB_RULE_PERMANENT: u32 = 1;

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;

const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;
const FR_ACT_BLACKHOLE: u8 = 6;
const FR_ACT_UNREACHABLE: u8 = 7;
const FR_ACT_PROHIBIT: u8 = 8;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_METRICS: u16 = 8;
const RTA_TABLE: u16 = 15;
const RTAX_MTU: u16 = 2;

const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Rule {
    pub family: u8,
    pub action: u8,
    pub flags: u32,
    pub priority: u32,
    pub table: u32,
    pub fwmark: u32,
    pub fwmask: u32,
    pub src_len: u8,
    pub dst_len: u8,
    pub tos: u8,
    pub uid_start: u32,
    pub uid_end: u32,
    pub iif: String,
    pub oif: String,
    pub src: Vec<u8>,
    pub dst: Vec<u8>,
    pub goto_target: Option<u32>,
}

impl Rule {
    /// `rule_exists`: the same selector at this priority.
    fn same(&self, o: &Rule) -> bool {
        self.family == o.family
            && self.action == o.action
            && self.priority == o.priority
            && self.table == o.table
            && self.fwmark == o.fwmark
            && self.fwmask == o.fwmask
            && self.src_len == o.src_len
            && self.dst_len == o.dst_len
            && self.tos == o.tos
            && self.uid_start == o.uid_start
            && self.uid_end == o.uid_end
            && self.iif == o.iif
            && self.oif == o.oif
            && self.src == o.src
            && self.dst == o.dst
            && self.goto_target == o.goto_target
    }
}

/// What `fib_nl_delrule` was given. An absent attribute does not filter.
pub(super) struct RuleSel {
    pub family: u8,
    pub action: u8,
    pub header_table: u8,
    pub priority: Option<u32>,
    pub table: Option<u32>,
    pub fwmark: Option<u32>,
    pub fwmask: Option<u32>,
    pub iif: Option<String>,
    pub oif: Option<String>,
    pub uid: Option<(u32, u32)>,
    pub src: Option<Vec<u8>>,
    pub dst: Option<Vec<u8>>,
}

impl RuleSel {
    fn matches(&self, rule: &Rule) -> bool {
        if rule.family != self.family {
            return false;
        }
        if self.action != 0 && rule.action != self.action {
            return false;
        }
        if self.header_table != 0 && table_byte(rule.table) != self.header_table {
            return false;
        }
        if self.priority.is_some_and(|p| rule.priority != p) {
            return false;
        }
        if self.table.is_some_and(|t| rule.table != t) {
            return false;
        }
        if self.fwmark.is_some_and(|m| rule.fwmark != m) {
            return false;
        }
        if self.fwmask.is_some_and(|m| rule.fwmask != m) {
            return false;
        }
        if self.iif.as_ref().is_some_and(|n| rule.iif != *n) {
            return false;
        }
        if self.oif.as_ref().is_some_and(|n| rule.oif != *n) {
            return false;
        }
        if self.uid.is_some_and(|(s, e)| (rule.uid_start, rule.uid_end) != (s, e)) {
            return false;
        }
        if self.src.as_ref().is_some_and(|s| rule.src != *s) {
            return false;
        }
        if self.dst.as_ref().is_some_and(|d| rule.dst != *d) {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Route {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub protocol: u8,
    pub scope: u8,
    pub kind: u8,
    pub flags: u32,
    pub table: u32,
    pub priority: u32,
    pub mtu: u32,
    pub oif: Option<u32>,
    pub gateway: Vec<u8>,
    pub dst: Vec<u8>,
    pub src: Vec<u8>,
}

impl Route {
    fn same(&self, o: &Route) -> bool {
        self.family == o.family
            && self.dst_len == o.dst_len
            && self.tos == o.tos
            && self.table == o.table
            && self.priority == o.priority
            && self.kind == o.kind
            && self.oif == o.oif
            && self.gateway == o.gateway
            && self.dst == o.dst
    }
}

pub(super) struct RouteSel {
    pub family: u8,
    pub header_table: u8,
    pub table: Option<u32>,
    pub priority: Option<u32>,
    pub oif: Option<u32>,
    pub dst_len: u8,
    pub dst: Option<Vec<u8>>,
    pub gateway: Option<Vec<u8>>,
}

impl RouteSel {
    fn matches(&self, route: &Route) -> bool {
        if route.family != self.family {
            return false;
        }
        if self.header_table != 0 && table_byte(route.table) != self.header_table {
            return false;
        }
        if self.table.is_some_and(|t| route.table != t) {
            return false;
        }
        if self.priority.is_some_and(|p| route.priority != p) {
            return false;
        }
        if self.oif.is_some_and(|i| route.oif != Some(i)) {
            return false;
        }
        if self.dst.as_ref().is_some_and(|d| route.dst != *d || route.dst_len != self.dst_len) {
            return false;
        }
        if self.gateway.as_ref().is_some_and(|g| route.gateway != *g) {
            return false;
        }
        true
    }
}

pub(super) fn table_byte(table: u32) -> u8 {
    u8::try_from(table).unwrap_or(RT_TABLE_COMPAT)
}

fn family_ok(family: u8) -> Result<(), Errno> {
    if matches!(family, 2 | 10) {
        Ok(())
    } else {
        Err(EAFNOSUPPORT)
    }
}

fn prefix_ok(family: u8, len: u8) -> Result<(), Errno> {
    let max = if family == 2 { 32 } else { 128 };
    if len <= max { Ok(()) } else { Err(EINVAL) }
}

fn addr_len(family: u8) -> usize {
    if family == 2 { 4 } else { 16 }
}

/// Rules of one family, or every family when `family` is `AF_UNSPEC`.
pub(super) fn rules(family: u8) -> Result<Vec<Rule>, Errno> {
    if !matches!(family, 0 | 2 | 10) {
        return Err(EAFNOSUPPORT);
    }
    read(|fib| {
        Ok(fib
            .rules
            .iter()
            .filter(|r| family == 0 || r.family == family)
            .cloned()
            .collect())
    })
}

pub(super) fn routes(family: u8) -> Result<Vec<Route>, Errno> {
    if !matches!(family, 0 | 2 | 10) {
        return Err(EAFNOSUPPORT);
    }
    read(|fib| {
        Ok(fib
            .routes
            .iter()
            .filter(|r| family == 0 || r.family == family)
            .cloned()
            .collect())
    })
}

pub(super) fn new_rule(flags: u16, body: &[u8]) -> Result<(), Errno> {
    let rule = parse_rule(body)?;
    let create = flags & NLM_F_CREATE != 0;
    let replace = flags & NLM_F_REPLACE != 0;
    let excl = flags & NLM_F_EXCL != 0;
    update(|fib| {
        if let Some(i) = fib.rules.iter().position(|r| r.same(&rule)) {
            if excl || !replace {
                return Err(EEXIST);
            }
            fib.rules[i] = rule;
            return Ok(());
        }
        if !create {
            return Err(ENOENT);
        }
        let at = fib
            .rules
            .iter()
            .position(|r| r.priority > rule.priority)
            .unwrap_or(fib.rules.len());
        fib.rules.insert(at, rule);
        Ok(())
    })
}

pub(super) fn delete_rule(body: &[u8]) -> Result<(), Errno> {
    let sel = parse_rule_sel(body)?;
    update(|fib| {
        let Some(i) = fib.rules.iter().position(|r| sel.matches(r)) else {
            return Err(ENOENT);
        };
        if fib.rules[i].flags & FIB_RULE_PERMANENT != 0 {
            return Err(EPERM);
        }
        fib.rules.remove(i);
        Ok(())
    })
}

pub(super) fn new_route(flags: u16, body: &[u8]) -> Result<(), Errno> {
    let route = parse_route(body)?;
    if let Some(index) = route.oif {
        if netif::by_index(index).is_none() {
            return Err(ENODEV);
        }
    }
    let create = flags & NLM_F_CREATE != 0;
    let replace = flags & NLM_F_REPLACE != 0;
    let excl = flags & NLM_F_EXCL != 0;
    update(|fib| {
        if let Some(i) = fib.routes.iter().position(|r| r.same(&route)) {
            if excl || !replace {
                return Err(EEXIST);
            }
            fib.routes[i] = route;
            return Ok(());
        }
        if !create {
            return Err(ENOENT);
        }
        fib.routes.push(route);
        Ok(())
    })
}

pub(super) fn delete_route(body: &[u8]) -> Result<(), Errno> {
    let sel = parse_route_sel(body)?;
    update(|fib| {
        let Some(i) = fib.routes.iter().position(|r| sel.matches(r)) else {
            return Err(ENOENT);
        };
        fib.routes.remove(i);
        Ok(())
    })
}

fn parse_rule(body: &[u8]) -> Result<Rule, Errno> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    let family = body[0];
    family_ok(family)?;
    let (dst_len, src_len, tos) = (body[1], body[2], body[3]);
    prefix_ok(family, dst_len)?;
    prefix_ok(family, src_len)?;
    let action = body[7];
    if !matches!(
        action,
        FR_ACT_TO_TBL | FR_ACT_GOTO | FR_ACT_NOP | FR_ACT_BLACKHOLE | FR_ACT_UNREACHABLE
            | FR_ACT_PROHIBIT
    ) {
        return Err(EINVAL);
    }
    let flags = u32::from_le_bytes(body[8..12].try_into().unwrap());
    let a = attrs(body, 12);
    let src = match attr_of(&a, FRA_SRC) {
        Some(v) => owned_addr(family, v)?,
        None if src_len != 0 => return Err(EINVAL),
        None => Vec::new(),
    };
    let dst = match attr_of(&a, FRA_DST) {
        Some(v) => owned_addr(family, v)?,
        None if dst_len != 0 => return Err(EINVAL),
        None => Vec::new(),
    };
    let goto_target = match attr_of(&a, FRA_GOTO) {
        Some(v) => Some(u32_of(v)?),
        None if action == FR_ACT_GOTO => return Err(EINVAL),
        None => None,
    };
    let table = match attr_of(&a, FRA_TABLE) {
        Some(v) => u32_of(v)?,
        None => body[4] as u32,
    };
    if action == FR_ACT_TO_TBL && table == 0 && body[4] == 0 && attr_of(&a, FRA_TABLE).is_none() {
        // A lookup of table 0 is the local table, which this request did
        // not name. Linux rejects an unspecified table for this action.
        return Err(EINVAL);
    }
    let uid = match attr_of(&a, FRA_UID_RANGE) {
        Some(v) if v.len() == 8 => {
            let start = u32::from_le_bytes(v[..4].try_into().unwrap());
            let end = u32::from_le_bytes(v[4..].try_into().unwrap());
            if start > end {
                return Err(EINVAL);
            }
            (start, end)
        }
        Some(_) => return Err(EINVAL),
        None => (0, u32::MAX),
    };
    let priority = match attr_of(&a, FRA_PRIORITY) {
        Some(v) => u32_of(v)?,
        None => 0x7fff,
    };
    Ok(Rule {
        family,
        action,
        flags: flags & !FIB_RULE_PERMANENT,
        priority,
        table,
        fwmark: attr_of(&a, FRA_FWMARK).map(u32_of).transpose()?.unwrap_or(0),
        fwmask: attr_of(&a, FRA_FWMASK).map(u32_of).transpose()?.unwrap_or(0),
        src_len,
        dst_len,
        tos,
        uid_start: uid.0,
        uid_end: uid.1,
        iif: attr_of(&a, FRA_IIFNAME).map(ifname).transpose()?.unwrap_or_default(),
        oif: attr_of(&a, FRA_OIFNAME).map(ifname).transpose()?.unwrap_or_default(),
        src,
        dst,
        goto_target,
    })
}

fn parse_rule_sel(body: &[u8]) -> Result<RuleSel, Errno> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    let family = body[0];
    family_ok(family)?;
    let a = attrs(body, 12);
    let uid = match attr_of(&a, FRA_UID_RANGE) {
        Some(v) if v.len() == 8 => Some((
            u32::from_le_bytes(v[..4].try_into().unwrap()),
            u32::from_le_bytes(v[4..].try_into().unwrap()),
        )),
        Some(_) => return Err(EINVAL),
        None => None,
    };
    Ok(RuleSel {
        family,
        action: body[7],
        header_table: body[4],
        priority: attr_of(&a, FRA_PRIORITY).map(u32_of).transpose()?,
        table: attr_of(&a, FRA_TABLE).map(u32_of).transpose()?,
        fwmark: attr_of(&a, FRA_FWMARK).map(u32_of).transpose()?,
        fwmask: attr_of(&a, FRA_FWMASK).map(u32_of).transpose()?,
        iif: attr_of(&a, FRA_IIFNAME).map(ifname).transpose()?,
        oif: attr_of(&a, FRA_OIFNAME).map(ifname).transpose()?,
        uid,
        src: attr_of(&a, FRA_SRC).map(|v| owned_addr(family, v)).transpose()?,
        dst: attr_of(&a, FRA_DST).map(|v| owned_addr(family, v)).transpose()?,
    })
}

fn parse_route(body: &[u8]) -> Result<Route, Errno> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    let family = body[0];
    family_ok(family)?;
    let (dst_len, src_len, tos) = (body[1], body[2], body[3]);
    prefix_ok(family, dst_len)?;
    prefix_ok(family, src_len)?;
    let header_table = body[4];
    let protocol = body[5];
    let scope = body[6];
    let kind = body[7];
    if !matches!(kind, 0 | 1 | 2 | 6 | 7 | 8 | 9) {
        return Err(EINVAL);
    }
    let flags = u32::from_le_bytes(body[8..12].try_into().unwrap());
    let a = attrs(body, 12);
    let table = match attr_of(&a, RTA_TABLE) {
        Some(v) => u32_of(v)?,
        None if header_table == 0 => RT_TABLE_MAIN,
        None if header_table == RT_TABLE_COMPAT => return Err(EINVAL),
        None => header_table as u32,
    };
    let dst = match attr_of(&a, RTA_DST) {
        Some(v) => owned_addr(family, v)?,
        None if dst_len != 0 => return Err(EINVAL),
        None => Vec::new(),
    };
    let src = match attr_of(&a, RTA_SRC) {
        Some(v) => owned_addr(family, v)?,
        None if src_len != 0 => return Err(EINVAL),
        None => Vec::new(),
    };
    let gateway = match attr_of(&a, RTA_GATEWAY) {
        Some(v) => owned_addr(family, v)?,
        None => Vec::new(),
    };
    let oif = attr_of(&a, RTA_OIF).map(u32_of).transpose()?;
    let priority = attr_of(&a, RTA_PRIORITY).map(u32_of).transpose()?.unwrap_or(0);
    let mtu = match attr_of(&a, RTA_METRICS) {
        Some(v) => attr_of(&attrs(v, 0), RTAX_MTU).map(u32_of).transpose()?.unwrap_or(0),
        None => 0,
    };
    Ok(Route {
        family,
        dst_len,
        src_len,
        tos,
        protocol,
        scope,
        kind,
        flags,
        table,
        priority,
        mtu,
        oif,
        gateway,
        dst,
        src,
    })
}

fn parse_route_sel(body: &[u8]) -> Result<RouteSel, Errno> {
    if body.len() < 12 {
        return Err(EINVAL);
    }
    let family = body[0];
    family_ok(family)?;
    let a = attrs(body, 12);
    Ok(RouteSel {
        family,
        header_table: body[4],
        table: attr_of(&a, RTA_TABLE).map(u32_of).transpose()?,
        priority: attr_of(&a, RTA_PRIORITY).map(u32_of).transpose()?,
        oif: attr_of(&a, RTA_OIF).map(u32_of).transpose()?,
        dst_len: body[1],
        dst: attr_of(&a, RTA_DST).map(|v| owned_addr(family, v)).transpose()?,
        gateway: attr_of(&a, RTA_GATEWAY).map(|v| owned_addr(family, v)).transpose()?,
    })
}

fn owned_addr(family: u8, v: &[u8]) -> Result<Vec<u8>, Errno> {
    if v.len() == addr_len(family) {
        Ok(v.to_vec())
    } else {
        Err(EINVAL)
    }
}

fn u32_of(v: &[u8]) -> Result<u32, Errno> {
    let b: [u8; 4] = v.try_into().map_err(|_| EINVAL)?;
    Ok(u32::from_le_bytes(b))
}

fn ifname(v: &[u8]) -> Result<String, Errno> {
    let end = v.iter().position(|b| *b == 0).unwrap_or(v.len());
    if end >= 16 {
        return Err(EINVAL);
    }
    std::str::from_utf8(&v[..end]).map(|s| s.to_string()).map_err(|_| EINVAL)
}

fn attrs(body: &[u8], hdr: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = hdr;
    while at + 4 <= body.len() {
        let len = u16::from_le_bytes([body[at], body[at + 1]]) as usize;
        let ty = u16::from_le_bytes([body[at + 2], body[at + 3]]) & 0x3fff;
        if len < 4 || at + len > body.len() {
            break;
        }
        out.push((ty, &body[at + 4..at + len]));
        at += (len + 3) & !3;
    }
    out
}

fn attr_of<'a>(a: &'a [(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    a.iter().find(|(t, _)| *t == ty).map(|(_, v)| *v)
}

struct Fib {
    rules: Vec<Rule>,
    routes: Vec<Route>,
}

fn read<R>(f: impl FnOnce(&Fib) -> Result<R, Errno>) -> Result<R, Errno> {
    access(false, |fib| f(fib))
}

fn update<R>(f: impl FnOnce(&mut Fib) -> Result<R, Errno>) -> Result<R, Errno> {
    access(true, f)
}

fn access<R>(write: bool, f: impl FnOnce(&mut Fib) -> Result<R, Errno>) -> Result<R, Errno> {
    let path = netif::kernel_dir("net").join("fib");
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
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(io)?;
    let mut fib = Fib::parse(&text)?;
    let result = f(&mut fib)?;
    if write {
        let new = fib.render();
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

impl Fib {
    fn parse(text: &str) -> Result<Self, Errno> {
        let mut fib = Self { rules: Vec::new(), routes: Vec::new() };
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let w: Vec<&str> = line.split(' ').collect();
            match w.as_slice() {
                ["rule", rest @ ..] => fib.rules.push(Rule::parse(rest)?),
                ["route", rest @ ..] => fib.routes.push(Route::parse(rest)?),
                _ => return Err(EINVAL),
            }
        }
        Ok(fib)
    }

    fn render(&self) -> String {
        let mut s = String::new();
        for r in &self.rules {
            s += &r.line();
        }
        for r in &self.routes {
            s += &r.line();
        }
        s
    }
}

fn name_of(s: &str) -> Result<String, Errno> {
    let b = unhex(s)?;
    String::from_utf8(b).map_err(|_| EINVAL)
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        "-".into()
    } else {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

fn unhex(s: &str) -> Result<Vec<u8>, Errno> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err(EINVAL);
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| EINVAL))
        .collect()
}

fn opt_u32(s: &str) -> Result<Option<u32>, Errno> {
    if s == "-" {
        Ok(None)
    } else {
        s.parse().map(Some).map_err(|_| EINVAL)
    }
}

impl Rule {
    fn line(&self) -> String {
        format!(
            "rule {family} {action} {flags:x} {priority} {table} {fwmark:x} {fwmask:x} {src_len} {dst_len} {tos} {uid_start} {uid_end} {iif} {oif} {src} {dst} {goto}\n",
            family = self.family,
            action = self.action,
            flags = self.flags,
            priority = self.priority,
            table = self.table,
            fwmark = self.fwmark,
            fwmask = self.fwmask,
            src_len = self.src_len,
            dst_len = self.dst_len,
            tos = self.tos,
            uid_start = self.uid_start,
            uid_end = self.uid_end,
            iif = hex(self.iif.as_bytes()),
            oif = hex(self.oif.as_bytes()),
            src = hex(&self.src),
            dst = hex(&self.dst),
            goto = self.goto_target.map_or("-".into(), |t| t.to_string()),
        )
    }

    fn parse(w: &[&str]) -> Result<Self, Errno> {
        let [
            family,
            action,
            flags,
            priority,
            table,
            fwmark,
            fwmask,
            src_len,
            dst_len,
            tos,
            uid_start,
            uid_end,
            iif,
            oif,
            src,
            dst,
            goto_target,
        ] = w
        else {
            return Err(EINVAL);
        };
        let u8n = |s: &str| -> Result<u8, Errno> { s.parse().map_err(|_| EINVAL) };
        let u32n = |s: &str| -> Result<u32, Errno> { s.parse().map_err(|_| EINVAL) };
        let hexnum = |s: &str| u32::from_str_radix(s, 16).map_err(|_| EINVAL);
        Ok(Self {
            family: u8n(family)?,
            action: u8n(action)?,
            flags: hexnum(flags)?,
            priority: u32n(priority)?,
            table: u32n(table)?,
            fwmark: hexnum(fwmark)?,
            fwmask: hexnum(fwmask)?,
            src_len: u8n(src_len)?,
            dst_len: u8n(dst_len)?,
            tos: u8n(tos)?,
            uid_start: u32n(uid_start)?,
            uid_end: u32n(uid_end)?,
            iif: name_of(iif)?,
            oif: name_of(oif)?,
            src: unhex(src)?,
            dst: unhex(dst)?,
            goto_target: opt_u32(goto_target)?,
        })
    }
}

impl Route {
    fn line(&self) -> String {
        format!(
            "route {family} {dst_len} {src_len} {tos} {protocol} {scope} {kind} {flags:x} {table} {priority} {mtu} {oif} {gateway} {dst} {src}\n",
            family = self.family,
            dst_len = self.dst_len,
            src_len = self.src_len,
            tos = self.tos,
            protocol = self.protocol,
            scope = self.scope,
            kind = self.kind,
            flags = self.flags,
            table = self.table,
            priority = self.priority,
            mtu = self.mtu,
            oif = self.oif.map_or("-".into(), |i| i.to_string()),
            gateway = hex(&self.gateway),
            dst = hex(&self.dst),
            src = hex(&self.src),
        )
    }

    fn parse(w: &[&str]) -> Result<Self, Errno> {
        let [family, dst_len, src_len, tos, protocol, scope, kind, flags, table, priority, mtu, oif, gateway, dst, src] =
            w
        else {
            return Err(EINVAL);
        };
        let u8n = |s: &str| -> Result<u8, Errno> { s.parse().map_err(|_| EINVAL) };
        let u32n = |s: &str| -> Result<u32, Errno> { s.parse().map_err(|_| EINVAL) };
        Ok(Self {
            family: u8n(family)?,
            dst_len: u8n(dst_len)?,
            src_len: u8n(src_len)?,
            tos: u8n(tos)?,
            protocol: u8n(protocol)?,
            scope: u8n(scope)?,
            kind: u8n(kind)?,
            flags: u32::from_str_radix(flags, 16).map_err(|_| EINVAL)?,
            table: u32n(table)?,
            priority: u32n(priority)?,
            mtu: u32n(mtu)?,
            oif: opt_u32(oif)?,
            gateway: unhex(gateway)?,
            dst: unhex(dst)?,
            src: unhex(src)?,
        })
    }
}
