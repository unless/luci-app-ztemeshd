//! Minimal generic-netlink client for nl80211 AP_VLAN (4-address) ports.
//!
//! hostapd normally builds one AP_VLAN netdev per 4-address station and bridges
//! it.  On this board the vendor 802.11 stack rejects the name hostapd picks
//! (`<parent>.sta<N>`) with EPERM, and there is no configuration knob for it.
//! The kernel itself only needs three steps, all exposed through nl80211, so
//! the controller performs them and never touches hostapd:
//!
//!   1. NEW_INTERFACE  type=AP_VLAN, MAC = parent AP, 4ADDR = 1
//!   2. `ip link set up`                -> binds sdata->bss to the parent BSS
//!   3. SET_STATION    STA_VLAN = the new ifindex
//!
//! Step order is not optional.  mac80211 resolves the parent BSS inside
//! `ieee80211_check_concurrent_iface()`, which runs from ndo_open and only
//! matches when the VLAN netdev still carries the parent AP address
//! (`net/mac80211/iface.c`: `if (!ether_addr_equal(...)) continue;` then
//! `sdata->bss = &nsdata->u.ap;`).  Changing the address before `up` leaves
//! `sdata->bss` NULL and ndo_open fails with ENOLINK, which is exactly what
//! three earlier manual orderings hit.  hostapd never changes the address for
//! this reason, and neither do we.
//!
//! No external crates; the handful of libc entry points are declared here.

use std::fs;
use std::io;
use std::os::raw::{c_int, c_void};

const AF_NETLINK: c_int = 16;
const SOCK_RAW: c_int = 3;
const SOL_SOCKET: c_int = 1;
const SO_RCVTIMEO: c_int = 20;
const NETLINK_GENERIC: c_int = 16;
const NETLINK_ROUTE: c_int = 0;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP: u16 = 0x300;

const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

const GENL_ID_CTRL: u16 = 16;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

// nl80211 command numbers (UAPI `enum nl80211_commands`).
const CMD_GET_INTERFACE: u8 = 5;
const CMD_NEW_INTERFACE: u8 = 7;
const CMD_DEL_INTERFACE: u8 = 8;
const CMD_GET_STATION: u8 = 17;
const CMD_SET_STATION: u8 = 18;

// nl80211 attribute numbers (UAPI `enum nl80211_attrs`).
const ATTR_IFINDEX: u16 = 3;
const ATTR_IFNAME: u16 = 4;
const ATTR_IFTYPE: u16 = 5;
const ATTR_MAC: u16 = 6;
const ATTR_WIPHY_FREQ: u16 = 11;
const ATTR_STA_VLAN: u16 = 20;
const ATTR_SSID: u16 = 52;
const ATTR_4ADDR: u16 = 83;

const IFTYPE_AP: u32 = 3;
const IFTYPE_AP_VLAN: u32 = 4;

const RTM_NEWLINK: u16 = 16;
const RTM_SETLINK: u16 = 19;
const IFLA_MASTER: u16 = 10;
const IFF_UP: u32 = 1;

#[repr(C)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void,
                  len: u32) -> c_int;
    fn close(fd: c_int) -> c_int;
}

fn kernel_addr() -> SockAddrNl {
    SockAddrNl { nl_family: AF_NETLINK as u16, nl_pad: 0, nl_pid: 0, nl_groups: 0 }
}

fn open_socket(proto: c_int) -> io::Result<c_int> {
    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let tv = TimeVal { tv_sec: 1, tv_usec: 0 };
    unsafe {
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                   &tv as *const TimeVal as *const c_void,
                   std::mem::size_of::<TimeVal>() as u32);
    }
    let dst = kernel_addr();
    let rc = unsafe {
        sendto(fd, std::ptr::null(), 0, 0,
               &dst as *const SockAddrNl as *const c_void,
               std::mem::size_of::<SockAddrNl>() as u32)
    };
    // A zero-length sendto merely lets the kernel allocate a port id; errno
    // reports EINVAL for the empty payload, which is fine and expected.
    let _ = rc;
    Ok(fd)
}

/// Attribute block for a generic-netlink message.
struct Attrs(Vec<u8>);

impl Attrs {
    fn new() -> Attrs {
        Attrs(Vec::new())
    }

    fn push(&mut self, ty: u16, data: &[u8]) {
        self.0.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
        self.0.extend_from_slice(&ty.to_le_bytes());
        self.0.extend_from_slice(data);
        while self.0.len() % 4 != 0 {
            self.0.push(0);
        }
    }

    fn u32(&mut self, ty: u16, v: u32) {
        self.push(ty, &v.to_le_bytes());
    }

    fn u8(&mut self, ty: u16, v: u8) {
        self.push(ty, &[v]);
    }

    fn bytes(&mut self, ty: u16, v: &[u8]) {
        self.push(ty, v);
    }

    fn str(&mut self, ty: u16, v: &str) {
        let mut s = v.as_bytes().to_vec();
        s.push(0);
        self.push(ty, &s);
    }
}

fn parse_attrs(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
        let ty = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
        if len < 4 || off + len > buf.len() {
            break;
        }
        out.push((ty, &buf[off + 4..off + len]));
        off += (len + 3) & !3;
    }
    out
}

/// One generic-netlink message: nlmsghdr + genlmsghdr + attributes.
fn genl_msg(family: u16, cmd: u8, flags: u16, seq: u32, attrs: &Attrs) -> Vec<u8> {
    let total = 20 + attrs.0.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(total as u32).to_le_bytes());
    buf.extend_from_slice(&family.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // nlmsg_pid: kernel fills in
    buf.push(cmd);
    buf.push(0); // genl version: nl80211 ignores it
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&attrs.0);
    buf
}

struct Genl {
    fd: c_int,
    seq: u32,
    family: u16,
}

impl Genl {
    fn open() -> io::Result<Genl> {
        let fd = open_socket(NETLINK_GENERIC)?;
        let mut me = Genl { fd, seq: 0, family: 0 };
        me.family = me.lookup_family("nl80211")?;
        Ok(me)
    }

    fn lookup_family(&mut self, name: &str) -> io::Result<u16> {
        let mut a = Attrs::new();
        a.str(CTRL_ATTR_FAMILY_NAME, name);
        let replies = self.transact(GENL_ID_CTRL, CTRL_CMD_GETFAMILY,
                                    NLM_F_REQUEST, &a)?;
        for r in &replies {
            for (ty, data) in parse_attrs(r) {
                if ty == CTRL_ATTR_FAMILY_ID && data.len() >= 2 {
                    return Ok(u16::from_le_bytes([data[0], data[1]]));
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "nl80211 family not found"))
    }

    /// Send one command and collect the attribute area of every reply.
    fn transact(&mut self, family: u16, cmd: u8, flags: u16,
                attrs: &Attrs) -> io::Result<Vec<Vec<u8>>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let msg = genl_msg(family, cmd, flags, seq, attrs);
        let dst = kernel_addr();
        let n = unsafe {
            sendto(self.fd, msg.as_ptr() as *const c_void, msg.len(), 0,
                   &dst as *const SockAddrNl as *const c_void,
                   std::mem::size_of::<SockAddrNl>() as u32)
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut acked = false;
        loop {
            let mut buf = [0u8; 16384];
            let n = unsafe {
                recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0)
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                {
                    break;
                }
                return Err(e);
            }
            let n = n as usize;
            let mut off = 0usize;
            let mut done = false;
            while off + 16 <= n {
                let len = u32::from_le_bytes([
                    buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                ]) as usize;
                let ty = u16::from_le_bytes([buf[off + 4], buf[off + 5]]);
                if len < 16 || off + len > n {
                    break;
                }
                match ty {
                    NLMSG_ERROR => {
                        let code = i32::from_le_bytes([
                            buf[off + 16], buf[off + 17],
                            buf[off + 18], buf[off + 19],
                        ]);
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        acked = true;
                    }
                    NLMSG_DONE => done = true,
                    _ => {
                        if len > 20 {
                            out.push(buf[off + 20..off + len].to_vec());
                        }
                    }
                }
                off += (len + 3) & !3;
            }
            if done {
                break;
            }
            if !dump && (acked || !out.is_empty()) {
                break;
            }
        }
        Ok(out)
    }
}

impl Drop for Genl {
    fn drop(&mut self) {
        unsafe { close(self.fd); }
    }
}

fn route_msg(ty: u16, ifindex: i32, flags: u32, change: u32, attrs: &Attrs) -> Vec<u8> {
    let total = 32 + attrs.0.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(total as u32).to_le_bytes());
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(&(NLM_F_REQUEST as u16 | NLM_F_ACK).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    // struct ifinfomsg
    buf.push(0); // ifi_family = AF_UNSPEC
    buf.push(0);
    buf.extend_from_slice(&0u16.to_le_bytes()); // ifi_type
    buf.extend_from_slice(&ifindex.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&change.to_le_bytes());
    buf.extend_from_slice(&attrs.0);
    buf
}

fn route_transact(ty: u16, ifindex: i32, flags: u32, change: u32,
                  attrs: &Attrs) -> io::Result<()> {
    let fd = open_socket(NETLINK_ROUTE)?;
    let msg = route_msg(ty, ifindex, flags, change, attrs);
    let dst = kernel_addr();
    let n = unsafe {
        sendto(fd, msg.as_ptr() as *const c_void, msg.len(), 0,
               &dst as *const SockAddrNl as *const c_void,
               std::mem::size_of::<SockAddrNl>() as u32)
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        unsafe { close(fd); }
        return Err(e);
    }
    let mut buf = [0u8; 4096];
    let r = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0) };
    unsafe { close(fd); }
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = r as usize;
    if n >= 20 {
        let ty = u16::from_le_bytes([buf[4], buf[5]]);
        if ty == NLMSG_ERROR {
            let code = i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if code != 0 {
                return Err(io::Error::from_raw_os_error(-code));
            }
        }
    }
    Ok(())
}

/// Interface index from sysfs; fails with NotFound when the netdev is absent.
pub fn ifindex(name: &str) -> io::Result<i32> {
    let text = fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))?;
    text.trim().parse::<i32>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ifindex"))
}

pub fn hwaddr(name: &str) -> io::Result<[u8; 6]> {
    let text = fs::read_to_string(format!("/sys/class/net/{name}/address"))?;
    let mut out = [0u8; 6];
    for (i, part) in text.trim().split(':').take(6).enumerate() {
        out[i] = u8::from_str_radix(part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad MAC"))?;
    }
    Ok(out)
}

pub fn mac_text(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Port name derived from the station MAC, so the mapping survives restarts.
/// Must stay within IFNAMSIZ (15 chars): "phy1-ap3" + "." + 6 hex = 15.
///
/// The suffix is the station's last three bytes, not two.  With two bytes two
/// stations on the same BSS collide with probability 1/65536 per pair, and a
/// collision is destructive: `SET_STATION(STA_VLAN)` on the shared name moves
/// the port to the newer station and silently cuts the older one off.  Three
/// bytes make that 1/16.7M, which is the most the name budget allows.
pub fn port_name(ap: &str, sta: &[u8; 6]) -> String {
    let mut n = ap.to_string();
    let tail = format!("{:02x}{:02x}{:02x}", sta[3], sta[4], sta[5]);
    // Truncate an over-long parent name rather than overflow IFNAMSIZ.
    if n.len() + 1 + tail.len() > 15 {
        let keep = 15 - 1 - tail.len();
        n.truncate(keep);
    }
    format!("{n}.{tail}")
}

/// Every AP_VLAN port we own under this parent.
pub fn ports_of(ap: &str) -> Vec<String> {
    let prefix = format!("{ap}.");
    ports_named(|n| n.starts_with(&prefix) && port_parent(n).is_some())
}

/// Every port we built, whichever parent owns it.
///
/// Enumerating with the *current* parent name alone loses track of ports
/// built before a rename: they would never be retired and never be repaired,
/// because the prefix no longer matches.  The parent is recoverable from the
/// name, so the whole set can be reconciled every tick.
pub fn ports_all() -> Vec<String> {
    ports_named(|n| port_parent(n).is_some())
}

fn ports_named(pred: impl Fn(&str) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(dir) = fs::read_dir("/sys/class/net") {
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if pred(&name) {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// Parent interface encoded in a port name.
///
/// Current scheme is `<parent>.<6 hex>` (`phy1-ap3.bd0e50`); the earlier
/// `<parent>.bh<4 hex>` form is still recognised so ports built by an older
/// build are retired normally instead of lingering as orphans.
pub fn port_parent(name: &str) -> Option<String> {
    if let Some(at) = name.rfind('.') {
        let tail = &name[at + 1..];
        if tail.len() == 6 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(name[..at].to_string());
        }
    }
    let at = name.rfind(".bh")?;
    let tail = &name[at + 3..];
    if tail.len() == 4 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(name[..at].to_string());
    }
    None
}

pub fn iface_exists(name: &str) -> bool {
    ifindex(name).is_ok()
}

fn parse_station_macs(replies: &[Vec<u8>]) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    for r in replies {
        for (ty, data) in parse_attrs(r) {
            if ty == ATTR_MAC && data.len() == 6 {
                let mut m = [0u8; 6];
                m.copy_from_slice(data);
                out.push(m);
            }
        }
    }
    out.sort();
    out
}

/// Stations currently associated to the AP interface.
pub fn station_macs(ap: &str) -> io::Result<Vec<[u8; 6]>> {
    let ap_if = ifindex(ap)?;
    let mut nl = Genl::open()?;
    let mut a = Attrs::new();
    a.u32(ATTR_IFINDEX, ap_if as u32);
    let replies = nl.transact(nl.family, CMD_GET_STATION,
                              NLM_F_REQUEST | NLM_F_DUMP, &a)?;
    Ok(parse_station_macs(&replies))
}

/// Every station the kernel knows about, across all interfaces.
///
/// A station that has been moved onto an AP_VLAN port no longer appears in its
/// parent AP's dump — and the port's own dump is empty too — but the global
/// dump still lists it.  That makes this the only reliable liveness probe for
/// a bound 4-address port.
pub fn all_station_macs() -> io::Result<Vec<[u8; 6]>> {
    let mut nl = Genl::open()?;
    let replies = nl.transact(nl.family, CMD_GET_STATION,
                              NLM_F_REQUEST | NLM_F_DUMP, &Attrs::new())?;
    Ok(parse_station_macs(&replies))
}

/// Every associated station as mac80211 itself files it, paired with the
/// netdev whose debugfs directory holds it.  `None` when debugfs is absent.
///
/// This is the only liveness probe that survives `SET_STATION(STA_VLAN)`.
/// The netlink dump walks `sdata->sta_list` and skips entries whose
/// `sta->sdata` no longer matches the asked-for interface, so a bound station
/// drops out of both the parent BSS and the VLAN port.  Debugfs keeps the
/// station directory where it was created — under the parent BSS — for as long
/// as the station is associated.  Measured on this board: present in every 5 s
/// sample of a 90 s backhaul session, gone on the sample right after the child
/// disassociated.
pub fn debugfs_stations() -> Option<Vec<(String, [u8; 6])>> {
    let root = "/sys/kernel/debug/ieee80211";
    let phys: Vec<_> = fs::read_dir(root).ok()?.flatten().collect();
    if phys.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for phy in phys {
        let Ok(netdevs) = fs::read_dir(phy.path()) else { continue };
        for nd in netdevs.flatten() {
            let label = nd.file_name().to_string_lossy().to_string();
            let Some(dev) = label.strip_prefix("netdev:") else { continue };
            let Ok(entries) = fs::read_dir(nd.path().join("stations")) else { continue };
            for e in entries.flatten() {
                if let Some(mac) = parse_mac(&e.file_name().to_string_lossy()) {
                    out.push((dev.to_string(), mac));
                }
            }
        }
    }
    Some(out)
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let b = s.as_bytes();
    if b.len() != 17 {
        return None;
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        if i < 5 && b[i * 3 + 2] != b':' {
            return None;
        }
        let hi = (b[i * 3] as char).to_digit(16)?;
        let lo = (b[i * 3 + 1] as char).to_digit(16)?;
        mac[i] = (hi * 16 + lo) as u8;
    }
    Some(mac)
}

/// Last two MAC bytes as they appear in a port name.
pub fn port_suffix(sta: &[u8; 6]) -> String {
    format!("{:02x}{:02x}", sta[4], sta[5])
}

fn new_ap_vlan(ap: &str, name: &str, ap_if: i32, ap_mac: &[u8; 6]) -> io::Result<()> {
    let mut nl = Genl::open()?;
    let mut a = Attrs::new();
    a.u32(ATTR_IFINDEX, ap_if as u32);
    a.str(ATTR_IFNAME, name);
    a.u32(ATTR_IFTYPE, IFTYPE_AP_VLAN);
    a.bytes(ATTR_MAC, ap_mac);
    a.u8(ATTR_4ADDR, 1);
    let family = nl.family;
    nl.transact(family, CMD_NEW_INTERFACE, NLM_F_REQUEST | NLM_F_ACK, &a)?;
    let _ = ap;
    Ok(())
}

fn del_iface(ifindex: i32) -> io::Result<()> {
    let mut nl = Genl::open()?;
    let mut a = Attrs::new();
    a.u32(ATTR_IFINDEX, ifindex as u32);
    let family = nl.family;
    nl.transact(family, CMD_DEL_INTERFACE, NLM_F_REQUEST | NLM_F_ACK, &a)?;
    Ok(())
}

fn set_sta_vlan(ap_if: i32, sta: &[u8; 6], vlan_if: i32) -> io::Result<()> {
    let mut nl = Genl::open()?;
    let mut a = Attrs::new();
    a.u32(ATTR_IFINDEX, ap_if as u32);
    a.bytes(ATTR_MAC, sta);
    a.u32(ATTR_STA_VLAN, vlan_if as u32);
    let family = nl.family;
    nl.transact(family, CMD_SET_STATION, NLM_F_REQUEST | NLM_F_ACK, &a)?;
    Ok(())
}

fn link_up(idx: i32) -> io::Result<()> {
    route_transact(RTM_NEWLINK, idx, IFF_UP, IFF_UP, &Attrs::new())
}

fn link_bridge(idx: i32, bridge: &str) -> io::Result<()> {
    let master = ifindex(bridge)?;
    let mut a = Attrs::new();
    a.u32(IFLA_MASTER, master as u32);
    route_transact(RTM_SETLINK, idx, 0, 0, &a)
}

fn in_bridge(name: &str, bridge: &str) -> bool {
    fs::read_link(format!("/sys/class/net/{name}/master"))
        .ok()
        .and_then(|p| p.file_name().map(|f| f.to_string_lossy() == bridge))
        .unwrap_or(false)
}

/// Create (or reuse) the 4-address port for `sta` on AP `ap`, bridge it and
/// move the station onto it.  Returns the port name and whether it was built
/// during this call.
pub fn ensure_port(ap: &str, bridge: &str, sta: &[u8; 6]) -> io::Result<(String, bool)> {
    let ap_if = ifindex(ap)?;
    let ap_mac = hwaddr(ap)?;
    let name = port_name(ap, sta);

    // Steady state: the port already carries this station and sits in the
    // bridge.  Re-issuing SET_STATION every housekeeping tick would be wasted
    // work and risks resetting a healthy binding.
    let mut reused = ifindex(&name).is_ok();
    if reused {
        let bound = station_macs(&name).map(|v| v.iter().any(|m| m == sta))
            .unwrap_or(false);
        if bound && in_bridge(&name, bridge) {
            return Ok((name, false));
        }
    }
    if reused {
        if let Err(e) = link_up(ifindex(&name)?) {
            if e.raw_os_error() == Some(67) {
                // ENOLINK: the port lost its parent BSS binding.
                let _ = del_iface(ifindex(&name)?);
                reused = false;
            }
        }
    }

    let created = if !reused {
        if ifindex(&name).is_ok() {
            let _ = del_iface(ifindex(&name)?);
        }
        new_ap_vlan(ap, &name, ap_if, &ap_mac)?;
        link_up(ifindex(&name)?)?;
        true
    } else {
        false
    };

    let port_if = ifindex(&name)?;
    link_bridge(port_if, bridge)?;
    set_sta_vlan(ap_if, sta, port_if)?;
    Ok((name, created))
}

pub fn drop_port(name: &str) -> io::Result<()> {
    let idx = ifindex(name)?;
    del_iface(idx)
}

/// Resolve the running BSS interface that broadcasts `ssid`.
///
/// OpenWrt's ucode-based hostapd does not write `ssid=` into the runtime conf,
/// so the kernel is the only authoritative source: dump every nl80211
/// interface and match the SSID attribute.
///
/// The same SSID can legitimately run on both radios (or twice on one radio),
/// and picking the 2.4 GHz twin binds the 4-address port to a BSS that comes up
/// and carries nothing.  `want_5g` makes the choice band-aware; the band comes
/// from the hostapd runtime conf, the only file that records `hw_mode`.
pub fn find_bss_iface(ssid: &str, want_5g: bool) -> Option<String> {
    let mut nl = Genl::open().ok()?;
    let replies = nl.transact(nl.family, CMD_GET_INTERFACE,
                              NLM_F_REQUEST | NLM_F_DUMP,
                              &Attrs::new()).ok()?;
    let mut cands: Vec<String> = Vec::new();
    for r in &replies {
        let mut name: Option<String> = None;
        let mut hit = false;
        for (ty, data) in parse_attrs(r) {
            match ty {
                ATTR_IFNAME => {
                    name = Some(String::from_utf8_lossy(data)
                        .trim_end_matches('\0').to_string());
                }
                ATTR_SSID => hit = data == ssid.as_bytes(),
                _ => {}
            }
        }
        if hit {
            if let Some(n) = name { cands.push(n); }
        }
    }
    if cands.is_empty() {
        return None;
    }
    if want_5g {
        if let Some(n) = cands.iter().find(|n| hostapd_band(n) == Some('a')) {
            return Some(n.clone());
        }
    }
    Some(cands.remove(0))
}

/// Band a running BSS was started on, as hostapd recorded it: `a` = 5 GHz,
/// `g` = 2.4 GHz.  Every BSS of one radio shares the file's `hw_mode`.
pub(crate) fn hostapd_band(ifname: &str) -> Option<char> {
    for e in fs::read_dir("/var/run").ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.starts_with("hostapd-") || !name.ends_with(".conf") {
            continue;
        }
        let Ok(text) = fs::read_to_string(e.path()) else { continue };
        let mine = text.lines().any(|l| {
            let l = l.trim();
            l.strip_prefix("interface=") == Some(ifname)
                || l.strip_prefix("bss=") == Some(ifname)
        });
        if !mine {
            continue;
        }
        for l in text.lines() {
            if let Some(v) = l.trim().strip_prefix("hw_mode=") {
                return v.chars().next();
            }
        }
    }
    None
}

/// One running AP BSS exactly as the kernel reports it.
#[derive(Clone, Debug)]
pub struct ApBss {
    pub ifname: String,
    pub mac: [u8; 6],
    pub ssid: String,
    /// Operating frequency in MHz, 0 when nl80211 did not report one.
    pub freq: u32,
}

impl ApBss {
    /// `"5g"` / `"24g"` from the operating frequency, falling back to the
    /// hostapd runtime conf when nl80211 reported no frequency.
    pub fn band(&self) -> &'static str {
        if self.freq >= 4000 { return "5g"; }
        if self.freq > 0 { return "24g"; }
        if hostapd_band(&self.ifname) == Some('a') { "5g" } else { "24g" }
    }

    pub fn is_5g(&self) -> bool { self.band() == "5g" }

    /// 802.11 channel number, 0 when the frequency is unknown.
    pub fn channel(&self) -> u32 { freq_to_channel(self.freq) }

    /// True when this is ZTE's hidden 4-address backhaul BSS.
    ///
    /// ZTE marks it by setting the locally-administered bit on the BSSID.
    /// Verified on all three devices in this mesh: G1612 `ca:98:28:bd:0e:51`,
    /// G100 `22:20:51:b2:6b:f6` and this box `9a:1e:89:3b:24:22` all have
    /// byte0 & 0x02, while every fronthaul BSSID (`c8:..:50`, `c8:..:51`,
    /// `20:20:51:82:6b:f5/f6`, `98:1e:89:3b:24:21/22`) does not.  The
    /// `CUC-Mesh` SSID prefix is the secondary signal.
    pub fn is_backhaul(&self) -> bool {
        self.mac[0] & 0x02 != 0 || self.ssid.starts_with("CUC-Mesh")
    }
}

pub fn freq_to_channel(freq: u32) -> u32 {
    match freq {
        0 => 0,
        2412..=2472 => (freq - 2407) / 5,
        2484 => 14,
        5000..=5895 => (freq - 5000) / 5,
        5950..=7115 => (freq - 5950) / 5 + 2,
        _ => 0,
    }
}

/// Every AP-mode nl80211 interface with its real BSSID, SSID and frequency.
///
/// This is the only authoritative source for our own BSSIDs.  The controller
/// used to derive them from the AL MAC with a hard-coded heuristic, which
/// produced BSSIDs that do not exist on the air and dropped the configured
/// backhaul SSID entirely -- 0x8013 advertised `9a:1e:99:3b:24:21/22` (real:
/// `9a:1e:89:3b:24:22`) and a backhaul SSID of `ZTE-MESH-2.4G-Mesh` instead of
/// the configured `CUC-Mesh893B2420`.
///
/// Returns an empty vector when nl80211 is unavailable (no wifi, no
/// permissions); callers must fall back to `map1905::local_bssids`.
pub fn ap_bss_list() -> Vec<ApBss> {
    let Ok(mut nl) = Genl::open() else { return Vec::new(); };
    let Ok(replies) = nl.transact(nl.family, CMD_GET_INTERFACE,
                                  NLM_F_REQUEST | NLM_F_DUMP, &Attrs::new()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in &replies {
        let mut ifname = String::new();
        let mut mac = [0u8; 6];
        let mut have_mac = false;
        let mut ssid = String::new();
        let mut freq = 0u32;
        let mut iftype = u32::MAX;
        for (ty, data) in parse_attrs(r) {
            match ty {
                ATTR_IFNAME => {
                    ifname = String::from_utf8_lossy(data).trim_end_matches('\0').to_string();
                }
                ATTR_MAC if data.len() >= 6 => {
                    mac.copy_from_slice(&data[..6]);
                    have_mac = true;
                }
                ATTR_SSID => ssid = String::from_utf8_lossy(data).to_string(),
                ATTR_WIPHY_FREQ if data.len() >= 4 => {
                    freq = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                }
                ATTR_IFTYPE if data.len() >= 4 => {
                    iftype = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                }
                _ => {}
            }
        }
        // AP_VLAN ports (iftype 4) share the parent BSSID and carry no SSID of
        // their own; only real AP interfaces (iftype 3) are BSSes.
        if iftype != IFTYPE_AP || !have_mac || ifname.is_empty() { continue; }
        out.push(ApBss { ifname, mac, ssid, freq });
    }
    out.sort_by(|a, b| a.ifname.cmp(&b.ifname));
    out
}

/// Station count for one AP interface, 0 when the dump fails.
pub fn ap_station_count(ifname: &str) -> i64 {
    station_macs(ifname).map(|v| v.len() as i64).unwrap_or(0)
}
