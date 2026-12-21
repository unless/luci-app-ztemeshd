//! Raw AF_PACKET Ethernet socket for IEEE 1905.1 / Multi-AP CMDU frames.
//!
//! No external crates: the few libc entry points are declared directly, and the
//! interface index / MAC are read from sysfs.  Runs as root on OpenWrt.

use std::fs;
use std::io;
use std::os::raw::{c_int, c_long, c_uchar, c_ushort, c_void};

pub const ETH_P_1905: u16 = 0x893a;
pub const MCAST_1905: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x13];

const AF_PACKET: c_int = 17;
const SOCK_RAW: c_int = 3;
const SOL_SOCKET: c_int = 1;
const SO_RCVTIMEO: c_int = 20;
const SOL_PACKET: c_int = 263;
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_MR_MULTICAST: c_ushort = 0;
const PACKET_MR_PROMISC: c_ushort = 1;

#[repr(C)]
struct PacketMreq {
    mr_ifindex: c_int,
    mr_type: c_ushort,
    mr_alen: c_ushort,
    mr_address: [c_uchar; 8],
}

/// Join the 1905 multicast group (01:80:c2:00:00:13) and enable promiscuous
/// receive.  Agent Topology Discovery / AP Autoconf Search frames go to that
/// group address; without membership a protocol-bound raw socket may never see
/// them, which would leave the controller deaf to cold-join attempts.
fn add_membership(fd: c_int, ifindex: c_int, kind: c_ushort, addr: &[u8; 6]) {
    let mut a = [0u8; 8];
    a[..6].copy_from_slice(addr);
    let req = PacketMreq { mr_ifindex: ifindex, mr_type: kind, mr_alen: 6, mr_address: a };
    unsafe {
        setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                   &req as *const PacketMreq as *const c_void,
                   std::mem::size_of::<PacketMreq>() as u32);
    }
}

#[repr(C)]
struct SockAddrLl {
    sll_family: c_ushort,
    sll_protocol: c_ushort,
    sll_ifindex: c_int,
    sll_hatype: c_ushort,
    sll_pkttype: c_uchar,
    sll_halen: c_uchar,
    sll_addr: [c_uchar; 8],
}

#[repr(C)]
struct TimeVal {
    tv_sec: c_long,
    tv_usec: c_long,
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: usize,
        flags: c_int,
        addr: *mut c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn close(fd: c_int) -> c_int;
}

fn htons(x: u16) -> u16 { x.to_be() }

fn sockaddr(ifindex: i32, mac: &[u8; 6]) -> SockAddrLl {
    let mut addr = [0u8; 8];
    addr[..6].copy_from_slice(mac);
    SockAddrLl {
        sll_family: AF_PACKET as c_ushort,
        sll_protocol: htons(ETH_P_1905),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: addr,
    }
}

pub struct RawSocket {
    fd: c_int,
    pub ifname: String,
    pub ifindex: i32,
    pub mac: [u8; 6],
}

impl RawSocket {
    pub fn open(ifname: &str) -> io::Result<RawSocket> {
        let base = format!("/sys/class/net/{ifname}");
        let ifindex: i32 = fs::read_to_string(format!("{base}/ifindex"))?
            .trim().parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ifindex"))?;
        let text = fs::read_to_string(format!("{base}/address"))?;
        let mut mac = [0u8; 6];
        for (i, part) in text.trim().split(':').take(6).enumerate() {
            mac[i] = u8::from_str_radix(part, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad MAC"))?;
        }
        let fd = unsafe { socket(AF_PACKET, SOCK_RAW, htons(ETH_P_1905) as c_int) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut me = sockaddr(ifindex, &mac);
        me.sll_protocol = htons(ETH_P_1905);
        let rc = unsafe {
            bind(
                fd,
                &me as *const SockAddrLl as *const c_void,
                std::mem::size_of::<SockAddrLl>() as u32,
            )
        };
        if rc < 0 {
            unsafe { close(fd); }
            return Err(io::Error::last_os_error());
        }
        add_membership(fd, ifindex, PACKET_MR_MULTICAST, &MCAST_1905);
        add_membership(fd, ifindex, PACKET_MR_PROMISC, &MCAST_1905);
        let tv = TimeVal { tv_sec: 0, tv_usec: 200_000 };
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &tv as *const TimeVal as *const c_void,
                std::mem::size_of::<TimeVal>() as u32,
            )
        };
        Ok(RawSocket { fd, ifname: ifname.to_string(), ifindex, mac })
    }

    /// Send a complete Ethernet frame (dst/src/ethertype included).  Frames shorter
    /// than the 60-byte minimum are padded, otherwise switches may drop them.
    pub fn send(&self, frame: &[u8], dst: &[u8; 6]) -> io::Result<()> {
        let mut buf = frame.to_vec();
        if buf.len() < 60 { buf.resize(60, 0); }
        let target = sockaddr(self.ifindex, dst);
        let n = unsafe {
            sendto(
                self.fd,
                buf.as_ptr() as *const c_void,
                buf.len(),
                0,
                &target as *const SockAddrLl as *const c_void,
                std::mem::size_of::<SockAddrLl>() as u32,
            )
        };
        if n < 0 { return Err(io::Error::last_os_error()); }
        if n as usize != buf.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short frame write"));
        }
        Ok(())
    }

    /// One received 1905 frame, or None when the 200 ms receive timeout expires.
    pub fn recv(&self) -> io::Result<Option<Vec<u8>>> {
        let mut buf = [0u8; 2048];
        let n = unsafe {
            recvfrom(
                self.fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.kind() {
                // SO_RCVTIMEO expired: no frame this round, not an error.
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Ok(None),
                // EINTR.  A signal interrupted the blocking recvfrom -- in
                // practice SIGCHLD from the housekeeping thread's short-lived
                // `bridge` / `brctl` / `ip` children, which are forked every
                // couple of seconds.  Nothing was lost: the frame stays queued
                // in the socket buffer and the very next recvfrom() returns it.
                // Treating this as an error used to cost a 300 ms sleep plus a
                // syslog line every tick, which both threw away ~15 % of the
                // receive duty cycle and flushed the log ring buffer.
                io::ErrorKind::Interrupted => Ok(None),
                _ => Err(e),
            };
        }
        let n = n as usize;
        if n < 22 || buf[12] != 0x89 || buf[13] != 0x3a { return Ok(None); }
        Ok(Some(buf[..n].to_vec()))
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        unsafe { close(self.fd); }
    }
}

pub fn mac_text(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 { return None; }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}
