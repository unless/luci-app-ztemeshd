//! IEEE 1905.1 / Multi-AP CMDU codec and the frames an OpenWrt controller emits.
//!
//! Layout (all multi-byte integers big endian):
//!   Ethernet  dst[6] src[6] ethertype[2]=0x893a
//!   CMDU      version[1]=0 reserved[1]=0 type[2] message_id[2] fragment[1] flags[1]
//!   TLVs      type[1] length[2] value[length] ...  (type 0 = end of message)
//! ZTE Vendor TLV 0x0b = OUI 00:19:c6 + 3 header bytes + sub-TLVs [type(1) len(2) value].

use crate::rawsock::{mac_text, MCAST_1905};

pub const ETHER_1905: [u8; 2] = [0x89, 0x3a];
pub const ZTE_OUI: [u8; 3] = [0x00, 0x19, 0xc6];
pub const FLAG_LAST_FRAGMENT: u8 = 0x80;
pub const FLAG_RELAY: u8 = 0x40;

// CMDU message types (recovered from the reference capture tooling).
pub const TOPO_DISCOVERY: u16 = 0x0000;
pub const TOPO_NOTIFICATION: u16 = 0x0001;
pub const TOPO_QUERY: u16 = 0x0002;
pub const TOPO_RESPONSE: u16 = 0x0003;
pub const VENDOR_SPECIFIC: u16 = 0x0004;
pub const AP_AUTOCONF_SEARCH: u16 = 0x0007;
pub const AP_AUTOCONF_RESPONSE: u16 = 0x0008;
pub const AP_AUTOCONF_WSC: u16 = 0x0009;
pub const AP_AUTOCONF_RENEW: u16 = 0x000a;
pub const LINK_METRIC_QUERY: u16 = 0x0005;
pub const LINK_METRIC_RESPONSE: u16 = 0x0006;
pub const HIGHER_LAYER_QUERY: u16 = 0x000d;
pub const HIGHER_LAYER_RESPONSE: u16 = 0x000e;
pub const ACK: u16 = 0x8000;
pub const AP_CAP_QUERY: u16 = 0x8001;
pub const AP_CAP_REPORT: u16 = 0x8002;
pub const POLICY_CONFIG_REQ: u16 = 0x8003;
pub const CHAN_PREF_QUERY: u16 = 0x8004;
pub const CHAN_PREF_REPORT: u16 = 0x8005;
pub const CHAN_SEL_REQ: u16 = 0x8006;
pub const CHAN_SEL_RESP: u16 = 0x8007;
pub const OPER_CHAN_REPORT: u16 = 0x8008;
pub const CLIENT_CAP_QUERY: u16 = 0x8009;
pub const CLIENT_CAP_REPORT: u16 = 0x800a;
pub const AP_METRICS_QUERY: u16 = 0x800b;
pub const AP_METRICS_RESP: u16 = 0x800c;
pub const COMBINED_METRICS: u16 = 0x8013;
pub const CLIENT_STEERING_REQ: u16 = 0x8014;
/// Client Steering BTM Report (agent -> controller): carries TLV 0x9e with the
/// outcome of a BTM steering attempt (source BSSID, STA MAC, status, target).
pub const CLIENT_STEERING_BTM_REPORT: u16 = 0x8015;
pub const CLIENT_ASSOC_CONTROL_REQ: u16 = 0x8016;
pub const TUNNELED: u16 = 0x8026;

// TLV types.
pub const T_EOM: u8 = 0x00;
pub const T_AL_MAC: u8 = 0x01;
pub const T_MAC: u8 = 0x02;
pub const T_DEV_INFO: u8 = 0x03;
// IEEE 1905.1 Neighbor List (0x07): each device reports the AL/radio MACs of
// its direct 1905 neighbors.  This is the vantage point that reveals a child
// whose backhaul runs through another child (multi-hop cascade).
pub const T_NEIGHBOR_LIST: u8 = 0x07;
// IEEE 1905.1 link-metric TLVs.  These four were missing from this table (it
// jumped straight from 0x07 to 0x0b), which is why our 0x0006 Link Metric
// Response was a bare End-Of-Message while both G100 and G1612 answer with
// 645 / 301 bytes of real metrics.  Numbers cross-checked against two live
// devices: G100's 0x0005 carries TLV 0x08 = `00 02`, and its 0x0006 carries
// TLV 0x09 (41 B) x2 + TLV 0x0a (35 B) x2.
pub const T_LINK_METRIC_QUERY: u8 = 0x08;
pub const T_TRANSMITTER_LINK_METRIC: u8 = 0x09;
pub const T_RECEIVER_LINK_METRIC: u8 = 0x0a;
pub const T_VENDOR: u8 = 0x0b;
pub const T_TOPO_CHANGE_NOTIFY: u8 = 0x0c;
pub const T_SEARCHED_ROLE: u8 = 0x0d;
pub const T_AUTOCONF_BAND: u8 = 0x0e;
pub const T_SUPPORTED_ROLE: u8 = 0x0f;
pub const T_SUPPORTED_BAND: u8 = 0x10;
pub const T_WSC: u8 = 0x11;
pub const T_DEVICE_IDENT: u8 = 0x15;
pub const T_IPV4: u8 = 0x17;
/// ZTE client list TLV, carried in every agent's `0x0003` Vendor Specific CMDU.
/// Unlike 0x84 it lists **wired** terminals as well as Wi-Fi ones, and it is
/// the only protocol-level way to tell which node a terminal hangs off when
/// several agents share one controller bridge port (cascade).  See
/// [`client_pairs`].
pub const T_CLIENT_PAIRS: u8 = 0x06;
pub const T_SUPPORTED_SERVICE: u8 = 0x80;
pub const T_SEARCHED_SERVICE: u8 = 0x81;
pub const T_AP_RADIO_ID: u8 = 0x82;
pub const T_AP_OPER_BSS: u8 = 0x83;
pub const T_ASSOC_CLIENTS: u8 = 0x84;
pub const T_AP_RADIO_CAPS: u8 = 0x85;
pub const T_STEERING_POLICY: u8 = 0x89;
pub const T_METRIC_REPORT_POLICY: u8 = 0x8a;
pub const T_CHAN_PREF: u8 = 0x8b;
pub const T_TX_POWER_LIMIT: u8 = 0x8d;
pub const T_CHAN_SEL_RESP: u8 = 0x8e;
pub const T_OPER_CHAN_REPORT: u8 = 0x8f;
pub const T_CLIENT_INFO: u8 = 0x90;
pub const T_AP_METRIC_QUERY: u8 = 0x93;
pub const T_AP_METRICS: u8 = 0x94;
pub const T_STA_MAC_TYPE: u8 = 0x95;
pub const T_ASSOC_STA_LINK: u8 = 0x96;
pub const T_STEERING_REQ: u8 = 0x9b;
pub const T_ASSOC_CONTROL: u8 = 0x9d;
/// Steering BTM Report TLV (Multi-AP 17.2.33):
///   BSSID[6] STA MAC[6] status(1) [target BSSID[6]]
pub const T_STEERING_BTM_REPORT: u8 = 0x9e;
pub const T_AP_CAPABILITY: u8 = 0xa1;
pub const T_MULTIAP_PROFILE: u8 = 0xb3;
pub const T_DEVICE_INVENTORY: u8 = 0xd4;

pub const RADIO_24G: [u8; 6] = *b"MAP24G";
pub const RADIO_5G: [u8; 6] = *b"MAP5GL";

/// The factory controller's ZTE Vendor Specific TLV, captured byte-for-byte
/// from a real G100S cold join (164 bytes: 6-byte header, sub-TLV 0x40 with the
/// device identity, sub-TLV 0x41).  Reusing it keeps agents from treating the
/// Rust controller as a stranger when the original master becomes an agent.
pub const ZTE_VENDOR_IDENTITY_HEX: &str = concat!(
    "0019c60200094000953031464646464646464630313146464632335a54454744",
    "4234424135344641320000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000947313030532d472d43035a54450000000000004100",
    "03030200"
);

fn hex_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2)
        .map(|i| {
            let hi = (b[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (b[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
            (hi << 4) | lo
        })
        .collect()
}

/// Full controller identity used in Topology Discovery / Topology Response
/// (186 bytes: sub-TLV 0x40 with 171 bytes, then 0x41).  The shorter 164-byte
/// variant above is what the factory puts into 0x0008 and the last 0x0009
/// fragment.  Captured from frame 8 of golden-coldjoin.pcap.
pub const ZTE_VENDOR_TOPO_HEX: &str = concat!(
    "0019c60200094000ab3031464646464646464630313146464632335a54454744",
    "4234424135344641320000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000a56322e302e3550365432035a54450947313030532d47",
    "2d43000c5a544547444234424135344600000000410003030200"
);

pub fn zte_identity_vendor() -> Tlv { tlv(T_VENDOR, hex_decode(ZTE_VENDOR_IDENTITY_HEX)) }
pub fn zte_topo_vendor() -> Tlv { tlv(T_VENDOR, hex_decode(ZTE_VENDOR_TOPO_HEX)) }

/// 国内版中兴固件的市场码（`P1905ComCfg.MarketSign`）。
const ZTE_MARKET_SIGN: &[u8] = b"8000";

/// Agent-mode identity.  The factory controller constants above carry the
/// *master's* serial (`ZTEGDB4BA54FA2`) and model (`G100S-G-C`).  When our
/// OpenWrt agent broadcasts Topology Notification with that identity, the
/// master sees a frame claiming to be itself and de-duplicates it out of the
/// topology view -- the node never appears in the mesh diagram.  Derive a
/// distinct serial from our own AL MAC and use an agent-style model name so
/// the master records us as a separate child.
///
/// Wire layout is the factory 164-byte vendor TLV; only the serial (sub 0x40
/// offset 0..32), model (sub 0x40 offset 130..139) and market sign change.
pub fn zte_agent_vendor(al: &[u8; 6]) -> Tlv {
    let mut v = hex_decode(ZTE_VENDOR_IDENTITY_HEX);
    // sub 0x40: header at 6..9, value at 9..158 (149 bytes).
    // serial = "01FFFFFFFF011FFF2ZTE" + all 12 hex chars of our AL MAC,
    // ASCII (20 + 12 = 32 bytes).  Every MAC byte must influence the serial
    // so two agents on the same LAN can never de-duplicate into one node.
    let mac_hex: String = al.iter().map(|b| format!("{b:02X}")).collect();
    let serial = format!("01FFFFFFFF011FFF2ZTE{}", mac_hex);
    let sb = serial.as_bytes();
    v[9..9 + sb.len()].copy_from_slice(sb); // 32 bytes exactly
    // model = "OpenWrt" padded to the 9-byte slot the factory uses.
    let model = b"OpenWrt  ";
    v[9 + 130..9 + 139].copy_from_slice(model);
    // 市场码：主控开启"自组网 V2"（P1905ComCfg.Enable/MarketConfEn）时会比对它，
    // 缺失则以 reason 2 丢弃我们的所有 1905 帧（BE7200 Pro+ 实测）。
    v[9 + 143] = ZTE_MARKET_SIGN.len() as u8;
    v.splice(9 + 144..9 + 144, ZTE_MARKET_SIGN.iter().copied());
    v[8] += ZTE_MARKET_SIGN.len() as u8; // 子 TLV 0x40 的长度低字节
    tlv(T_VENDOR, v)
}

pub fn cmdu_name(t: u16) -> &'static str {
    match t {
        TOPO_DISCOVERY => "TopologyDiscovery",
        TOPO_NOTIFICATION => "TopologyNotification",
        TOPO_QUERY => "TopologyQuery",
        TOPO_RESPONSE => "TopologyResponse",
        LINK_METRIC_QUERY => "LinkMetricQuery",
        LINK_METRIC_RESPONSE => "LinkMetricResponse",
        VENDOR_SPECIFIC => "VendorSpecific",
        AP_AUTOCONF_SEARCH => "APAutoconfSearch",
        AP_AUTOCONF_RESPONSE => "APAutoconfResponse",
        AP_AUTOCONF_WSC => "APAutoconfWSC",
        AP_AUTOCONF_RENEW => "APAutoconfRenew",
        HIGHER_LAYER_QUERY => "HigherLayerQuery",
        HIGHER_LAYER_RESPONSE => "HigherLayerResponse",
        ACK => "Ack",
        AP_CAP_QUERY => "APCapQuery",
        AP_CAP_REPORT => "APCapReport",
        POLICY_CONFIG_REQ => "PolicyConfigReq",
        CHAN_PREF_QUERY => "ChanPrefQuery",
        CHAN_PREF_REPORT => "ChanPrefReport",
        CHAN_SEL_REQ => "ChannelSelectRequest",
        CHAN_SEL_RESP => "ChannelSelectResponse",
        OPER_CHAN_REPORT => "OperatingChannelReport",
        CLIENT_CAP_QUERY => "ClientCapQuery",
        CLIENT_CAP_REPORT => "ClientCapReport",
        AP_METRICS_QUERY => "APMetricsQuery",
        AP_METRICS_RESP => "APMetricsResponse",
        COMBINED_METRICS => "CombinedInfraMetrics",
        CLIENT_STEERING_REQ => "ClientSteeringRequest",
        CLIENT_STEERING_BTM_REPORT => "ClientSteeringBtmReport",
        CLIENT_ASSOC_CONTROL_REQ => "ClientAssocControlRequest",
        TUNNELED => "Tunneled",
        _ => "Unknown",
    }
}

#[derive(Clone, Debug)]
pub struct Tlv {
    pub kind: u8,
    pub value: Vec<u8>,
}

pub fn tlv(kind: u8, value: Vec<u8>) -> Tlv { Tlv { kind, value } }
pub fn eom() -> Tlv { Tlv { kind: T_EOM, value: Vec::new() } }

#[derive(Clone, Debug)]
pub struct Frame {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub msg_type: u16,
    pub msg_id: u16,
    pub fragment: u8,
    pub flags: u8,
    pub tlvs: Vec<Tlv>,
}

impl Frame {
    /// Parse one 1905 CMDU frame, rejecting malformed input with a reason.
    ///
    /// Rules:
    ///  * Ethernet II + ethertype 0x893a + 8-byte CMDU header minimum;
    ///  * MessageVersion 0 (ZTE) or 1 (standard 1905.1) accepted; other
    ///    versions rejected.  The old parser silently dropped version 1;
    ///  * every TLV must declare a length that fits inside the frame.  A TLV
    ///    running past the buffer is a malformed frame, not "end of TLVs" --
    ///    the old parser silently kept the partial prefix;
    ///  * bytes after End-Of-Message must be zero Ethernet padding (frames
    ///    shorter than 60 bytes are padded on the wire).  Any other trailing
    ///    bytes mean the TLV stream desynchronised.
    pub fn parse_checked(bytes: &[u8]) -> Result<Frame, String> {
        if bytes.len() < 22 {
            return Err(format!("short frame ({} bytes, need >= 22)", bytes.len()));
        }
        if bytes[12..14] != ETHER_1905 {
            return Err(format!("unexpected ethertype {:02x}{:02x}", bytes[12], bytes[13]));
        }
        if bytes[14] > 1 {
            return Err(format!("unsupported 1905 message version {}", bytes[14]));
        }
        let mut dst = [0u8; 6];
        let mut src = [0u8; 6];
        dst.copy_from_slice(&bytes[0..6]);
        src.copy_from_slice(&bytes[6..12]);
        let mut f = Frame {
            dst,
            src,
            msg_type: u16::from_be_bytes([bytes[16], bytes[17]]),
            msg_id: u16::from_be_bytes([bytes[18], bytes[19]]),
            fragment: bytes[20],
            flags: bytes[21],
            tlvs: Vec::new(),
        };
        let mut at = 22;
        while at < bytes.len() {
            if at + 3 > bytes.len() {
                // Ethernet padding after a message that omitted EOM.
                if bytes[at..].iter().all(|b| *b == 0) { break; }
                return Err(format!("truncated TLV header at offset {at}"));
            }
            let kind = bytes[at];
            let len = u16::from_be_bytes([bytes[at + 1], bytes[at + 2]]) as usize;
            at += 3;
            if at + len > bytes.len() {
                return Err(format!(
                    "TLV 0x{kind:02x} length {len} overruns frame at offset {}", at - 3));
            }
            f.tlvs.push(tlv(kind, bytes[at..at + len].to_vec()));
            at += len;
            if kind == T_EOM { break; }
        }
        if at < bytes.len() && bytes[at..].iter().any(|b| *b != 0) {
            return Err(format!(
                "{} trailing non-zero byte(s) after EOM", bytes.len() - at));
        }
        Ok(f)
    }

    /// Lenient compatibility wrapper for callers/tests that only need
    /// "parsed or not".  New RX paths should use `parse_checked` so malformed
    /// frames can be counted and logged instead of vanishing silently.
    pub fn parse(bytes: &[u8]) -> Option<Frame> {
        Self::parse_checked(bytes).ok()
    }

    /// Serialise, refusing to build a frame that cannot be expressed on the
    /// wire.  A TLV value longer than 65535 bytes does not fit the 16-bit
    /// length field; `bytes()` used to cast the length with `as u16` and then
    /// append the *full* value, producing a CMDU whose TLV stream no longer
    /// parses -- every TLV after the oversized one was silently dropped by the
    /// receiver.  Callers that transmit must use this and surface the error.
    pub fn try_bytes(&self, with_eom: bool) -> Result<Vec<u8>, String> {
        for t in &self.tlvs {
            if t.value.len() > 0xffff {
                return Err(format!(
                    "TLV 0x{:02x} value is {} bytes, which does not fit the 16-bit length field",
                    t.kind, t.value.len()));
            }
        }
        Ok(self.bytes(with_eom))
    }

    pub fn bytes(&self, with_eom: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(&self.src);
        out.extend_from_slice(&ETHER_1905);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&self.msg_type.to_be_bytes());
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.push(self.fragment);
        out.push(self.flags);
        for t in &self.tlvs {
            // Truncate the value *together with* the declared length so the
            // frame stays self-consistent.  `try_bytes()` rejects this case
            // outright; this is only the last-resort path for the golden-frame
            // self-test, which never builds an oversized TLV.
            let v = if t.value.len() > 0xffff { &t.value[..0xffff] } else { &t.value[..] };
            out.push(t.kind);
            out.extend_from_slice(&(v.len() as u16).to_be_bytes());
            out.extend_from_slice(v);
        }
        if with_eom { out.extend_from_slice(&[0, 0, 0]); }
        if out.len() < 60 { out.resize(60, 0); }
        out
    }

    pub fn get(&self, kind: u8) -> Option<&Tlv> { self.tlvs.iter().find(|t| t.kind == kind) }
    pub fn get_all(&self, kind: u8) -> Vec<&Tlv> { self.tlvs.iter().filter(|t| t.kind == kind).collect() }
    pub fn al_mac(&self) -> Option<[u8; 6]> {
        let v = &self.get(T_AL_MAC)?.value;
        if v.len() < 6 { return None; }
        let mut m = [0u8; 6];
        m.copy_from_slice(&v[..6]);
        Some(m)
    }
    pub fn wsc(&self) -> Option<&[u8]> { Some(&self.get(T_WSC)?.value) }
    pub fn radio_id(&self) -> Option<[u8; 6]> {
        for k in [T_AP_RADIO_ID, T_AP_RADIO_CAPS] {
            if let Some(t) = self.get(k) {
                if t.value.len() >= 6 {
                    let mut r = [0u8; 6];
                    r.copy_from_slice(&t.value[..6]);
                    return Some(r);
                }
            }
        }
        None
    }
    pub fn describe(&self) -> String {
        format!("{} mid=0x{:04x} src={} dst={} fl=0x{:02x} tlvs={}",
            cmdu_name(self.msg_type), self.msg_id, mac_text(&self.src),
            mac_text(&self.dst), self.flags, self.tlvs.len())
    }
}

fn base(dst: [u8; 6], src: [u8; 6], msg_type: u16, msg_id: u16, tlvs: Vec<Tlv>) -> Frame {
    Frame { dst, src, msg_type, msg_id, fragment: 0, flags: FLAG_LAST_FRAGMENT, tlvs }
}

// ------------------------------------------------------------------ TLV builders

pub fn tlv_al_mac(mac: &[u8; 6]) -> Tlv { tlv(T_AL_MAC, mac.to_vec()) }
pub fn tlv_mac(mac: &[u8; 6]) -> Tlv { tlv(T_MAC, mac.to_vec()) }
pub fn tlv_supported_service(services: &[u8]) -> Tlv {
    let mut v = vec![services.len() as u8];
    v.extend_from_slice(services);
    tlv(T_SUPPORTED_SERVICE, v)
}
pub fn tlv_multiap_profile(profile: u8) -> Tlv { tlv(T_MULTIAP_PROFILE, vec![profile]) }

/// ZTE vendor container: 3-byte OUI, 3-byte header, then [type(1) len(2) value].
pub fn tlv_vendor_zte(header: [u8; 3], subs: &[(u8, Vec<u8>)]) -> Tlv {
    let mut v = Vec::new();
    v.extend_from_slice(&ZTE_OUI);
    v.extend_from_slice(&header);
    for (kind, value) in subs {
        v.push(*kind);
        v.extend_from_slice(&(value.len() as u16).to_be_bytes());
        v.extend_from_slice(value);
    }
    tlv(T_VENDOR, v)
}

pub fn vendor_subs(value: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    if value.len() < 6 || value[..3] != ZTE_OUI { return out; }
    let mut at = 6;
    while at + 3 <= value.len() {
        let kind = value[at];
        let len = u16::from_be_bytes([value[at + 1], value[at + 2]]) as usize;
        at += 3;
        if at + len > value.len() { break; }
        out.push((kind, value[at..at + len].to_vec()));
        at += len;
    }
    out
}

// ------------------------------------------------------- controller -> agent frames

/// Periodic "I am a 1905 device" announcement.  Agent discovery starts here.
pub fn topology_discovery(src: &[u8; 6]) -> Frame {
    topology_discovery_mid(src, 0)
}

/// The factory increments the message id on every announcement.  A constant
/// mid=0 makes some agents treat later announcements as retransmissions.
pub fn topology_discovery_mid(src: &[u8; 6], mid: u16) -> Frame {
    base(MCAST_1905, *src, TOPO_DISCOVERY, mid, vec![
        tlv_al_mac(src), tlv_mac(src), zte_topo_vendor(), eom(),
    ])
}

/// agent 角色的 Topology Discovery：带自己的身份而不是主控的。
/// 主控凭 0x0000 建立链路邻居关系；只发 0x0001 的节点在 BE7200 上没有上级。
pub fn topology_discovery_agent(src: &[u8; 6], mid: u16) -> Frame {
    base(MCAST_1905, *src, TOPO_DISCOVERY, mid, vec![
        tlv_al_mac(src), tlv_mac(src), zte_agent_vendor(src), eom(),
    ])
}

/// Topology Notification (0x0001) broadcast by an agent when it joins or its
/// topology changes.  The factory controller builds its mesh topology map from
/// these announcements -- answering Topology Queries alone is not enough.  A
/// node that never announces stays invisible in the G100 web UI even though it
/// answers every query correctly.  Mirrors the frame a real child (`80:2d:...`)
/// sends on wire: AL MAC + ZTE identity vendor + EOM, multicast with relay.
pub fn topology_notification(src: &[u8; 6], mid: u16) -> Frame {
    Frame {
        dst: MCAST_1905,
        src: *src,
        msg_type: TOPO_NOTIFICATION,
        msg_id: mid,
        fragment: 0,
        flags: FLAG_LAST_FRAGMENT | FLAG_RELAY,
        tlvs: vec![tlv_al_mac(src), zte_agent_vendor(src), eom()],
    }
}

/// IEEE 1905.1 Topology Query carries no TLVs other than End Of Message.
/// The factory controller's 16 TopoQuery frames in the golden capture are all
/// exactly 60 bytes with a bare EOM; extra AL MAC / SupportedService TLVs there
/// are non-standard and some agents reject them.
pub fn topology_query(dst: &[u8; 6], src: &[u8; 6], mid: u16) -> Frame {
    base(*dst, *src, TOPO_QUERY, mid, vec![eom()])
}

/// Higher Layer Query is sent alongside every Topology Query.  The agent's
/// Higher Layer Response carries the IPv4 TLV we need for node reboot actions.
pub fn higher_layer_query(dst: &[u8; 6], src: &[u8; 6], mid: u16) -> Frame {
    base(*dst, *src, HIGHER_LAYER_QUERY, mid, vec![eom()])
}

/// Topology Response to an agent's Topology Query.  The factory's frame 16
/// carries Device Information, 1905 Neighbor, SupportedService(controller),
/// AP Operational BSS and the 186-byte identity vendor TLV.  We report one
/// Ethernet interface (our own AL MAC) and declare the Controller service.
pub fn topology_response(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                         neighbor: Option<&[u8; 6]>) -> Frame {
    let mut info = src.to_vec();
    info.push(1);                       // one local interface
    info.extend_from_slice(src);
    info.extend_from_slice(&[0x00, 0x01, 0x00]); // Ethernet, no extra info
    let mut tlvs = vec![tlv(T_DEV_INFO, info), tlv_supported_service(&[0x00])];
    if let Some(n) = neighbor {
        let mut v = src.to_vec();
        v.extend_from_slice(n);
        v.push(0x00);                   // one bridge / unassociated link
        tlvs.push(tlv(0x07, v));
    }
    tlvs.push(zte_topo_vendor());
    tlvs.push(eom());
    base(*dst, *src, TOPO_RESPONSE, mid, tlvs)
}

/// Topology Response as an **agent** (not a controller).  A real child's frame
/// (captured from G13420, `#46 80:2d:1a:70:8c:f0->... type=0003`) carries:
///   - Device Information (0x03) listing every local interface;
///   - SupportedService (0x80) = `01 01` (IEEE 1905 agent, not `00` controller);
///   - AP Operational BSS (0x83) describing our radios / SSIDs;
///   - Multi-AP Profile (0xb3) = `01`;
///   - the 164-byte ZTE identity vendor TLV.
///
/// `bss` is `(radio_id, bssid, ssid)` triples; pass an empty slice before WSC.
pub fn topology_response_agent(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                               bss: &[(String, [u8; 6], String)],
                               neighbors: &[[u8; 6]]) -> Frame {
    // Device Information: AL MAC + interface count + one 10-byte record per
    // interface (MAC, media type 0x09=WiFi / 0x00=Ethernet, status).
    let radios: Vec<(String, [u8; 6], String)> = bss.to_vec();
    let mut info = src.to_vec();
    info.push(1);                       // one local interface for now (AL MAC)
    info.extend_from_slice(src);
    info.extend_from_slice(&[0x00, 0x01, 0x00]); // Ethernet, connected
    let mut tlvs = vec![tlv(T_DEV_INFO, info), tlv_supported_service(&[0x01])];
    // 1905 Neighbor：缺少它时主控认为我们不可达，会把节点从拓扑中清掉。
    if !neighbors.is_empty() {
        let mut v = src.to_vec();
        for n in neighbors { v.extend_from_slice(n); v.push(0x00); }
        tlvs.push(tlv(0x07, v));
    }

    // AP Operational BSS: [radio count][radio id(6)][bss count(1)][bssid(6)][ssid len(1)][ssid]
    let mut groups: Vec<(String, Vec<([u8; 6], String)>)> = Vec::new();
    for (rid, bssid, ssid) in &radios {
        let g = if let Some(g) = groups.iter_mut().find(|g| g.0 == *rid) { g }
                else { groups.push((rid.clone(), Vec::new())); groups.last_mut().unwrap() };
        g.1.push((*bssid, ssid.clone()));
    }
    if !groups.is_empty() {
        let mut v = vec![groups.len() as u8];
        for (rid, list) in &groups {
            let mut ridb = [0u8; 6];
            let rb = rid.as_bytes();
            let n = rb.len().min(6);
            ridb[..n].copy_from_slice(&rb[..n]);
            v.extend_from_slice(&ridb);
            v.push(list.len() as u8);
            for (bssid, ssid) in list {
                v.extend_from_slice(bssid);
                let s = ssid.as_bytes();
                v.push(s.len().min(255) as u8);
                v.extend_from_slice(&s[..s.len().min(255)]);
            }
        }
        tlvs.push(tlv(T_AP_OPER_BSS, v));
    }
    tlvs.push(tlv_multiap_profile(1));
    tlvs.push(zte_agent_vendor(src));
    tlvs.push(eom());
    base(*dst, *src, TOPO_RESPONSE, mid, tlvs)
}

/// Higher Layer Response: AL MAC, 1905 profile, device identification,
/// IPv4 address and the identity vendor TLV.  The IPv4 TLV is what makes the
/// agent record our address as its 1905 peer.
pub fn higher_layer_response(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                             ip: &[u8; 4], version: &str) -> Frame {
    higher_layer_response_role(dst, src, mid, ip, version, false)
}

/// Same as `higher_layer_response`, but marks the sender as an IEEE 1905 agent
/// with a per-MAC identity (see `zte_agent_vendor`).  The master de-duplicates
/// nodes with identical vendor serials, so an agent must never reuse the
/// master's G100S identity.
pub fn higher_layer_response_agent(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                                   ip: &[u8; 4], version: &str) -> Frame {
    higher_layer_response_role(dst, src, mid, ip, version, true)
}

fn higher_layer_response_role(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                              ip: &[u8; 4], version: &str, as_agent: bool) -> Frame {
    let mut ident = vec![0u8; 192];
    let v = version.as_bytes();
    let n = v.len().min(192);
    ident[..n].copy_from_slice(&v[..n]);
    let mut ipv4 = vec![0x01u8];
    ipv4.extend_from_slice(src);
    ipv4.extend_from_slice(&[0x01, 0x01]);
    ipv4.extend_from_slice(ip);
    ipv4.extend_from_slice(&[0u8; 4]);
    base(*dst, *src, HIGHER_LAYER_RESPONSE, mid, vec![
        tlv_al_mac(src),
        tlv(0x1a, vec![0x01]),
        tlv(T_DEVICE_IDENT, ident),
        tlv(T_IPV4, ipv4),
        if as_agent { zte_agent_vendor(src) } else { zte_topo_vendor() },
        eom(),
    ])
}

/// Answer AP Autoconfiguration Search (0x0007).  `band`: 0 = 2.4 GHz, 1 = 5 GHz.
/// Wire shape is byte-for-byte the captured factory frame 45: SupportedRole,
/// SupportedBand, SupportedService(controller), ZTE identity vendor TLV (164
/// bytes), End Of Message.  No Multi-AP Profile TLV.
pub fn autoconfig_response(dst: &[u8; 6], src: &[u8; 6], mid: u16, band: u8) -> Frame {
    base(*dst, *src, AP_AUTOCONF_RESPONSE, mid, vec![
        tlv(T_SUPPORTED_ROLE, vec![0x00]),
        tlv(T_SUPPORTED_BAND, vec![band]),
        tlv_supported_service(&[0x00]),
        zte_identity_vendor(),
        eom(),
    ])
}

/// WSC M2 reply (CMDU 0x0009): WSC attribute list + the radio identifier the M1
/// carried, so the agent applies the profile to the right radio.
pub fn autoconfig_wsc_m2(dst: &[u8; 6], src: &[u8; 6], mid: u16, wsc: &[u8], radio: &[u8; 6]) -> Frame {
    let mut tlvs = vec![tlv(T_WSC, wsc.to_vec()), tlv(T_AP_RADIO_ID, radio.to_vec())];
    tlvs.push(zte_identity_vendor());
    tlvs.push(eom());
    base(*dst, *src, AP_AUTOCONF_WSC, mid, tlvs)
}

pub fn opclass_for(radio: usize, channel: i64) -> u8 {
    if radio == 0 { return 81; } // 2.4 GHz, 20 MHz
    match channel {
        x if x <= 48 => 115,
        x if x <= 64 => 118,
        x if x <= 144 => 121,
        x if x <= 161 => 124,
        _ => 125,
    }
}

/// Map a transmit power limit in dBm to the child's five power levels.
///
/// luci-app-zte-mesh (reference) documents the child behaviour as
/// "above 19 is full power, 16-19, 12-15, 8-11, below 8" for 2.4 GHz and
/// "above 21, 20-21, 16-19, 10-15, below 10" for 5 GHz.  Its own sender
/// (reference src/controller-packet.c, `controller_radio_select`) puts the raw
/// dBm into TLV 0x8d and expects the agent to round, so we do the same; this
/// helper only exists to explain a child's `WLANBase.TxPower` level.
pub fn power_level(radio: usize, dbm: i64) -> u8 {
    if radio == 0 {
        match dbm { x if x > 19 => 5, x if x >= 16 => 4, x if x >= 12 => 3, x if x >= 8 => 2, _ => 1 }
    } else {
        match dbm { x if x > 21 => 5, x if x >= 20 => 4, x if x >= 16 => 3, x if x >= 10 => 2, _ => 1 }
    }
}

/// Standard Multi-AP Channel Selection Request (0x8006) with Channel Preference
/// (0x8b) and optional Transmit Power Limit (0x8d).
///
/// `channel` follows the factory semantics: `-1` leaves the child's channel
/// alone (no 0x8b at all), `0` asks for **automatic channel selection**, and a
/// positive value pins that channel (the child also turns its auto-channel
/// switch off).  Channel 0 therefore *must* carry 0x8b with a channel byte of
/// 0x00 -- omitting the TLV (what this used to do) leaves the child on
/// whatever fixed channel it had, so "自动" silently did nothing.  Verified
/// against a real ZTE child: writing a channel also clears
/// `AutoChannelEnabled`, and only a channel-0 frame sets it back to 1.
pub fn channel_select_request(dst: &[u8; 6], src: &[u8; 6], mid: u16, radio: usize,
                              channel: i64, power: i64) -> Frame {
    let rid = if radio == 0 { RADIO_24G } else { RADIO_5G };
    let mut tlvs = Vec::new();
    if channel >= 0 {
        let mut v = Vec::new();
        v.extend_from_slice(&rid);
        v.push(1);
        v.push(opclass_for(radio, channel));
        v.push(1);
        v.push(channel as u8);
        v.push(14 << 4);
        tlvs.push(tlv(T_CHAN_PREF, v));
    }
    if power >= 0 {
        let mut v = Vec::new();
        v.extend_from_slice(&rid);
        // 0x8d carries EIRP in dBm, 0..30.  Measured on the G100S / G1612:
        // 27 dBm and above land as WLANBase.TxPower=1 (full power), 29 dBm on
        // 5 GHz as 2, 12 dBm as 3.  Values above 30 are ignored and the child
        // keeps its previous step, which is why a percentage used to look
        // like a no-op.
        v.push(power.clamp(0, 30) as u8);
        tlvs.push(tlv(T_TX_POWER_LIMIT, v));
    }
    tlvs.push(eom());
    base(*dst, *src, CHAN_SEL_REQ, mid, tlvs)
}

/// AP Metric Query (0x800b).  TLV 0x93 = {BSSID count, BSSID[n]}; a zero count
/// asks the agent to report every BSS.  The factory lists the four BSSIDs it
/// learned from the agent's AP Operational BSS TLV (golden frame 1: 0x93[25]).
pub fn ap_metrics_query_bss(dst: &[u8; 6], src: &[u8; 6], mid: u16, bssids: &[[u8; 6]]) -> Frame {
    let mut v = vec![bssids.len().min(255) as u8];
    for b in bssids.iter().take(255) { v.extend_from_slice(b); }
    base(*dst, *src, AP_METRICS_QUERY, mid, vec![tlv(T_AP_METRIC_QUERY, v), eom()])
}

pub fn ap_metrics_query(dst: &[u8; 6], src: &[u8; 6], mid: u16) -> Frame {
    ap_metrics_query_bss(dst, src, mid, &[])
}

/// AP Metrics Response (0x800c) as an agent.
///
/// The 9-byte form (BSSID + utilisation + station count) is legal per the
/// Multi-AP specification, but every ZTE device on the wire emits the 22-byte
/// form: the 9-byte prefix, a constant `0xf0` marker, then four 3-byte ESP
/// groups in AC_BK / AC_BE / AC_VI / AC_VO order (ESP info byte `f9 f8 fb fa`,
/// air-time fraction `0xff`), each prefixed by the operating class.  Verified
/// across 30 distinct 0x94 TLVs captured from G1612 and G100: the marker and
/// the four ESP bytes never vary, only utilisation, station count and the
/// operating class do.  Replying with the short form made us the only node in
/// the mesh whose 0x800c did not match the shape the factory controller parses.
pub fn ap_metrics_response(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                           metrics: &[([u8; 6], u8, u16, bool)]) -> Frame {
    let mut tlvs = Vec::new();
    for (bssid, util, stations, five) in metrics {
        let mut v = Vec::with_capacity(22);
        v.extend_from_slice(bssid);
        v.push(*util);
        v.extend_from_slice(&stations.to_be_bytes());
        v.push(0xf0);
        let class = operating_class(*five);
        for tail in [0xf9u8, 0xf8, 0xfb, 0xfa] {
            v.extend_from_slice(&[class, 0xff, tail]);
        }
        tlvs.push(tlv(T_AP_METRICS, v));
    }
    tlvs.push(eom());
    base(*dst, *src, AP_METRICS_RESP, mid, tlvs)
}

/// Operating class a ZTE device reported in its 22-byte 0x94, when present.
/// 0x0d = 2.4 GHz, 0x28 = 5 GHz.  Not used for our own band decisions (the
/// radio ID in 0x83 is authoritative); kept for diagnostics and for the
/// factory-comparison checklist.
pub fn ap_metrics_operating_class(value: &[u8]) -> Option<u8> {
    if value.len() >= 22 { Some(value[10]) } else { None }
}

/// ZTE Operating Channel Report TLV (0x8f).
///
/// Layout, cross-checked against G1612's live frame and against this file's
/// own golden constants:
///
/// ```text
/// radio ID (6, ASCII "MAP24G" / "MAP5GL")
/// entry count (1)
/// count x { operating class (1), current channel (1) }
/// channel utilisation (1)
/// ```
///
/// G1612 sent `4d4150323447 | 02 | 51 09 | 54 09 | 1b` = MAP24G, two entries
/// (class 81 / channel 9 and class 84 / channel 9), utilisation 27.  The golden
/// 2.4 GHz constant here is `02 | 51 0b | 54 0b | 14` (class 81/84, channel 11)
/// and the 5 GHz one is `01 | 73 30 | 1b` (class 115, channel 48) -- both fit
/// the same shape.  Note this is *not* the Multi-AP layout (which has no count
/// and carries utilisation + noise per entry).
pub fn operating_channel_report_tlv(value: &[u8])
    -> Option<([u8; 6], Vec<(u8, u8)>, u8)>
{
    if value.len() < 8 { return None; }
    let mut radio = [0u8; 6];
    radio.copy_from_slice(&value[..6]);
    let n = value[6] as usize;
    let mut entries = Vec::with_capacity(n);
    let mut at = 7usize;
    for _ in 0..n {
        if at + 2 > value.len() { break; }
        entries.push((value[at], value[at + 1]));
        at += 2;
    }
    if entries.is_empty() { return None; }
    Some((radio, entries, value.get(at).copied().unwrap_or(0)))
}

/// Band an IEEE 802.11 operating class belongs to, or `None` when unknown.
/// 81 / 83 / 84 are the global 2.4 GHz classes, 12/13/14 the legacy ones;
/// 115..=130 are the global 5 GHz classes.
pub fn operating_class_is_5g(class: u8) -> Option<bool> {
    match class {
        12 | 13 | 14 | 81 | 83 | 84 => Some(false),
        36..=68 | 115..=130 => Some(true),
        _ => None,
    }
}

/// IEEE 1905.1 Device Information TLV (0x03).
///
/// `AL MAC(6) + interface count(1) + N x [interface MAC(6) + media type(2) +
/// media specific info(1)]` -- 9 bytes per interface.  Verified against
/// G1612's 43-byte 0x03, which lists four interfaces: one with media type
/// 0x0001 (the bridge / Ethernet side, MAC `c9:98:28:bd:0e:50`) and three with
/// media type 0x0108 (the radios).  The 0x0001 entry is the MAC a ZTE device
/// puts into the "interface MAC of this device" field of 0x09 / 0x0a, which is
/// why it is not the AL MAC.
pub fn device_info(value: &[u8]) -> Option<([u8; 6], Vec<([u8; 6], u16, u8)>)> {
    if value.len() < 7 { return None; }
    let mut al = [0u8; 6];
    al.copy_from_slice(&value[..6]);
    let n = value[6] as usize;
    let mut ifaces = Vec::with_capacity(n);
    let mut at = 7usize;
    for _ in 0..n {
        if at + 9 > value.len() { break; }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&value[at..at + 6]);
        let media = u16::from_be_bytes([value[at + 6], value[at + 7]]);
        ifaces.push((mac, media, value[at + 8]));
        at += 9;
    }
    Some((al, ifaces))
}

/// Channel Selection Response (0x8007) as an agent.  One 0x8e TLV per radio:
/// radio id[6] + 7 reserved/config bytes + response code at index 6 (0=accept).
pub fn channel_select_response(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                               radios: &[([u8; 6], u8)]) -> Frame {
    let mut tlvs = Vec::new();
    for (rid, code) in radios {
        let mut v = rid.to_vec();
        v.extend_from_slice(&[0u8; 6]);
        v.push(*code);
        tlvs.push(tlv(T_CHAN_SEL_RESP, v));
    }
    tlvs.push(eom());
    base(*dst, *src, CHAN_SEL_RESP, mid, tlvs)
}

pub fn ack(dst: &[u8; 6], src: &[u8; 6], mid: u16) -> Frame {
    base(*dst, *src, ACK, mid, vec![eom()])
}

/// Operating Channel Report (0x8008) as an agent.  This is the frame that
/// unlocks the factory controller's ZTE private configuration phase: after
/// ACKing it the controller arms a 1 s timer and sends 0x8013 Combined
/// Infrastructure Metrics, which in turn makes the child start its 0x0004
/// vendor queries.  The 0x8f payloads below are copied byte-for-byte from the
/// golden G1612 cold-join capture (frames 21 and 33); the controller only
/// needs the radio id and the report to exist, not exact channel values.
pub fn operating_channel_report(dst: &[u8; 6], src: &[u8; 6], mid: u16, band: u8) -> Frame {
    let value = if band == 1 {
        // MAP5GL + opclass/channel/utilisation/noise from golden frame 33.
        hex_decode("4d415035474c0173301b")
    } else {
        // MAP24G + opclass/channel/utilisation/noise from golden frame 21.
        hex_decode("4d415032344702510b540b14")
    };
    base(*dst, *src, OPER_CHAN_REPORT, mid,
         vec![tlv(T_OPER_CHAN_REPORT, value), eom()])
}

/// Client Association Control Request (0x8016): ban / unban one station on all
/// BSSes of an agent.  `allow=false` blocks, `seconds=0` means until lifted.
/// The 0x9d control byte follows IEEE 1905.1: 0 = block, 1 = allow.  ZTE also
/// requires the AL MAC TLV (0x01) in front of 0x9d; without it the child
/// silently ignores the frame.
pub fn assoc_control_request(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                             client: &[u8; 6], bssid: &[u8; 6],
                             allow: bool, seconds: u16) -> Frame {
    assoc_control_request_multi(dst, src, mid, &[*client], bssid, allow, seconds)
}

/// Same as assoc_control_request but carries several STA MACs in one 0x9d TLV.
/// Used by the controller to clear a batch of previously-banned stations with
/// a single frame per (agent, BSSID) before re-applying the declarative list.
pub fn assoc_control_request_multi(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                                   clients: &[[u8; 6]], bssid: &[u8; 6],
                                   allow: bool, seconds: u16) -> Frame {
    let mut v = bssid.to_vec();
    v.push(if allow { 0x01 } else { 0x00 });
    v.extend_from_slice(&seconds.to_be_bytes());
    v.push(clients.len().min(255) as u8);
    for c in clients.iter().take(255) { v.extend_from_slice(c); }
    base(*dst, *src, CLIENT_ASSOC_CONTROL_REQ, mid,
         vec![tlv(T_AL_MAC, src.to_vec()), tlv(T_ASSOC_CONTROL, v), eom()])
}

/// Client Steering Request (0x8014): disassociation-imminent steering.
/// Carries 0x01 AL MAC + 0x90 Client Info + 0x9b Steering Request, in that
/// dissector-verified order.  The 0x9b layout follows IEEE 1905.1 exactly:
///
///   BSSID(6), flags(1), opportunity window u16, disassoc timer u16,
///   STA count(1), each STA MAC(6), target BSS count(1), each target {...}
///
/// The old builder omitted the STA-count byte and put the flags at the end,
/// so a dissector read the first MAC byte as the STA count (e.g. 0xfc = 252)
/// and the ZTE agent silently ignored the frame even though it ACKed it.
/// `flags = 0xc0` = mandate + BTM disassociation imminent (a hard kick).
/// `targets` are the candidate BSSIDs the controller knows about (BSSID,
/// operating class, channel).  An empty list lets the agent pick; ZTE .215
/// failed to fill a BTM target from its neighbour table alone, so the
/// controller should supply candidates explicitly.
pub fn client_steering_request(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                               client: &[u8; 6], bssid: &[u8; 6],
                               targets: &[([u8; 6], u8, u8)]) -> Frame {
    let mut v = bssid.to_vec();
    v.push(0xc0); // mandate + disassociation imminent
    v.extend_from_slice(&200u16.to_be_bytes()); // opportunity window (TUs)
    v.extend_from_slice(&100u16.to_be_bytes()); // disassociation timer (TBTTs)
    v.push(1);                       // STA count
    v.extend_from_slice(client);     // the one STA MAC
    v.push(targets.len().min(255) as u8);
    for (bss, opclass, channel) in targets.iter().take(255) {
        v.extend_from_slice(bss);
        v.push(*opclass);
        v.push(*channel);
    }
    let mut client_info = bssid.to_vec();
    client_info.extend_from_slice(client);
    base(*dst, *src, CLIENT_STEERING_REQ, mid,
         vec![tlv(T_AL_MAC, src.to_vec()), tlv(T_CLIENT_INFO, client_info),
              tlv(T_STEERING_REQ, v), eom()])
}

/// Decode a Client Association Control TLV (0x9d) from a 0x8016 frame.
/// Layout mirrors `assoc_control_request`: BSSID[6], allow flag, duration u16,
/// STA count, then one MAC per STA.  Returns `(bssid, allow, seconds, stas)`.
/// `allow=false` with `seconds=0` is "ban until lifted".
pub fn parse_assoc_control(v: &[u8]) -> Option<([u8; 6], bool, u16, Vec<[u8; 6]>)> {
    if v.len() < 14 { return None; }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&v[0..6]);
    let allow = v[6] != 0; // IEEE 1905.1: 0 = block, 1 = permit
    let seconds = u16::from_be_bytes([v[7], v[8]]);
    let count = v[9] as usize;
    if count == 0 || v.len() < 10 + count * 6 { return None; }
    let mut stas = Vec::with_capacity(count);
    for i in 0..count {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&v[10 + i * 6..16 + i * 6]);
        stas.push(mac);
    }
    Some((bssid, allow, seconds, stas))
}

/// Decode a Client Steering Request TLV (0x9b) from a 0x8014 frame.
/// Layout mirrors `client_steering_request`: BSSID[6], flags(1), window u16,
/// timer u16, STA count(1), each STA MAC[6], target count(1), ...
/// Returns `(bssid, flags, window, timer, first_sta_mac)`.  For a kick the
/// actionable datum is which station must be disassociated.
pub fn parse_steering_request(v: &[u8]) -> Option<([u8; 6], u8, u16, u16, [u8; 6])> {
    if v.len() < 18 { return None; }
    let count = v[11] as usize;
    if count == 0 || v.len() < 12 + count * 6 { return None; }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&v[0..6]);
    let flags = v[6];
    let opportunity = u16::from_be_bytes([v[7], v[8]]);
    let timer = u16::from_be_bytes([v[9], v[10]]);
    let mut sta = [0u8; 6];
    sta.copy_from_slice(&v[12..18]);
    Some((bssid, flags, opportunity, timer, sta))
}

/// Policy Configuration Request (0x8003): metric reporting policy + the ZTE
/// vendor policy container, byte-for-byte the factory layout from
/// FEATURE_MAP sections 1-3:
///
///   vendor TLV 0b: OUI 00:19:c6 | 02 00 07 |
///     4c[2]=0001  (802.11r bits, join-time value)
///     4a[12]      RoamRssiLmt 2.4/5/6G (3 x RCPI), RoamLoadLmt 2.4/5/6G
///                 (3 x 0x50 = 80%), AssocStaNumStart=0x0a, LoadRefuseTimes=0,
///                 LoadRefuseAgeTime u32 = 300
///     5a[1]       0 at join, 1 once the weak-signal kick (BTM) is enabled
///     4d[1]=01    compatibility version
///     60[2]       [P1905ComCfg.Enable, MarketConfEn] (`0101`, or `0001` with
///                 MESH compatible on)
///
/// RCPI = 2 x (RSSI dBm + 110); the factory writes the same RCPI for 2.4G and
/// 5G when only one band is configured, so 6G follows 5G.
pub fn policy_config_request(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                             roam_24g: i64, roam_5g: i64, _steer: bool, force: bool,
                             mesh_compatible: bool) -> Frame {
    let mut metric = vec![0u8];
    metric.extend_from_slice(&5u16.to_be_bytes());
    metric.push(0x01);
    let rcpi = |dbm: i64| -> u8 {
        (2 * (dbm.clamp(-110, -20) + 110)).clamp(0, 255) as u8
    };
    let mut roam = vec![rcpi(roam_24g), rcpi(roam_5g), rcpi(roam_5g)];
    roam.extend_from_slice(&[0x50, 0x50, 0x50, 0x0a, 0x00]);
    roam.extend_from_slice(&300u32.to_be_bytes());
    let subs: Vec<(u8, Vec<u8>)> = vec![
        (0x4c, vec![0x00, 0x01]),
        (0x4a, roam),
        (0x5a, vec![if force { 0x01 } else { 0x00 }]),
        (0x4d, vec![0x01]),
        (0x60, vec![if mesh_compatible { 0x00 } else { 0x01 }, 0x01]),
    ];
    base(*dst, *src, POLICY_CONFIG_REQ, mid, vec![
        tlv(T_METRIC_REPORT_POLICY, metric),
        tlv_vendor_zte([0x02, 0x00, 0x07], &subs),
        eom(),
    ])
}

/// AP Autoconfiguration Renew (0x000a).  The factory emits one per band to the
/// 1905 group address with the relay flag set.  WIRESHARK_1905 records these
/// frames as exactly 42 bytes: `0x01 AL MAC`, `0x0f SupportedRole=registrar`,
/// `0x10 SupportedBand`, End-Of-Message -- no vendor TLV.  A bloated Renew is
/// dropped by the ZTE agent, which is why the private vendor phase never
/// started in earlier tests.  Sending a fresh 0x0008 afterwards is what makes
/// the ZTE agent re-send M1.
pub fn autoconfig_renew(src: &[u8; 6], mid: u16, band: u8) -> Frame {
    autoconfig_renew_to(&MCAST_1905, src, mid, band)
}

/// Unicast flavour of the Renew.
///
/// A child that is already onboarded still answers a multicast Renew by
/// re-running WSC, which resets its radios to factory channel/power.  With one
/// straggler left, the Renew has to be addressed to that child alone so the
/// finished ones are not dragged through onboarding again.
pub fn autoconfig_renew_to(dst: &[u8; 6], src: &[u8; 6], mid: u16, band: u8) -> Frame {
    let mut f = base(*dst, *src, AP_AUTOCONF_RENEW, mid, vec![
        tlv_al_mac(src),
        tlv(T_SUPPORTED_ROLE, vec![0x00]),
        tlv(T_SUPPORTED_BAND, vec![band]),
        eom(),
    ]);
    f.flags |= FLAG_RELAY;
    f
}

/// Answer a ZTE private CMDU 0x0004.  The factory echoes the query's
/// OUI + 3-byte header verbatim and appends configuration sub-TLVs; the agent
/// pairs request and answer by message id (golden frames 111..138).
/// `header` is the three bytes following the OUI, e.g. [0x01, band, class].
pub fn vendor_query_reply(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                          header: [u8; 3], subs: &[(u8, Vec<u8>)]) -> Frame {
    vendor_query_reply_multi(dst, src, mid, header, &[subs.to_vec()])
}

/// Same as `vendor_query_reply` but carries several vendor TLVs in one CMDU.
/// The ZTE stock client reads at most four vendor TLVs per reply (an ACL list
/// too long for one TLV is continued in the next); `send_frame` fragments the
/// frame if the combined TLV bytes exceed one Ethernet frame.
pub fn vendor_query_reply_multi(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                                header: [u8; 3], groups: &[Vec<(u8, Vec<u8>)>]) -> Frame {
    let mut tlvs: Vec<Tlv> = groups.iter()
        .map(|subs| tlv_vendor_zte(header, subs))
        .collect();
    if tlvs.is_empty() { tlvs.push(tlv_vendor_zte(header, &[])); }
    tlvs.push(eom());
    base(*dst, *src, VENDOR_SPECIFIC, mid, tlvs)
}

/// Parsed Steering BTM Report TLV (0x9e).
#[derive(Clone, Debug)]
pub struct BtmReport {
    pub bssid: [u8; 6],
    pub sta: [u8; 6],
    pub status: u8,
    pub target: Option<[u8; 6]>,
}

/// Decode TLV 0x9e: BSSID[6] STA[6] status(1) [target BSSID[6]].
/// Returns None when the TLV is shorter than the 13 mandatory bytes.
pub fn parse_btm_report(v: &[u8]) -> Option<BtmReport> {
    if v.len() < 13 { return None; }
    let mut bssid = [0u8; 6];
    let mut sta = [0u8; 6];
    bssid.copy_from_slice(&v[0..6]);
    sta.copy_from_slice(&v[6..12]);
    let mut target = None;
    if v.len() >= 19 && v[13..19].iter().any(|b| *b != 0) {
        let mut t = [0u8; 6];
        t.copy_from_slice(&v[13..19]);
        target = Some(t);
    }
    Some(BtmReport { bssid, sta, status: v[12], target })
}

/// One BSS entry of the factory's Combined Infrastructure Metrics CMDU
/// (0x8013, golden frames 49/109).  `local` marks the controller's own BSSes,
/// which use a 13-byte AP Metrics TLV; agent BSSes use 22 bytes with four
/// estimated link-metric triples.
#[derive(Clone, Debug)]
pub struct InfraBss {
    pub bssid: [u8; 6],
    pub ssid: Vec<u8>,
    pub flags: [u8; 2],
    pub local: bool,
    pub util: u8,
    pub link_base: u8,
}

/// Derive the four BSSIDs the factory advertises for its own radios from the
/// AL MAC.
///
/// **Fallback only.**  The real BSSIDs must come from nl80211 (`ap_bss_list`),
/// because the derivation below cannot know how many BSSes a radio actually
/// runs, which slot is the backhaul, or what SSID it carries.  It exists for
/// boxes where the nl80211 dump fails.
///
/// Layout verified against three live devices: ZTE bumps the last byte per
/// radio and marks the backhaul BSS by setting **only** the locally-administered
/// bit (`x[0] |= 0x02`).  The third byte is never touched -- the old code also
/// did `x[2] |= 0x10`, which turned this box's real backhaul BSSID
/// `9a:1e:89:3b:24:22` into the non-existent `9a:1e:99:3b:24:22` and made
/// 0x8013 advertise two BSSIDs that are not on the air.
pub fn local_bssids(al: &[u8; 6]) -> [[u8; 6]; 4] {
    let mut out = [[0u8; 6]; 4];
    for (i, b) in out.iter_mut().enumerate() {
        let mut x = *al;
        x[5] = x[5].wrapping_add(1 + (i / 2) as u8);
        if i % 2 == 1 { x[0] |= 0x02; }
        *b = x;
    }
    out
}

/// IEEE 1905.1 operating class used in the 0x94 AP Metrics ESP block.
/// 13 = 2.4 GHz, 40 = 5 GHz.  Both values appear verbatim in the frames
/// captured from G100 and G1612.
pub fn operating_class(five_ghz: bool) -> u8 { if five_ghz { 0x28 } else { 0x0d } }

/// One 1905.1 link-metric entry (TLV 0x09 transmitter / 0x0a receiver).
///
/// Layout confirmed byte-for-byte against G100 and G1612:
///
/// ```text
/// [0..6]   AL MAC of this device
/// [6..12]  AL MAC of the neighbour
/// [12..18] interface MAC of this device
/// [18..24] interface MAC of the neighbour
/// [24..26] interface type (big endian; 0x0001 = Ethernet)
/// [26]     bridge flag
/// [27..31] packet errors (u32)
/// [31..35] transmitted / received packets (u32)
/// 0x09 only:
/// [35..37] MAC throughput capacity   (u16, kbit/s)
/// [37..39] available throughput capacity (u16, kbit/s)
/// [39..41] vendor extension (u16)
/// 0x0a: nothing further -- ZTE omits the RSSI byte the standard defines,
///       which is why it is 35 bytes and not 36.
/// ```
///
/// All three captured 0x09 samples share `mac_throughput = 0x2710`,
/// `available = 0x0064`, `vendor = 0x03e8`; only the packet counter moves.
#[derive(Clone, Debug, Default)]
pub struct LinkMetric {
    pub al: [u8; 6],
    pub neighbor_al: [u8; 6],
    pub iface: [u8; 6],
    pub neighbor_iface: [u8; 6],
    pub iface_type: u16,
    pub bridge: bool,
    pub packet_errors: u32,
    pub packets: u32,
    pub mac_throughput: u16,
    pub available_throughput: u16,
    pub vendor_ext: u16,
    pub transmitter: bool,
}

pub fn parse_link_metric(value: &[u8], transmitter: bool) -> Option<LinkMetric> {
    if value.len() < 35 { return None; }
    let mut m = LinkMetric { transmitter, ..Default::default() };
    m.al.copy_from_slice(&value[0..6]);
    m.neighbor_al.copy_from_slice(&value[6..12]);
    m.iface.copy_from_slice(&value[12..18]);
    m.neighbor_iface.copy_from_slice(&value[18..24]);
    m.iface_type = u16::from_be_bytes([value[24], value[25]]);
    m.bridge = value[26] != 0;
    m.packet_errors = u32::from_be_bytes([value[27], value[28], value[29], value[30]]);
    m.packets = u32::from_be_bytes([value[31], value[32], value[33], value[34]]);
    if transmitter && value.len() >= 41 {
        m.mac_throughput = u16::from_be_bytes([value[35], value[36]]);
        m.available_throughput = u16::from_be_bytes([value[37], value[38]]);
        m.vendor_ext = u16::from_be_bytes([value[39], value[40]]);
    }
    Some(m)
}

pub fn link_metric_tlv(m: &LinkMetric) -> Tlv {
    let mut v = Vec::with_capacity(41);
    v.extend_from_slice(&m.al);
    v.extend_from_slice(&m.neighbor_al);
    v.extend_from_slice(&m.iface);
    v.extend_from_slice(&m.neighbor_iface);
    v.extend_from_slice(&m.iface_type.to_be_bytes());
    v.push(if m.bridge { 1 } else { 0 });
    v.extend_from_slice(&m.packet_errors.to_be_bytes());
    v.extend_from_slice(&m.packets.to_be_bytes());
    if m.transmitter {
        v.extend_from_slice(&m.mac_throughput.to_be_bytes());
        v.extend_from_slice(&m.available_throughput.to_be_bytes());
        v.extend_from_slice(&m.vendor_ext.to_be_bytes());
        tlv(T_TRANSMITTER_LINK_METRIC, v)
    } else {
        tlv(T_RECEIVER_LINK_METRIC, v)
    }
}

/// Link Metric Query (0x0005).  TLV 0x08 is a fixed 2-byte value `00 02` =
/// "all neighbours" + "transmitter and receiver metrics"; both G100 and G1612
/// send exactly this.
pub fn link_metric_query(dst: &[u8; 6], src: &[u8; 6], mid: u16) -> Frame {
    base(*dst, *src, LINK_METRIC_QUERY, mid,
         vec![tlv(T_LINK_METRIC_QUERY, vec![0x00, 0x02]), eom()])
}

/// Link Metric Response (0x0006) carrying real 0x09 / 0x0a TLVs.
pub fn link_metric_response(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                            metrics: &[LinkMetric]) -> Frame {
    let mut tlvs: Vec<Tlv> = metrics.iter().map(link_metric_tlv).collect();
    tlvs.push(eom());
    base(*dst, *src, LINK_METRIC_RESPONSE, mid, tlvs)
}

/// Combined Infrastructure Metrics (0x8013).  In the factory this frame is
/// emitted about one second after ACKing an Operating Channel Report
/// (`master_set_combined_timer`, reason bit 2).  It is the frame that makes a
/// ZTE child leave WSC and start the private 0x0004 vendor configuration
/// phase: golden frames 82/85 (report/ACK) -> 109 (this CMDU) -> 110 (ACK)
/// -> 111 (first vendor query).  Without it a child keeps re-sending
/// AP-Autoconfiguration Search forever.
///
/// Layout (golden frame 49, 371 bytes):
///   8 x TLV 0x94 (four 13-byte local BSSes, four 22-byte agent BSSes)
///   TLV 0x0b [172] = 02 00 <payload len>, BSS count, then
///                    {BSSID[6], flags[2], SSID length[1], SSID[]} per BSS
///   TLV 0x0b [4]   = 03 00 01 00
///   End Of Message
pub fn combined_infrastructure_metrics(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                                       entries: &[InfraBss]) -> Frame {
    let mut tlvs = Vec::new();
    for e in entries {
        let mut v = Vec::with_capacity(22);
        v.extend_from_slice(&e.bssid);
        v.push(e.util);                     // channel utilisation
        v.extend_from_slice(&[0, 0]);       // associated STA count
        if e.local {
            v.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]);
        } else {
            v.push(0xf0);                   // estimated service parameters
            for tail in [0xf9u8, 0xf8, 0xfb, 0xfa] {
                v.extend_from_slice(&[e.link_base, 0xff, tail]);
            }
        }
        tlvs.push(tlv(T_AP_METRICS, v));
    }
    // ZTE's private neighbour table is the 0x0b vendor TLV
    // `02 00 <len> <count> {BSSID, flags, SSID-len, SSID}...`.  The inner
    // `len` is a single byte.  Real-device test: a second list TLV in the same
    // CMDU is silently ignored (G100S only learned the first 12 entries), so
    // all entries that matter must fit in ONE TLV.  `infra_entries()` orders
    // them so one BSS per agent comes first; overflowing entries are simply
    // dropped here.  With the golden 8 entries nothing is dropped and the
    // frame stays byte-for-byte identical to frame 49.
    let mut payload = vec![0u8]; // BSS count byte, filled in below
    let mut count = 0usize;
    for e in entries {
        let n = e.ssid.len().min(255);
        let need = 6 + 2 + 1 + n;
        if payload.len() - 1 + need > 255 { continue; }
        payload.extend_from_slice(&e.bssid);
        payload.extend_from_slice(&e.flags);
        payload.push(n as u8);
        payload.extend_from_slice(&e.ssid[..n]);
        count += 1;
    }
    payload[0] = count.min(255) as u8;
    let mut vendor = vec![0x02, 0x00, payload.len() as u8];
    vendor.extend_from_slice(&payload);
    tlvs.push(tlv(T_VENDOR, vendor));
    tlvs.push(tlv(T_VENDOR, vec![0x03, 0x00, 0x01, 0x00]));
    tlvs.push(eom());
    base(*dst, *src, COMBINED_METRICS, mid, tlvs)
}

/// ZTE cross-device module message (CMDU 0x0004 / vendor header 0200fe).
/// On the factory, `cspd.wlan_manage.wlan_mgr` publishes
/// `WLANSetting.MLOEnable` to every device that comes online; `multiapd`
/// tunnels it as `{name buffer length(2)=36, name[36], msg id(4)=1,
/// value length(4)=4, value(4)=MLOEnable}` (REPLAY_RESULTS section 9).
/// The ZTE firmware discards this before the 15-second grace period.
pub fn mlo_tunnel(dst: &[u8; 6], src: &[u8; 6], mid: u16, enabled: bool) -> Frame {
    // 84 bytes on the wire (FEATURE_MAP section 3/7): OUI + `02 00 fe` +
    // `00 24` + 36-byte target module + msg id(4) + len(4) + value(4).
    // Without the OUI the factory frame is 3 bytes short at 81 and the child
    // drops it as "not ours".
    let mut v = ZTE_OUI.to_vec();
    v.extend_from_slice(&[0x02, 0x00, 0xfe]);
    v.extend_from_slice(&36u16.to_be_bytes());
    let mut name = [0u8; 36];
    name[..25].copy_from_slice(b"cspd.wlan_manage.wlan_mgr");
    v.extend_from_slice(&name);
    v.extend_from_slice(&1u32.to_be_bytes());   // message id
    v.extend_from_slice(&4u32.to_be_bytes());   // value length
    v.extend_from_slice(&(if enabled { 1u32 } else { 0u32 }).to_be_bytes());
    base(*dst, *src, VENDOR_SPECIFIC, mid, vec![tlv(T_VENDOR, v), eom()])
}

/// ZTE node-action tunnel used by the factory topology page to reboot a child
/// or toggle its LED.  On the wire (FEATURE_MAP section 17, captured from the
/// factory):
///
///   vendor TLV 0x0b: 00 19 c6 | 02 | <count 00/01/02> | 07 |
///                    <0x20 reboot | 0x21 LED> 00 07 <AL MAC[6]> <value>
///
/// The third header byte is the message type `07`, NOT `09`; with `09` the
/// child parsed the tunnel but never ran the action (the reboot button did
/// nothing on 192.168.1.209).  Reboot value = 1, LED = 0/1.
pub fn vendor_node_action(dst: &[u8; 6], src: &[u8; 6], mid: u16,
                          target: &[u8; 6], reboot: bool, value: u8) -> Frame {
    let mut inner = Vec::with_capacity(7);
    inner.extend_from_slice(target);
    inner.push(value);
    let kind = if reboot { 0x20u8 } else { 0x21u8 };
    let subs = vec![(kind, inner)];
    base(*dst, *src, VENDOR_SPECIFIC, mid, vec![
        tlv_vendor_zte([0x02, (mid & 0x03) as u8, 0x07], &subs), eom(),
    ])
}

/// Channel Selection Response (0x8007) carries one 0x8e TLV per radio:
/// {radio_id[6], response_code[1]}.  The reference C code reads the code at
/// `tlv_start + 9`, i.e. `value[6]` -- not `value[9]`.
pub fn chan_sel_response_code(f: &Frame, radio: &[u8; 6]) -> Option<u8> {
    for t in f.get_all(T_CHAN_SEL_RESP) {
        if t.value.len() >= 7 && t.value.starts_with(radio) {
            return Some(t.value[6]);
        }
    }
    f.get(T_CHAN_SEL_RESP).and_then(|t| t.value.get(6).copied())
}

// ------------------------------------------------------------------- decoding

/// ZTE private vendor TLV kind 0xc8 (seen in 0x0000 Topology Discovery from
/// G1612) embeds sub-TLVs in `type[1] len[2] value` form.  Sub-TLV 0x84 is the
/// Associated Clients list: `ver[1] BSSID[6] count[2 BE] {STA[6]}... flags`.
/// Extract (BSSID, STA MAC) pairs so the controller can tell which stations
/// are associated over Wi-Fi behind a child (as opposed to wired ones, which
/// appear in the bridge FDB but never in 0x84).
pub fn assoc_stations(c8: &[u8]) -> Vec<([u8; 6], [u8; 6])> {
    let mut out = Vec::new();
    // The 0xc8 payload starts with ZTE's own MAC/version preamble, not a
    // sub-TLV stream, so scan for the `84 00 <len>` marker anywhere instead of
    // assuming the first byte is a sub-TLV kind.
    let mut at = 0usize;
    while at + 3 <= c8.len() {
        if c8[at] == 0x84 && c8[at + 1] == 0x00 {
            let len = u16::from_be_bytes([c8[at + 1], c8[at + 2]]) as usize;
            if at + 3 + len <= c8.len() && len >= 9 {
                let v = &c8[at + 3..at + 3 + len];
                // Real ZTE layout (confirmed on PonWrt/AIROHA 2026-12-12):
                //   ver[1], then repeat { BSSID[6], count[2 BE],
                //                          (STA MAC[6], metric[2]) * count }
                // i.e. each station occupies 8 bytes (MAC + signal/quality),
                // and one value can carry several BSSID groups.  The old code
                // assumed a 6-byte STA and a single group, so it only ever
                // returned the first station of the first BSS — which made
                // almost every terminal look "wired" and mis-attributed them.
                let groups = parse_assoc_groups(v, 8);
                if !groups.is_empty() {
                    out.extend(groups);
                } else {
                    // Back-compat: older captures / hand-built frames with a
                    // 6-byte STA layout and one BSSID group.
                    if v.len() >= 9 {
                        let mut bssid = [0u8; 6];
                        bssid.copy_from_slice(&v[1..7]);
                        let count = u16::from_be_bytes([v[7], v[8]]) as usize;
                        if count > 0 && count <= 64 && v.len() >= 9 + count * 6 {
                            for i in 0..count {
                                let off = 9 + i * 6;
                                let mut sta = [0u8; 6];
                                sta.copy_from_slice(&v[off..off + 6]);
                                if sta.iter().all(|b| *b == 0) || sta == bssid { continue; }
                                out.push((bssid, sta));
                            }
                        }
                    }
                }
            }
        }
        at += 1;
    }
    out
}

/// Parse `ver[1] + repeat{BSSID[6], count[2 BE], (STA[6] + metric[stride-6])*count}`.
/// `stride` is 8 for the real ZTE frames (MAC + 2 metric bytes).  Returns empty
/// when the byte layout does not consume the value exactly, so a wrong stride
/// falls back to the legacy 6-byte reader rather than yielding bogus STAs.
pub fn parse_assoc_groups(v: &[u8], stride: usize) -> Vec<([u8; 6], [u8; 6])> {
    let mut out = Vec::new();
    if v.is_empty() || stride < 6 { return out; }
    let mut p = 1usize; // skip ver
    while p + 8 <= v.len() {
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&v[p..p + 6]);
        let count = u16::from_be_bytes([v[p + 6], v[p + 7]]) as usize;
        p += 8;
        if count == 0 || count > 64 { return Vec::new(); }
        if p + count * stride > v.len() { return Vec::new(); }
        for _ in 0..count {
            let mut sta = [0u8; 6];
            sta.copy_from_slice(&v[p..p + 6]);
            if !sta.iter().all(|b| *b == 0) && sta != bssid {
                out.push((bssid, sta));
            }
            p += stride;
        }
    }
    // A trailing partial group means the stride was wrong.
    if p != v.len() { return Vec::new(); }
    out
}

/// Standard IEEE 1905.1 Associated Clients TLV (0x84) as carried in a child's
/// Topology Response: `BSSID[6] count[1] {STA MAC[6]}...`.  Also tolerate the
/// ZTE variant seen inside the private 0xc8 TLV (`ver[1] BSSID[6] count[2]
/// {STA[6]}...`).  Returns (BSSID, STA) pairs; a station listed here is joined
/// over Wi-Fi (wired stations never appear in this TLV).
pub fn associated_clients(value: &[u8]) -> Vec<([u8; 6], [u8; 6])> {
    let mut out = Vec::new();
    if value.len() < 7 { return out; }
    // Try the standard form first: BSSID[6], count[1], STAs.
    {
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&value[..6]);
        let count = value[6] as usize;
        if count <= 64 && value.len() >= 7 + count * 6 {
            for i in 0..count {
                let off = 7 + i * 6;
                let mut sta = [0u8; 6];
                sta.copy_from_slice(&value[off..off + 6]);
                if sta.iter().any(|b| *b != 0) && sta != bssid { out.push((bssid, sta)); }
            }
            if !out.is_empty() { return out; }
        }
    }
    // ZTE private form: ver[1] BSSID[6] count[2 BE] STAs.
    if value.len() >= 9 {
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&value[1..7]);
        let count = u16::from_be_bytes([value[7], value[8]]) as usize;
        if count <= 64 && value.len() >= 9 + count * 6 {
            for i in 0..count {
                let off = 9 + i * 6;
                let mut sta = [0u8; 6];
                sta.copy_from_slice(&value[off..off + 6]);
                if sta.iter().any(|b| *b != 0) && sta != bssid { out.push((bssid, sta)); }
            }
        }
    }
    out
}

/// ZTE client list TLV (0x06), captured on G100S-C and G1612-C 2026-12-14.
///
/// Layout is a flat `N x { local interface MAC[6], client MAC[6] }` — a 12-byte
/// stride with no version byte, no count prefix and no per-entry metric; the
/// TLV length alone gives the entry count.  A wrong stride therefore fails the
/// `len % 12` test instead of silently mis-parsing.
///
/// This is the TLV that makes wired-terminal attribution possible.  0x84 only
/// ever lists Wi-Fi stations (G100S-C, the wired-backhaul node, does not send
/// 0x84 at all), while 0x06 lists every terminal attached to the agent,
/// cabled or not.  Critically, **each agent only lists its own terminals**: in
/// a cascade the upstream node never reports a terminal plugged into the node
/// behind it, so "which agent reported this MAC" answers the attribution
/// question directly and the controller's bridge FDB is not needed.
///
/// Returns `(local iface MAC, client MAC)` pairs.
///
/// The first MAC is **not** a usable port hint: a terminal cabled into G100S-C's
/// `eth2` was reported against `20:21:51:82:6b:f6`, one of that node's VAP
/// MACs, not the physical port.  Attribution must use the frame's source AL MAC.
pub fn client_pairs(value: &[u8]) -> Vec<([u8; 6], [u8; 6])> {
    let mut out = Vec::new();
    if value.is_empty() || value.len() % 12 != 0 { return out; }
    for chunk in value.chunks_exact(12) {
        let mut iface = [0u8; 6];
        let mut client = [0u8; 6];
        iface.copy_from_slice(&chunk[..6]);
        client.copy_from_slice(&chunk[6..]);
        // Reject the all-zero filler ZTE pads short lists with, an entry that
        // repeats its own interface MAC, and anything with the group bit set
        // (a real unicast terminal never has it).
        if client.iter().all(|b| *b == 0) { continue; }
        if client == iface { continue; }
        if client[0] & 0x01 != 0 { continue; }
        out.push((iface, client));
    }
    out
}

/// AP Metrics TLV (0x94): BSSID[6], channel utilisation[1], station count[2].
pub fn ap_metrics(value: &[u8]) -> Option<([u8; 6], u8, u16)> {
    if value.len() < 9 { return None; }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&value[..6]);
    let stations = u16::from_be_bytes([value[7], value[8]]);
    Some((bssid, value[6], stations))
}

/// AP Operational BSS TLV (0x83): radios, each { radio id[6], count, BSS entries }.
/// ZTE firmware puts a printable radio name ("MAP24G", "MAP5GL") where the
/// spec has an opaque 6-byte radio ID; keep it readable when it is ASCII.
pub fn radio_text(rid: &[u8; 6]) -> String {
    if rid.iter().all(|b| (0x20..0x7f).contains(b)) {
        String::from_utf8_lossy(rid).trim_end().to_string()
    } else {
        mac_text(rid)
    }
}

/// ZTE 1905.1 Neighbor List TLV (0x07), recovered from live Topology
/// Responses on 111.1 (2026-12-13).  Unlike the spec's per-interface form,
/// these agents emit a flat layout: `iface_mac[6] + N*(neighbor_mac[6] +
/// bridge_flag[1])`.  Observed lengths: 13 = one neighbor, 27 = three.
/// `bridge_flag` is 0x00 on every captured link.  Returns the reporting
/// interface MAC plus every neighbor MAC; callers normalize to the middle
/// four bytes so a radio MAC (AL+1) still matches its device's AL MAC.
pub fn neighbor_list(value: &[u8]) -> Option<([u8; 6], Vec<[u8; 6]>)> {
    if value.len() < 6 { return None; }
    let mut iface = [0u8; 6];
    iface.copy_from_slice(&value[..6]);
    let rest = &value[6..];
    if rest.len() % 7 != 0 { return None; }
    let mut out = Vec::new();
    for chunk in rest.chunks_exact(7) {
        let mut neighbor = [0u8; 6];
        neighbor.copy_from_slice(&chunk[..6]);
        // chunk[6] is the bridge flag; unused for now.
        if neighbor.iter().all(|b| *b == 0) { continue; }
        out.push(neighbor);
    }
    Some((iface, out))
}

pub fn ap_operational_bss(value: &[u8]) -> Vec<(String, [u8; 6], String)> {
    let mut out = Vec::new();
    if value.is_empty() { return out; }
    let radios = value[0] as usize;
    let mut at = 1;
    for _ in 0..radios {
        if at + 7 > value.len() { break; }
        let mut rid = [0u8; 6];
        rid.copy_from_slice(&value[at..at + 6]);
        at += 6;
        let count = value[at] as usize;
        at += 1;
        for _ in 0..count {
            if at + 7 > value.len() { break; }
            let mut bssid = [0u8; 6];
            bssid.copy_from_slice(&value[at..at + 6]);
            at += 6;
            let n = value[at] as usize;
            at += 1;
            if at + n > value.len() { break; }
            let ssid = String::from_utf8_lossy(&value[at..at + n]).into_owned();
            at += n;
            out.push((radio_text(&rid), bssid, ssid));
        }
    }
    out
}

/// ZTE Device Inventory TLV (0xd4): [len][text] serial, software, hardware.
pub fn device_inventory(value: &[u8]) -> (String, String, String) {
    let mut out = Vec::new();
    let mut at = 0;
    for _ in 0..3 {
        if at >= value.len() { break; }
        let n = value[at] as usize;
        at += 1;
        if at + n > value.len() { break; }
        out.push(String::from_utf8_lossy(&value[at..at + n]).into_owned());
        at += n;
    }
    while out.len() < 3 { out.push(String::new()); }
    (out.remove(0), out.remove(0), out.remove(0))
}
