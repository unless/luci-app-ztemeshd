//! The native 1905 Multi-AP controller.
//!
//! This is the whole control plane: one AF_PACKET socket, a receive loop that
//! answers agent discovery / autoconfiguration / WSC M1, and an apply pipeline
//! that pushes the LuCI configuration as 1905 CMDUs.  No vendor binary, no
//! arm32 sandbox, no LD_PRELOAD, and no `sendcmd` database writes.

use crate::crypto;
use crate::hosts::{self, HostRow};
use crate::json::{self, Value};
use crate::map1905 as m;
use crate::rawsock::{mac_text, parse_mac, RawSocket, MCAST_1905};
use crate::uci::{Config, UciDoc};
use crate::wsc::{self, M1, Profile};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn timestamp() -> String {
    let secs = now_secs();
    let (_, h, mi) = local_parts(secs);
    format!("{h:02}:{mi:02}:{:02}", secs % 60)
}

/// 4-address backhaul implementation switch.
///
/// `main.custom_4addr=0` (default, system path): localwifi writes `wds=1` +
/// `multi_ap=1` on the backhaul BSS and hostapd/mac80211 creates and bridges
/// the per-station AP_VLAN itself.  `main.custom_4addr=1` (LuCI advanced
/// switch): localwifi clears both options and the hand-written nl80211
/// AP_VLAN manager below owns the ports.  The old env override
/// `ZTEMESH_CUSTOM_4ADDR=1` is still honoured for one-off debugging.
fn custom_4addr_manager(cfg: &Config) -> bool {
    cfg.main.custom_4addr
        || matches!(std::env::var("ZTEMESH_CUSTOM_4ADDR").ok().as_deref(),
                    Some("1") | Some("true") | Some("yes"))
}

/// Hours east of UTC, derived from the system timezone instead of assuming
/// UTC+8.  `ZTE_TZ_OFFSET` still wins for explicit overrides; otherwise the
/// POSIX TZ string in /etc/TZ is parsed (`CST-8` -> +8, `UTC0` -> 0,
/// `EST5EDT` -> -5).  An unknown spec means UTC, never a guessed zone.
/// POSIX writes the offset as hours WEST of UTC, hence the sign flip.
fn tz_offset_hours() -> i64 {
    if let Some(n) = std::env::var("ZTE_TZ_OFFSET").ok()
        .and_then(|v| v.trim().parse::<i64>().ok()) {
        return n.clamp(-14, 14);
    }
    let spec = std::fs::read_to_string("/etc/TZ").unwrap_or_default();
    let spec = spec.trim();
    let tail: String = spec.chars().skip_while(|c| c.is_ascii_alphabetic())
        .take_while(|c| c.is_ascii_digit() || *c == '-' || *c == '+').collect();
    tail.parse::<i64>().map(|west| (-west).clamp(-14, 14)).unwrap_or(0)
}

/// Local weekday (0=Mon), hour, minute without libc.
fn local_parts(secs: i64) -> (usize, i64, i64) {
    let offset = tz_offset_hours();
    let local = secs + offset * 3600;
    let days = local.div_euclid(86400);
    let within = local.rem_euclid(86400);
    // 1970-01-01 was a Thursday, so weekday 0=Monday starts at day+3.
    let wd = ((days + 3).rem_euclid(7)) as usize;
    (wd, within / 3600, (within % 3600) / 60)
}

fn hash_str(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

fn lock_rd<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}
fn lock_wr<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

/// Convert a ban duration in minutes into the 1905.1 0x8016 ban_time field.
/// ZTE agents treat ban_time=0 as "no ban / clear ban" (ACK but no action),
/// so a permanent ban (UI value 0) must be sent as 65535 (~45 days).
pub fn ban_seconds(minutes: i64) -> u16 {
    if minutes <= 0 { 65535u16 } else { (minutes.saturating_mul(60)).clamp(1, 65535) as u16 }
}
/// Everything that only reaches a child through WSC M2 or through the
/// post-onboarding ZTE vendor exchange (0x0004).
///
///   * in M2 itself: band enabled, SSID, key, security
///   * only in the 0x0004 answers: hidden flag, BeaconInterval, ACL policy,
///     extra BSS slots
///
/// Channel, transmit power and the roaming policy are NOT here: they travel in
/// 0x8006 / 0x8003 and are re-pushed on their own.  A Renew makes a child run
/// WSC again, which resets its radio to factory full power, so anything that
/// does not really need re-onboarding must stay out of this signature.
/// `apply_local` / `mlo_enable` are controller-side and are handled separately.
fn wsc_signature(cfg: &Config) -> String {
    let m = &cfg.main;
    let mut s = format!(
        "{},{},{},{},{},{},{}|{},{},{},{},{},{},{}",
        m.wifi_24g_enabled, m.wifi_24g_ssid, m.wifi_24g_key, m.wifi_24g_security,
        m.wifi_24g_hidden, m.wifi_24g_beacon_interval, m.wifi_24g_acl_policy,
        m.wifi_5g_enabled, m.wifi_5g_ssid, m.wifi_5g_key, m.wifi_5g_security,
        m.wifi_5g_hidden, m.wifi_5g_beacon_interval, m.wifi_5g_acl_policy);
    for b in &cfg.bss {
        s.push_str(&format!("|{},{},{},{},{},{},{},{}",
            b.band, b.slot, b.enabled, b.ssid, b.key, b.security, b.hidden, b.acl_policy));
    }
    s
}

/// Per-(agent, radio) M2 suppression key.  Must move in lockstep with
/// `wsc_signature`: if apply() sends a Renew for a change, the following M1
/// must not be suppressed as "identical".
pub(crate) fn m2_gate_signature(cfg: &Config, radio: &[u8; 6]) -> u64 {
    hash_str(&format!("{}|{}", wsc_signature(cfg), String::from_utf8_lossy(radio)))
}

/// Signature of everything that affects OUR OWN AP's MAC ACL.  Covers the
/// per-band/per-slot policies plus the full rule list (MAC/band/bss/all_bss).
/// `wsc_signature` already carries the policies, but not the rules: adding or
/// removing a blacklist MAC therefore never Renews an agent.  In agent role
/// `agent_tick` uses this signature to reconcile our own hostapd directly.
fn local_acl_signature(cfg: &Config) -> String {
    let mut s = format!("{}|{}",
        cfg.main.wifi_24g_acl_policy, cfg.main.wifi_5g_acl_policy);
    for b in &cfg.bss {
        s.push_str(&format!("|{},{},{}", b.band, b.slot, b.acl_policy));
    }
    for r in &cfg.acl {
        s.push_str(&format!("|{},{},{},{},{}",
            r.mac.to_lowercase(), r.name, r.band, r.bss, r.all_bss));
    }
    s
}

fn lock_m<T>(l: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    l.lock().unwrap_or_else(|e| e.into_inner())
}

/// `apply_local`: broadcast the mesh SSIDs on this box (see `localwifi`).
fn apply_local_wifi(cfg: &Config) -> Result<String, String> {
    crate::localwifi::apply(cfg)
}

#[derive(Clone, Debug)]
pub struct BssRow {
    pub bssid: String,
    pub ssid: String,
    /// Radio identifier as reported in TLV 0x83: the ASCII tags `MAP24G` /
    /// `MAP5GL`, **not** a MAC address.
    pub radio: String,
    pub stations: i64,
    /// `"24g"` / `"5g"` / `""`, derived from the radio identifier (remote) or
    /// the nl80211 operating frequency (local).
    pub band: String,
    /// 802.11 channel as a decimal string, `""` when unknown.
    pub channel: String,
    /// True for ZTE's hidden 4-address backhaul BSS.
    pub backhaul: bool,
    /// Channel utilisation 0..=100 as reported in TLV 0x94; -1 when unknown.
    pub util: i64,
}

impl Default for BssRow {
    fn default() -> Self {
        BssRow {
            bssid: String::new(),
            ssid: String::new(),
            radio: String::new(),
            stations: 0,
            band: String::new(),
            channel: String::new(),
            backhaul: false,
            // -1, not 0: 0 is a legitimate "idle channel" reading and must not
            // be confused with "never reported".
            util: -1,
        }
    }
}

impl BssRow {
    /// Band from a TLV 0x83 radio identifier.  ZTE uses the ASCII tags
    /// `MAP24G` / `MAP5GL` (and `MAP5GH` on some models); anything else is
    /// reported as unknown rather than guessed.
    pub fn band_of_radio(radio: &str) -> String {
        let r = radio.trim().to_ascii_uppercase();
        if r.contains("24") { "24g".into() }
        else if r.contains("5G") || r.contains("5L") || r.contains("5H") { "5g".into() }
        else { String::new() }
    }

    /// ZTE marks its backhaul BSS by setting the locally-administered bit on
    /// the BSSID.  Confirmed on G1612 (`ca:98:28:bd:0e:51`), G100
    /// (`22:20:51:b2:6b:f6`) and this box (`9a:1e:89:3b:24:22`); every
    /// fronthaul BSSID on all three has the bit clear.  The `CUC-Mesh` SSID
    /// prefix is the secondary signal.
    pub fn is_backhaul_bssid(bssid: &[u8; 6], ssid: &str) -> bool {
        bssid[0] & 0x02 != 0 || ssid.starts_with("CUC-Mesh")
    }

    /// Backhaul verdict derived from the BSSID / SSID alone.  `to_json()`
    /// ORs this with the stored field so a row built without `annotate()`
    /// (state restored from disk, unit tests) still reports correctly.
    pub fn derived_backhaul(&self) -> bool {
        match parse_mac(&self.bssid) {
            Some(m) => Self::is_backhaul_bssid(&m, &self.ssid),
            None => self.ssid.starts_with("CUC-Mesh"),
        }
    }

    /// Fill `band` / `backhaul` from the BSSID + SSID + radio identifier.
    /// `channel` and `util` are filled separately from TLV 0x94 / nl80211.
    pub fn annotate(&mut self) {
        if self.band.is_empty() {
            self.band = Self::band_of_radio(&self.radio);
        }
        self.backhaul = self.derived_backhaul();
    }

    /// Fill `channel` (and `util`, when still unknown) from the `(operating
    /// class, channel)` pairs of one ZTE Operating Channel Report TLV (0x8f).
    ///
    /// 0x8f is the **only** reliable source of the channel number.  The 22-byte
    /// ZTE 0x94 also carries an operating class at offset 10, but that is a
    /// class (0x0d / 0x28), not a channel, and reading it as one produced
    /// plausible-looking garbage ("13" / "40").
    ///
    /// A report lists several classes for the same radio -- G1612 sends
    /// `class 81 / ch 9` *and* `class 84 / ch 9` for `MAP24G` -- so only an
    /// entry whose class belongs to the band this row already resolved is
    /// accepted.  A 5 GHz class must never land on a 2.4 GHz BSS.
    ///
    /// Unlike the old fill-if-empty behaviour this overwrites: a channel
    /// change is real (we push 0x8006 Channel Selection ourselves), so a stale
    /// value must not survive the report that supersedes it.
    pub fn apply_channel_report(&mut self, entries: &[(u8, u8)], util: u8) -> bool {
        for (class, ch) in entries {
            let Some(five) = m::operating_class_is_5g(*class) else { continue };
            let matches = match self.band.as_str() {
                "24g" => !five,
                "5g" => five,
                // Band not known yet: take the class at its word and learn the
                // band from it rather than leaving both fields empty.
                "" => true,
                _ => false,
            };
            if !matches { continue; }
            let c = *ch as u32;
            let plausible = if five { (36..=177).contains(&c) } else { (1..=14).contains(&c) };
            if !plausible { continue; }
            if self.band.is_empty() {
                self.band = if five { "5g".into() } else { "24g".into() };
            }
            self.channel = c.to_string();
            if self.util < 0 {
                // Per-radio utilisation, not per-BSS.  Only ever used to fill a
                // hole; a real 0x94 reading always wins.
                self.util = (util as i64).clamp(0, 100);
            }
            return true;
        }
        false
    }
}

#[derive(Clone, Debug, Default)]
pub struct Agent {
    pub mac: String,
    /// The address this node **currently answers on**, i.e. the source MAC of
    /// the last 1905 frame we received from it.  A ZTE node changes that
    /// address when its backhaul medium changes: on a wireless uplink it
    /// sources from its `apcli` STA MAC (`c2:98:28:bd:0e:50`), on a cable from
    /// its bridge/AL MAC (`c8:98:28:bd:0e:50`).  `mac` stays the stable
    /// identity used for all bookkeeping; unicast CMDUs must go to `wire_mac`
    /// or the node silently drops every one of them.
    pub wire_mac: String,
    /// User alias from `config node` in /etc/config/ztemeshd.
    pub name: String,
    pub ip: String,
    pub model: String,
    pub software: String,
    /// Peer identity extracted from its WSC M1 (Manufacturer / Model Name /
    /// Serial Number).  Empty until the agent has sent M1 or a frame carrying
    /// the same identity.  Lets the node list show the real model ("G1612-C")
    /// instead of a generic label.
    pub manufacturer: String,
    pub serial: String,
    /// WSC authentication/encryption capability flags advertised in M1.
    /// `m1_sae` records whether the peer supports WPA3-SAE (bit 0x0040);
    /// M2 follows this so an old PSK-only child is not handed SAE auth.
    pub m1_auth_flags: i64,
    pub m1_sae: bool,
    pub online: bool,
    pub role: String,
    pub hops: i64,
    /// AL MAC of the upstream 1905 node this agent reaches the controller
    /// through (empty = direct).  Derived from the 0x07 Neighbor List graph.
    pub parent: String,
    pub joined: bool,
    pub last_seen: i64,
    pub radios: Vec<String>,
    pub bss: Vec<BssRow>,
    pub stations: i64,
    /// When the agent last came online.  ZTE firmware silently drops Channel
    /// Selection / policy CMDUs received during the first 15 seconds.
    pub online_since: i64,
    /// When we finished answering its WSC M1 (i.e. it is fully onboarded).
    pub joined_at: i64,
    /// Private vendor queries this agent has sent.  Counted per agent, not
    /// globally: with several children, one of them reaching the vendor phase
    /// says nothing about the others, and the Renew gate must not close on the
    /// whole fleet because the fastest child got there first.
    pub vendor: u64,
    /// Bridge / Ethernet interface MAC this agent reports in TLV 0x03 (media
    /// type 0x0001).  ZTE puts this -- not the AL MAC -- into the "interface
    /// MAC of this device" field of its 0x09 / 0x0a link metrics: G1612's AL
    /// is `c8:98:28:bd:0e:50` but it reports `c9:98:28:bd:0e:50`.
    pub iface_mac: String,
    /// Available throughput the agent reported for its uplink, in kbit/s,
    /// taken from TLV 0x09.  0 until it answers a Link Metric Query.
    pub link_rate: i64,
    /// Packet errors the agent reported on its uplink (TLV 0x09); -1 = unknown.
    pub link_errors: i64,
    /// When we last exchanged link metrics with this agent (0 = never).
    pub link_metrics_at: i64,
}

#[derive(Clone, Debug, Default)]
pub struct DeviceRow {
    pub name: String,
    pub mac: String,
    pub ip: String,
    pub sources: String,
    pub iface: String,
    pub node: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ClientState {
    pub mac: String,
    pub action: String,
    pub state: String,
    pub last: i64,
}

#[derive(Clone, Debug, Default)]
pub struct ActionResult {
    pub action: String,
    pub mac: String,
    pub status: i32,
    pub note: String,
}

#[derive(Clone, Debug, Default)]
pub struct SchedState {
    pub rules: usize,
    pub off_all: bool,
    pub off_guest: bool,
}

#[derive(Clone, Debug, Default)]
pub struct State {
    pub running: bool,
    pub attached: bool,
    pub al_mac: String,
    /// AL MAC of the real controller in agent/slave mode (learned from the WSC
    /// registrar at 0x0008/0x0009).  Empty in master mode.  The LuCI topology
    /// view uses this to put the actual master on the left instead of assuming
    /// the local OpenWrt box is always the root.
    pub controller_mac: String,
    pub iface: String,
    pub role: String,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub wsc_m2_sent: u64,
    pub autoconf_responses: u64,
    pub oper_chan_reports: u64,
    pub combined_metrics_sent: u64,
    pub mlo_tunnels_sent: u64,
    pub renew_sent: u64,
    pub vendor_queries: u64,
    /// Frames sent on a best-effort path with no acknowledgement from the
    /// ZTE child (0x8006 Channel Selection, 0x8003 Policy Config).  Exposed
    /// so "no ACK expected" is observable instead of looking like a loss.
    pub unacked_control_frames: u64,
    pub last_rx: String,
    pub last_apply: String,
    pub config_applied: u64,
    pub config_error: String,
    pub apply_notes: Vec<String>,
    pub agents: Vec<Agent>,
    /// 1905 Neighbor List graph: agent AL MAC -> Vec of neighbor AL MACs, all
    /// normalized to the device's AL MAC (radio MACs mapped by middle bytes).
    /// Fed by TLV 0x07 in Topology Responses; the basis for multi-hop hops and
    /// parent derivation.  Not persisted (transient topology only).
    pub agent_neighbors: HashMap<String, Vec<String>>,
    /// Wireless-backhaul edges derived from TLV 0x07: neighbor AL MAC -> the
    /// upstream agent whose *backhaul BSSID* the neighbor was reported on.
    /// In a ZTE 1905 Neighbor List the `iface` is normally an AL/radio MAC
    /// (wired edge), but when a child radio-associates to an upstream's
    /// hidden backhaul BSS the `iface` is that BSSID instead — the only
    /// protocol-level proof that the child's uplink is 4addr/wireless, which
    /// the controller FDB cannot see (it only sees the wired segment above
    /// the upstream).  Not persisted (transient topology only).
    pub wireless_backhaul_edges: HashMap<String, String>,
    /// Stations learned on the LAN, grouped by owning node (see hosts.rs).
    pub hosts: Vec<HostRow>,
    /// Wi-Fi stations associated behind children, learned from the ZTE private
    /// 0xc8 sub-TLV 0x84 in topology frames: station MAC -> (BSSID, last_seen).
    /// Lets the UI tell a child's Wi-Fi stations from its wired ones (which
    /// only show up in the bridge FDB).  Expire entries that stop being reported.
    pub assoc_stations: HashMap<String, (String, i64)>,
    /// Per-agent client claims from TLV 0x06: agent AL MAC -> (client MAC ->
    /// last seen).  Each agent lists **only** the terminals attached to itself,
    /// so a terminal cabled into a cascaded grandchild is claimed by that
    /// grandchild and never by the node in front of it.  That makes this the
    /// authoritative owner source in a cascade, where the controller's bridge
    /// FDB sees every agent on one port and cannot tell them apart.
    pub agent_clients: HashMap<String, HashMap<String, i64>>,
    /// Last channel reported per `(agent AL MAC, radio identifier)` by TLV 0x8f.
    ///
    /// 0x8f is a *low-frequency* event -- a ZTE child sends one every 8-12
    /// minutes, or only when its channel actually moves -- while a Topology
    /// Response arrives many times a minute and rebuilds `Agent::bss` from
    /// scratch.  Writing the channel straight into the rows therefore loses it
    /// within seconds (measured: the log said "channel set on 6 BSS row(s)"
    /// and the very next status poll still showed `channel: ""`).  The cache
    /// survives the rebuild; `TOPO_RESPONSE` replays it onto the fresh rows.
    pub radio_channels: HashMap<String, String>,
    /// node AL MAC -> bridge port, remembered so a quiet node keeps its group.
    pub node_ports: HashMap<String, String>,
    pub hosts_scanned: i64,
    pub devices: Vec<DeviceRow>,
    pub bss: Vec<BssRow>,
    pub clients: Vec<ClientState>,
    pub actions: Vec<ActionResult>,
    pub sched: SchedState,
    pub firmware: BTreeMap<String, String>,
    /// RX path diagnostics: malformed 1905 frames rejected by
    /// `Frame::parse_checked`, fragments reassembled, fragment groups dropped
    /// (incomplete/timeout/oversized), ACD queries refused by admission gate,
    /// ACL replies truncated by the agent's declared entry limit.
    pub rx_bad_frames: u64,
    pub rx_reassembled: u64,
    pub rx_frag_dropped: u64,
    pub acd_dropped: u64,
    pub acd_acl_truncated: u64,
    /// Steering BTM Reports received from agents (0x8015 + TLV 0x9e), newest
    /// last, capped at 32 rows.  Gives a closed loop for weak-signal steering:
    /// without this receipt a 0x8014 kick was fire-and-forget.
    pub btm_reports_rx: u64,
    pub btm_reports: Vec<BtmReportRow>,
    pub epoch: i64,
}

/// One recorded Steering BTM Report (0x8015).  `status` is the BTM response
/// status code (0 = accept, 1 = reject); `target` is the suggested target
/// BSSID when the agent included one (empty string otherwise).
#[derive(Clone, Debug, Default)]
pub struct BtmReportRow {
    pub agent: String,
    pub bssid: String,
    pub sta: String,
    pub status: u8,
    pub target: String,
    pub at: i64,
}
impl BtmReportRow {
    pub fn to_json(&self) -> Value {
        crate::obj! {
            "agent" => self.agent, "bssid" => self.bssid, "sta" => self.sta,
            "status" => self.status as i64, "target" => self.target, "at" => self.at
        }
    }
}

impl BssRow {
    pub fn to_json(&self) -> Value {
        crate::obj! {
            "bssid" => self.bssid, "ssid" => self.ssid,
            // `devmac` is kept so the already-deployed LuCI build keeps
            // working, but it has always carried the TLV 0x83 radio identifier
            // ("MAP24G" / "MAP5GL"), never a MAC address.  `radio` is the
            // honest name; LuCI reads `radio` from now on.
            "devmac" => self.radio, "radio" => self.radio,
            "stations" => self.stations,
            // These three used to be hard-coded to "" / "" / "0", which made
            // the LuCI node view report every BSS as a fronthaul BSS on an
            // unknown band and channel -- including the real backhaul BSS.
            "band" => self.band, "channel" => self.channel,
            "backhaul" => if self.backhaul || self.derived_backhaul() {
                "1".to_string()
            } else { "0".to_string() },
            "util" => self.util
        }
    }
}
impl Agent {
    pub fn to_json(&self) -> Value {
        crate::obj! {
            "mac" => self.mac, "name" => self.name, "ip" => self.ip,
            // The address unicast CMDUs are sent to right now.  Differs from
            // `mac` whenever the node switched its backhaul medium.
            "wire_mac" => self.wire_mac,
            "model" => self.model, "software" => self.software,
            "manufacturer" => self.manufacturer, "serial" => self.serial,
            "m1_auth_flags" => self.m1_auth_flags, "m1_sae" => self.m1_sae,
            "online" => self.online, "zte" => true,
            "role" => self.role, "hops" => self.hops, "parent" => self.parent,
            "joined" => self.joined, "last_seen" => self.last_seen,
            "vendor" => self.vendor as i64,
            "stations" => self.stations, "bss" => self.bss.len() as i64,
            "bss_detail" => self.bss.iter().map(|b| b.to_json()).collect::<Vec<Value>>(),
            // Bridge / Ethernet interface MAC from TLV 0x03.  Empty until the
            // agent has sent a Topology Response with a 0x0001 media entry.
            "iface_mac" => self.iface_mac,
            // Uplink metrics from 0x0006 (TLV 0x09).  `link_rate` is kbit/s.
            "link_rate_kbps" => self.link_rate,
            "link_errors" => self.link_errors,
            "link_metrics_age" => if self.link_metrics_at > 0 {
                (now_secs() - self.link_metrics_at) as i64
            } else { -1 },
            // LED state is never read back from the device, so the LuCI toggle
            // has no state feedback.  -1 is honest about that.
            "light" => -1, "metrics_age" => (now_secs() - self.last_seen) as i32
        }
    }
}
impl DeviceRow {
    pub fn to_json(&self) -> Value {
        crate::obj! {
            "name" => self.name, "mac" => self.mac, "ip" => self.ip,
            "sources" => self.sources, "iface" => self.iface, "node" => self.node
        }
    }
}
impl ClientState {
    pub fn to_json(&self) -> Value {
        crate::obj! { "mac" => self.mac, "action" => self.action, "state" => self.state, "last" => self.last }
    }
}
impl State {
    /// Map a MAC onto the AL MAC of the node that owns it.
    ///
    /// ZTE derives every interface MAC of a node from its AL MAC (bytes 1..5
    /// kept, low nibble of byte 0 rewritten).  On a wireless backhaul the node
    /// sources its 1905 frames from the `apcli` STA interface, so the frame
    /// source is `c2:98:28:bd:0e:50` while the node's AL MAC is
    /// `c8:98:28:bd:0e:50`.  Registering that as an agent of its own created a
    /// phantom node: it appeared in the UI, claimed a bridge port next to the
    /// real node and made that port ambiguous, which pushed the real node's
    /// terminals back under the controller.
    pub fn canonical_agent_mac(&self, mac: &str) -> String {
        if self.agents.iter().any(|a| a.mac.eq_ignore_ascii_case(mac)) {
            return mac.to_string();   // already a known agent
        }
        for a in &self.agents {
            if !a.wire_mac.is_empty() && a.wire_mac.eq_ignore_ascii_case(mac) {
                return a.mac.clone();
            }
            if Self::agent_family(a).iter().any(|d| d.eq_ignore_ascii_case(mac)) {
                return a.mac.clone();
            }
        }
        mac.to_string()
    }

    /// Every address that belongs to agent `a`: the derived-interface family of
    /// its identity MAC **and** of the other addresses it is known by.
    ///
    /// The identity MAC is not always the device's real AL MAC — a node that
    /// was first discovered on a wireless backhaul keeps the `apcli` STA MAC as
    /// its identity, and the secondary-radio family (`ca:98:28:9d:0e:50` and
    /// friends) is only reachable from the *bridge* MAC's low nibble.  Deriving
    /// from a single base therefore misses real interface MACs and lets them
    /// surface as phantom terminals.
    pub fn agent_family(a: &Agent) -> Vec<String> {
        let mut bases: Vec<String> = vec![a.mac.clone()];
        for b in [a.wire_mac.as_str(), a.iface_mac.as_str()] {
            if b.is_empty() { continue; }
            if bases.iter().any(|x| x.eq_ignore_ascii_case(b)) { continue; }
            bases.push(b.to_string());
        }
        let mut out: Vec<String> = Vec::new();
        for base in &bases {
            for d in Engine::derived_iface_macs(base) {
                if !out.iter().any(|x| x.eq_ignore_ascii_case(&d)) { out.push(d); }
            }
        }
        out
    }

    /// Agents whose AL MAC is really another node's derived interface MAC.
    ///
    /// Only entries that never learned anything of their own count: a real node
    /// reports a model, its BSS list and its TLV 0x03 interface MAC, a phantom
    /// never does.  That keeps the rule safe even in the unlikely case of two
    /// genuine nodes whose MACs fall in the same derived block.
    pub fn phantom_agents(&self) -> Vec<String> {
        if self.agents.len() < 2 { return Vec::new(); }
        let families: Vec<(String, Vec<String>)> = self.agents.iter()
            .map(|a| (a.mac.clone(), Self::agent_family(a)))
            .collect();
        self.agents.iter().enumerate()
            .filter(|(_, a)| a.bss.is_empty() && a.iface_mac.is_empty()
                             && a.model.is_empty() && a.radios.is_empty())
            .filter(|(i, a)| families.iter().enumerate()
                .any(|(j, (owner, fam))| j != *i
                     && !owner.eq_ignore_ascii_case(&a.mac)
                     && fam.iter().any(|d| d.eq_ignore_ascii_case(&a.mac))))
            .map(|(_, a)| a.mac.clone())
            .collect()
    }

    /// True when `child` is itself associated to one of `parent`'s BSSIDs as a
    /// Wi-Fi station.  ZTE's 0x84/0xc8 associated-client list (already parsed
    /// into `assoc_stations` for terminals) is the authoritative proof of a
    /// wireless backhaul: a mesh child that radio-associates to its parent is
    /// a 4addr/wireless uplink, even though the controller bridge FDB only
    /// sees the upstream, wired segment and would label it "wired".
    ///
    /// A backhauling child uses a radio MAC differing from its AL MAC only in
    /// the first octet (e.g. AL 78:26:a6:bd:1b:2f -> STA 72:26:a6:bd:1b:2f),
    /// so the stable middle four bytes identify the device across both roles.
    /// `stations > 0` ensures the BSS actually reports an attached station.
    fn child_wireless_on_parent(&self, child: &Agent, parent: &Agent) -> bool {
        let now = now_secs();
        for (sta, (bssid, seen)) in self.assoc_stations.iter() {
            if now.saturating_sub(*seen) > 300 { continue; }
            if !Self::sta_matches_agent_bss(sta, bssid, &child.mac, parent) { continue; }
            return true;
        }
        false
    }

    /// Pure check: is a TLV 0x07 neighbor-list `iface` one of the reporting
    /// node's own BSSIDs?  If so the neighbor radio-associated to us (a
    /// wireless 4addr backhaul); a wired neighbor's iface is an AL/radio MAC
    /// and never appears in the BSSID list.
    pub fn iface_is_backhaul_bss(iface: &str, own_bssids: &[String]) -> bool {
        own_bssids.iter().any(|b| b.eq_ignore_ascii_case(iface))
    }

    /// Whether a remembered TLV 0x07 wireless edge may be trusted for a node's
    /// medium verdict.  The edge map (neighbor -> upstream AL MAC) can be a
    /// STALE cache: after a wireless child is re-cabled to a wired uplink, the
    /// old upstream keeps listing it under a BSSID iface.  A real wireless
    /// uplink requires the node to still have that upstream as its parent.
    /// When the node is now direct (parent empty) or backs onto a different
    /// upstream, the stale edge must be ignored so the FDB wired verdict wins.
    pub fn tlv_edge_wireless(edge_upstream: Option<&str>, parent_mac: Option<&str>) -> bool {
        match (edge_upstream, parent_mac) {
            (Some(up), Some(p)) => p.eq_ignore_ascii_case(up),
            _ => false,
        }
    }

    /// Pure matcher: is `sta` the radio form of agent `child_mac` (same middle
    /// four bytes) associated to one of `parent`'s BSSIDs that reports an
    /// attached station?  Split out so the medium inference is unit-testable.
    pub fn sta_matches_agent_bss(sta: &str, bssid: &str, child_mac: &str, parent: &Agent) -> bool {
        let mid = |m: &[u8; 6]| -> [u8; 4] { [m[1], m[2], m[3], m[4]] };
        let (Some(sta_mac), Some(child_al)) = (parse_mac(sta), parse_mac(child_mac)) else {
            return false;
        };
        if mid(&sta_mac) != mid(&child_al) { return false; }
        parent.bss.iter().any(|b|
            b.bssid.eq_ignore_ascii_case(bssid) && b.stations > 0)
    }

    /// Serialize one host row, overriding its access link when the ZTE 0x84
    /// associated-client list says it is a Wi-Fi station behind a child.  The
    /// bridge FDB alone cannot tell: it sees every child station on the
    /// backhaul port (lanN) and would label them all "wired".
    fn host_json(&self, h: &HostRow) -> Value {
        let mut j = h.to_json();
        let now = now_secs();
        let assoc = self.assoc_stations.get(&h.mac.to_ascii_lowercase())
            .filter(|(_, seen)| now - *seen <= 300);
        if let (Some((bssid, _)), Value::Obj(map)) = (assoc, &mut j) {
            let radio = self.bss.iter()
                .find(|b| b.bssid.eq_ignore_ascii_case(bssid))
                .map(|b| b.radio.clone()).unwrap_or_default();
            let band = if radio.contains('5') || radio.contains("GL") { "5G" } else { "2.4G" };
            map.insert("link_type".into(), Value::Str("wireless".into()));
            map.insert("link_rate".into(), Value::Str(String::new()));
            map.insert("link_detail".into(), Value::Str(format!("WiFi · {band}")));
            map.insert("wifi_bss".into(), Value::Str(bssid.clone()));
        }
        j
    }

    pub fn to_json(&self) -> Value {
        let nodes: Vec<Value> = self.agents.iter().map(|a| {
            // The terminal's real access link lives at the child node it is
            // attached to, not at the controller's bridge port (which only
            // tells us how the child backhaul reaches us).  Expose that child
            // context so the UI can report "via <node>" with the child's own
            // backhaul type / rate and its BSS station counts.
            let via_name = if a.name.is_empty() { a.model.clone() } else { a.name.clone() };
            // Backhaul medium: normally the controller's FDB physical port
            // (node_ports).  A 1905 neighbor edge alone does NOT imply wireless
            // — a 2nd-hop node can uplink by cable (the earlier G1650 case).
            // But when ZTE's associated-client list shows this agent's radio
            // MAC as a Wi-Fi STA on its parent's BSS, that IS a genuine 4addr
            // wireless backhaul: the FDB only sees the wired segment upstream
            // of the parent and mislabels the whole path "wired".  Only this
            // association fact overrides the FDB verdict.
            let parent_agent = if a.parent.is_empty() { None } else {
                self.agents.iter().find(|p| p.mac.eq_ignore_ascii_case(&a.parent))
            };
            let parent_name = parent_agent
                .map(|p| if p.name.is_empty() { p.model.clone() } else { p.name.clone() })
                .unwrap_or_else(|| a.parent.clone());
            // Primary signal: TLV 0x07 reported this agent as a neighbor via
            // an upstream's backhaul *BSSID* (not an eth/radio MAC) — a direct
            // protocol-level proof of a 4addr wireless uplink.  Fall back to
            // the assoc-client match; both are stronger than the FDB, which
            // only sees the wired segment above the upstream.
            let tlv_wireless = Self::tlv_edge_wireless(
                self.wireless_backhaul_edges.get(&a.mac.to_ascii_lowercase()).map(|s| s.as_str()),
                parent_agent.map(|p| p.mac.as_str()));
            let assoc_wireless = parent_agent
                .map(|p| self.child_wireless_on_parent(a, p))
                .unwrap_or(false);
            let wireless_bh = tlv_wireless || assoc_wireless;
            let fdb_bh = hosts::port_link_info(
                &self.node_ports.get(&a.mac).cloned().unwrap_or_default());
            // Bandwidth is no longer probed: port_link_info returns an empty
            // rate slot.  Only the medium (bh.0) drives the topology display.
            let bh = if wireless_bh {
                ("wireless".to_string(), fdb_bh.1)
            } else {
                fdb_bh
            };
            // Diagnostic: count assoc_stations entries whose middle four bytes
            // match this agent (i.e. seen as a Wi-Fi STA anywhere).  Lets a
            // live deployment confirm whether the association evidence exists.
            let assoc_hits: Vec<String> = {
                let mid = |m: &[u8; 6]| -> [u8; 4] { [m[1], m[2], m[3], m[4]] };
                let now = now_secs();
                parse_mac(&a.mac).map(|am| {
                    self.assoc_stations.iter()
                        .filter(|(_, (_, seen))| now.saturating_sub(*seen) <= 300)
                        .filter_map(|(sta, (bssid, _))| parse_mac(sta)
                            .filter(|sm| mid(sm) == mid(&am)).map(|_| bssid.clone()))
                        .collect()
                }).unwrap_or_default()
            };
            let via_bss: Vec<String> = a.bss.iter()
                .filter(|b| b.stations > 0)
                .map(|b| format!("{}:{} sta", if b.radio.contains("5") || b.radio.contains("GL") { "5G" } else { "2.4G" }, b.stations))
                .collect();
            let mine: Vec<Value> = self.hosts.iter()
                .filter(|h| !h.parent.is_empty() && h.parent.eq_ignore_ascii_case(&a.mac))
                .map(|h| {
                    let mut j = self.host_json(h);
                    if let Value::Obj(map) = &mut j {
                        map.insert("via_node".into(), Value::Str(via_name.clone()));
                        map.insert("via_backhaul".into(), Value::Str(bh.0.clone()));
                        map.insert("via_rate".into(), Value::Str(bh.1.clone()));
                        map.insert("via_bss".into(), Value::Str(via_bss.join(", ")));
                    }
                    j
                }).collect();
            let n = mine.len() as i64;
            let mut j = a.to_json();
            if let Value::Obj(map) = &mut j {
                map.insert("clients".into(), Value::Arr(mine));
                map.insert("client_count".into(), Value::Num(n));
                // Backhaul link type + rate from the controller FDB port,
                // independent of the cascade parent (see `bh` above).
                let port = self.node_ports.get(&a.mac)
                    .cloned().unwrap_or_default();
                // A 4-address AP_VLAN netdev (<bss>.<sta-mac-suffix>) is
                // created by manage_backhaul_ports(); its presence is direct
                // evidence that this node currently rides a wireless backhaul.
                let is_4addr = port.contains('.')
                    && !port.starts_with("lan") && !port.starts_with("eth");
                map.insert("link_type".into(), Value::Str(bh.0.clone()));
                map.insert("link_rate".into(), Value::Str(bh.1.clone()));
                map.insert("port".into(), Value::Str(port));
                map.insert("bh_reason".into(), Value::Str(
                    if is_4addr { "wireless-4addr" }
                    else if tlv_wireless { "wireless-tlv7-bssid" }
                    else if assoc_wireless { "wireless-assoc" }
                    else { "fdb" }.into()));
                map.insert("assoc_hits".into(), Value::Arr(
                    assoc_hits.iter().cloned().map(Value::Str).collect()));
                // Upstream node for the cascade: UI draws child->parent edges
                // from this instead of assuming every node hangs off the root.
                map.insert("parent".into(), Value::Str(a.parent.clone()));
                map.insert("parent_name".into(), Value::Str(parent_name.clone()));
                // In agent mode the registrar is the real controller.  Mark it
                // so the topology view can render that node as the root.
                if !self.controller_mac.is_empty()
                    && a.mac.eq_ignore_ascii_case(&self.controller_mac) {
                    map.insert("is_controller".into(), Value::Bool(true));
                }
            }
            j
        }).collect();
        let local: Vec<Value> = self.hosts.iter().filter(|h| h.parent.is_empty())
            .map(|h| self.host_json(h)).collect();
        let unlinked: Vec<Value> = self.hosts.iter().filter(|h| h.parent == "?")
            .map(|h| self.host_json(h)).collect();
        let bh_bssids: Vec<String> = self.wireless_backhaul_edges.values()
            .map(|s| s.to_ascii_lowercase()).collect();
        let bss: Vec<Value> = self.bss.iter().map(|b| {
            let mut j = b.to_json();
            // TLV 0x07 naming this BSSID as an upstream backhaul BSSID is
            // protocol-level proof of a wireless edge, so it wins over the
            // locally-administered-bit heuristic when the two disagree.
            if !b.backhaul && !b.derived_backhaul()
                && bh_bssids.iter().any(|x| x == &b.bssid.to_ascii_lowercase())
            {
                if let Value::Obj(m) = &mut j {
                    m.insert("backhaul".into(), Value::Str("1".into()));
                }
            }
            j
        }).collect();
        let devices: Vec<Value> = self.devices.iter().map(DeviceRow::to_json).collect();
        let clients: Vec<Value> = self.clients.iter().map(ClientState::to_json).collect();
        let actions: Vec<Value> = self.actions.iter().map(|a| crate::obj! {
            "action" => a.action, "mac" => a.mac, "status" => a.status, "note" => a.note
        }).collect();
        crate::obj! {
            "running" => self.running, "attached" => self.attached,
            "al_mac" => self.al_mac, "controller_mac" => self.controller_mac,
            "iface" => self.iface, "role" => self.role,
            "rx_frames" => self.rx_frames, "tx_frames" => self.tx_frames,
            "wsc_m2_sent" => self.wsc_m2_sent,
            "autoconf_responses" => self.autoconf_responses,
            "oper_chan_reports" => self.oper_chan_reports,
            "combined_metrics_sent" => self.combined_metrics_sent,
            "mlo_tunnels_sent" => self.mlo_tunnels_sent,
            "renew_sent" => self.renew_sent,
            "vendor_queries" => self.vendor_queries,
            "unacked_control_frames" => self.unacked_control_frames,
            "rx_bad_frames" => self.rx_bad_frames,
            "rx_reassembled" => self.rx_reassembled,
            "rx_frag_dropped" => self.rx_frag_dropped,
            "acd_dropped" => self.acd_dropped,
            "acd_acl_truncated" => self.acd_acl_truncated,
            "btm_reports_rx" => self.btm_reports_rx,
            "btm_reports" => self.btm_reports.iter().map(|r| r.to_json()).collect::<Vec<Value>>(),
            "last_rx" => self.last_rx, "last_apply" => self.last_apply,
            "config_applied" => self.config_applied, "config_error" => self.config_error,
            "apply_notes" => self.apply_notes,
            "nodes" => nodes, "devices" => devices, "bss" => bss,
            "clients" => clients, "actions" => actions,
            "hosts" => self.hosts.iter().map(|h| self.host_json(h)).collect::<Vec<_>>(),
            "hosts_local" => local, "hosts_unlinked" => unlinked,
            "hosts_scanned" => self.hosts_scanned,
            "hosts_total" => self.hosts.len() as i64,
            // Diagnostic: what each agent claimed through TLV 0x06, and what
            // TLV 0x84 says about Wi-Fi stations.  When a terminal is hung
            // under the wrong node this is the first thing to look at.
            "client_claims" => crate::obj! {
                "tlv06" => self.agent_clients.iter().map(|(agent, clients)| {
                    let mut rows: Vec<(String, i64)> =
                        clients.iter().map(|(m, s)| (m.clone(), *s)).collect();
                    rows.sort();
                    (agent.clone(), rows)
                }).collect::<Vec<_>>(),
                "tlv84" => {
                    let mut rows: Vec<(String, (String, i64))> = self.assoc_stations.iter()
                        .map(|(m, (b, s))| (m.clone(), (b.clone(), *s))).collect();
                    rows.sort();
                    rows
                }
            },
            "sched" => crate::obj! {
                "rules" => self.sched.rules as i64,
                "off_all" => self.sched.off_all, "off_guest" => self.sched.off_guest
            },
            "firmware" => self.firmware,
            "epoch" => self.epoch, "daemon_pid" => std::process::id() as i64,
            // `daemon_restarts` used to alias `config_applied`, so the LuCI
            // "守护进程重启次数" counter climbed every time a configuration was
            // applied even though the process never restarted.  The process
            // does not restart itself (procd does), so the honest value is 0
            // and the useful number is when this instance came up.
            "daemon_restarts" => 0i64,
            "daemon_started" => process_start()
        }
    }
}

/// Epoch seconds at which this process started.  Constant for the lifetime of
/// the daemon, so it doubles as a cheap "has it been restarted" indicator.
fn process_start() -> i64 {
    static START: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *START.get_or_init(now_secs)
}

/// State of one (agent, radio) Channel Selection push.
#[derive(Clone, Debug, Default)]
pub struct RadioPush {
    pub channel: i64,
    pub power: i64,
    pub attempts: u32,
    pub last_sent: i64,
    pub acked: bool,
    /// A ZTE child only re-arms `AutoChannelEnabled` when it has first been
    /// told the channel it is already on, so a channel-0 ("auto") request is
    /// a two-frame sequence: the child's current channel, then 0.  This flag
    /// records that the first frame has gone out.
    pub auto_primed: bool,
    /// The channel byte actually put on the wire by the last frame.  An ACK
    /// for the priming frame must not be mistaken for the whole sequence
    /// being delivered.
    pub sent_channel: i64,
}

/// In-progress 1905 fragment reassembly for one (src, mid, msg_type).
#[derive(Clone, Debug)]
pub struct RxAsm {
    pub started: i64,
    pub updated: i64,
    pub bytes: usize,
    /// fragment id -> TLVs of that fragment (EOM stripped; re-added on merge).
    pub parts: BTreeMap<u8, Vec<m::Tlv>>,
}

/// WSC enrollee state for agent mode (the child side of an M1/M2 exchange).
#[derive(Clone)]
pub struct AgentEnrollee {
    pub secret: [u8; 32],      // our DH private key
    pub public: [u8; 192],     // our DH public key
    pub nonce: [u8; 16],       // our enrollee nonce
    pub registrar: [u8; 6],    // registrar AL MAC learned from 0x0008
    pub mid_search: u16,       // message id of the last Autoconf Search
    pub m1_sent: i64,          // second M1 was last sent (for retry)
    pub last_search: i64,      // second Search was last sent
    /// Whether we already sent 0x8008 for this Search/M1 round.  A real ZTE
    /// child reports each band once after M1; doing it again on every retry
    /// would re-arm the controller's 0x8013 timer and thrash the private phase.
    pub oper_chan_sent: bool,
    pub joined: bool,          // M2 decrypted + applied at least once
    /// Band this Search/M1 round is for: 0 = 2.4 GHz, 1 = 5 GHz.  A real child
    /// sends one Search per band (TLV 0x0e = 00 / 01) and the registrar returns
    /// that band's profile.  We must do the same or we only ever get 2.4 GHz.
    pub band: u8,
    /// Bitmask of bands whose M2 profile has been decrypted and applied:
    /// bit0 = 2.4 GHz done, bit1 = 5 GHz done.  `joined` means at least one.
    pub joined_bands: u8,
}

pub struct Ctrl {
    pub mid: u16,
    pub pending_m1: HashMap<u16, (M1, [u8; 6], [u8; 6])>,
    pub fragments: HashMap<u16, Vec<m::Frame>>,
    /// Generic 1905 fragment reassembly, keyed by (src AL MAC, msg_id,
    /// msg_type).  Only messages that arrive fragmented enter this map;
    /// 0x0009 keeps its dedicated per-message WSC handling.
    pub rx_asm: HashMap<(String, u16, u16), RxAsm>,
    /// Last second a malformed-frame warning was logged (rate limit).
    pub rx_bad_log_at: i64,
    pub last_announce: i64,
    pub last_metrics: i64,
    pub last_config_hash: u64,
    /// "<agent mac>:<radio index>" -> outstanding channel / power request.
    pub radio_push: HashMap<String, RadioPush>,
    /// MAC -> earliest second a power-only Channel Selection may be re-sent
    /// after a fresh M2.  The child's radio is being reconfigured at that
    /// point, so an immediate re-send would tear down the link it re-onboarded
    /// on.  Used together with clearing `radio_push` in invalidate_pushes().
    pub radio_defer: HashMap<String, i64>,
    /// "<agent mac>" -> last second this node changed the address it sources
    /// frames from.  Rate-limits the "drop stale topology + re-push config"
    /// reaction so a node that alternates between two source addresses cannot
    /// have its push cache wiped on every frame.
    pub wire_change_at: HashMap<String, i64>,
    /// "<agent mac>:discovery" -> last time we answered its announcement,
    /// so a burst of duplicate Topology Discovery frames is not amplified.
    pub last_discovery: HashMap<String, i64>,
    /// "<agent mac>:policy" -> online epoch for which 0x8003 was sent.
    pub policy_epoch: HashMap<String, i64>,
    /// "<agent mac>" -> online epoch for which the Higher Layer Query (0x000d)
    /// was already sent.  A node's IPv4 does not change while it stays up, so
    /// repeating the query on every announce was pure control-plane noise.
    pub higher_layer_epoch: HashMap<String, i64>,
    /// "<agent mac>" -> second at which a Combined Infrastructure Metrics
    /// CMDU (0x8013) is due.  The factory arms a short timer after ACKing an
    /// Operating Channel Report; several reports collapse into one frame.
    pub combined_due: HashMap<String, i64>,
    /// "<agent mac>" -> last second 0x8013 was emitted (rate limit).
    pub combined_last: HashMap<String, i64>,
    /// "<agent mac>" -> (online epoch, attempts, last second) for the 0200fe
    /// MLO tunnel; a fresh online epoch gets a fresh set of up to 4 retries.
    pub mlo_push: HashMap<String, (i64, u32, i64)>,
    /// Two-band AP-Autoconfiguration Renew.  FEATURE_MAP section 9: "both
    /// bands Renew -> 12 vendor query pairs".  Renews sent before the child
    /// is online are discarded, so retry a few times after the grace period.
    ///
    /// Keyed by agent MAC.  A Renew is multicast, so one frame serves every
    /// child that still needs it, but the budget and the 20 s spacing have to
    /// be per child: a single global counter lets the first child that joins
    /// burn all four attempts and starves any child that appears later.
    pub last_renew: HashMap<String, i64>,
    pub renew_attempts: HashMap<String, u32>,
    /// "<agent mac>" -> (second of the last M2 we sent, fingerprint of the
    /// profile set it carried).
    ///
    /// A child whose own control plane rides its backhaul link loses that link
    /// every time it applies a fresh M2 — the firmware restarts the radios.
    /// Answering each repeated M1 unconditionally therefore produces a stable
    /// 13 s loop: M1 -> M2 -> radio restart -> deauth -> reassoc -> M1.  The
    /// loop looks like "the AP keeps dropping" and costs 60-70% of the pings
    /// while it runs.  An identical profile inside the window is answered
    /// once; a real change (new SSID/key/slot set) always goes through.
    pub m2_gate: HashMap<String, (i64, u64)>,
    /// Resolved controller AL MAC.  "auto" uses the AF_PACKET interface MAC so
    /// we never collide with a demoted factory master that is now an agent.
    pub resolved_al: Option<[u8; 6]>,
    /// Agent-mode WSC enrollee state.  None until we start a search.
    pub agent_enrollee: Option<AgentEnrollee>,
    /// Registrar AL MACs already learned from an Autoconf Response this run.
    pub agent_registrars: Vec<[u8; 6]>,
    /// Collected M2 WSC lists keyed by message id, waiting for last fragment.
    pub agent_m2_lists: HashMap<u16, Vec<Vec<u8>>>,
    /// Last second we broadcast a Topology Notification (0x0001).  The factory
    /// controller builds its mesh map from these; without one we answer queries
    /// but stay invisible in the topology view.
    pub agent_last_notify: i64,
    /// Set when an M2 actually changed our local WiFi config (SSID/key/slot).
    /// Consumed by `agent_tick` to run one `wifi reload` off the receive thread:
    /// reloading inline would block 1905 RX for seconds, and doing it on every
    /// M2 would thrash the radio because the registrar re-Renews every ~24 s.
    pub agent_wifi_dirty: bool,
    /// Which band the next registrar Renew should refresh.  The factory
    /// controller drives WSC one band at a time: a Renew after our M2 means
    /// "re-run enrollee", but it carries no band hint.  Alternating here makes
    /// consecutive Renews cover 2.4 GHz and 5 GHz in turn -- otherwise a
    /// hard-coded 5 GHz search never pulls a changed 2.4 GHz profile down.
    pub agent_renew_band: u8,
    /// Client-control actions (0x8016 Assoc Control / 0x8014 Steering) queued
    /// by the receive thread and drained by `agent_tick`.  Applying a ban or a
    /// kick calls out to ubus and can block for tens of milliseconds, which is
    /// why it never runs inline in the frame handler.
    pub agent_client_actions: Vec<AgentClientAction>,
    /// The factory controller does not send 0x8013 to a child whose AL MAC is
    /// not in its P1905DeviceInfo ZTEDevFlag table (verified on G100S: our
    /// 0x8008 is ACKed but no CombinedMetrics follows).  A real ZTE child
    /// enters that phase by sending the 12 vendor queries itself, so we do the
    /// same once after the first successful M2 instead of waiting forever.
    pub agent_vendor_queries_sent: bool,
    /// Message ids of the 0x0004 queries we sent after M2.  A master reply
    /// reuses the same mid; class 2 replies can be a bare header (empty ACL),
    /// so mid matching -- not sub-TLV presence -- is the reliable direction
    /// check and prevents an answer/query ping-pong.
    pub agent_vendor_query_mids: Vec<u16>,
    /// Already-applied reply message ids.  Factory retransmits class-2
    /// replies; applying them again would rewrite UCI hundreds of times a second.
    pub agent_vendor_reply_done: Vec<u16>,
    /// MACs we last pushed a ban for.  apply() sends an 0x8016 allow for these
    /// before re-applying the current UCI ban list, so a rule removed from UCI
    /// is actually un-banned on the agents -- keeping device state in sync
    /// with the declarative UCI list (empty list = no restrictions anywhere).
    pub last_ban_macs: Vec<String>,
    /// Throttle/signature for the declarative "all SSIDs" bans.  A controller
    /// restart applies the UCI list before agents have reported their BSS
    /// lists, so apply() can find no BSSID to send to; reconcile() re-pushes
    /// the (idempotent) per-BSS frames once the lists arrive and every minute
    /// after that, including for an agent that comes online later.
    pub all_bss_last_push: i64,
    pub all_bss_sig: String,
    /// Signature of the local ACL config (policies + rules, not SSID/key).
    /// `agent_tick` compares it each pass; a change flags `agent_wifi_dirty`
    /// so our own APs pick up a blacklist edit without needing an M2 Renew.
    pub local_acl_sig: String,
    /// Wired MAC set seen on the previous housekeeping tick.  `None` before
    /// the first sample so boot does not look like a link-up event.
    pub last_wired: Option<HashSet<String>>,
}

/// One client-control action received from the controller while we are an
/// agent.  `ban` maps to hostapd's timed deny list, `allow` clears it, and
/// `kick` disassociates immediately without a ban.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentClientAction {
    Ban { mac: [u8; 6], seconds: u16 },
    Allow { mac: [u8; 6] },
    Kick { mac: [u8; 6] },
}

pub struct Engine {
    pub config_path: PathBuf,
    pub run_dir: PathBuf,
    pub cfg: RwLock<Config>,
    pub effective: RwLock<Config>,
    pub state: RwLock<State>,
    pub sock: RwLock<Option<Arc<RawSocket>>>,
    pub ctrl: Mutex<Ctrl>,
    pub started: i64,
    /// Passive capture mode: receive and decode 1905 frames but never transmit
    /// a single CMDU.  Used to validate AF_PACKET / multicast reception on a
    /// live LAN without disturbing the factory controller.
    pub observe: bool,
    /// Signature of the WSC-carried profile (SSID / key / security / slots).
    /// A Renew is only sent when this changes.  Channel and power travel in
    /// 0x8006 and must not trigger a re-onboarding, because a child that
    /// re-runs WSC resets its radio to factory full power.
    pub wsc_sig: Mutex<String>,
    /// Ports whose creation last failed; keeps the 2 s housekeeping tick from
    /// repeating the same error forever.
    pub port_errors: Mutex<Vec<String>>,
    /// Per-port (last byte counter, timestamp) used to retire a port once it
    /// has carried no traffic for a few minutes — which is what happens when
    /// the child falls back to its wired uplink.
    pub port_idle: Mutex<HashMap<String, (u64, i64)>>,
    /// When a port's station first went missing, so a one-second
    /// re-association does not tear the port down and rebuild it.
    pub port_absent: Mutex<HashMap<String, i64>>,
    /// Failed retire attempts: next allowed try and how many have failed, so a
    /// stuck DEL_INTERFACE backs off instead of retrying every tick.
    pub port_retry: Mutex<HashMap<String, (i64, u32)>>,
}

/// Operating class for a BTM steering target, from the BSS band.
///
/// ZTE firmware rejects a 0x8014 target whose operating class / channel are
/// both 0, so the old `(bssid, 0, 0)` list meant "kick" silently did nothing.
/// 0x0d / 0x28 are the same classes the 22-byte 0x94 AP Metrics TLV carries on
/// real devices (see `map1905::operating_class`).  An unknown band stays 0
/// rather than guessing a band -- a wrong class is worse than none.
fn steer_opclass(band: &str) -> u8 {
    match band {
        "24g" => 0x0d,
        "5g" => 0x28,
        _ => 0,
    }
}

/// Channel for a BTM steering target.  `BssRow::channel` is a decimal string
/// and is `""` whenever the agent has not reported that radio's 0x8f Operating
/// Channel Report yet, so an unknown channel stays 0.
fn steer_channel(channel: &str) -> u8 {
    channel.trim().parse::<u8>().unwrap_or(0)
}

impl Engine {
    /// Online staleness timeout in seconds.  A direct child sends 1905 frames
    /// regularly, so 60s is fine.  A cascaded child (2nd hop / has an upstream
    /// parent) rarely sends frames with itself as src; its liveness comes from
    /// the parent's TLV 0x07 neighbor report (now used as an indirect heartbeat
    /// in TOPO_RESPONSE handling).  Measured on 111.1: the parent reports a live
    /// child every 2-6s and drops it within 10s of power-off.  A modest 90s grace
    /// covers that cadence plus scheduling jitter, while letting a gone child
    /// time out promptly (well before the old 240s that hid real outages).
    pub fn online_timeout(a: &Agent) -> i64 {
        if a.hops > 1 || !a.parent.is_empty() { 90 } else { 60 }
    }

    pub fn new(config_path: PathBuf, run_dir: PathBuf, cfg: Config) -> Engine {
        Self::build(config_path, run_dir, cfg, false)
    }

    pub fn new_observe(config_path: PathBuf, run_dir: PathBuf, cfg: Config) -> Engine {
        Self::build(config_path, run_dir, cfg, true)
    }

    fn build(config_path: PathBuf, run_dir: PathBuf, cfg: Config, observe: bool) -> Engine {
        let eff = cfg.clone();
        let acl_sig = local_acl_signature(&cfg);
        Engine {
            config_path, run_dir,
            cfg: RwLock::new(cfg),
            effective: RwLock::new(eff),
            state: RwLock::new(State::default()),
            sock: RwLock::new(None),
            wsc_sig: Mutex::new(String::new()),
            port_errors: Mutex::new(Vec::new()),
            port_idle: Mutex::new(HashMap::new()),
            port_absent: Mutex::new(HashMap::new()),
            port_retry: Mutex::new(HashMap::new()),
            ctrl: Mutex::new(Ctrl {
                mid: 0x3000,
                pending_m1: HashMap::new(),
                fragments: HashMap::new(),
                rx_asm: HashMap::new(),
                rx_bad_log_at: 0,
                last_announce: 0,
                last_metrics: 0,
                last_config_hash: 0,
                radio_push: HashMap::new(),
                radio_defer: HashMap::new(),
                wire_change_at: HashMap::new(),
                last_discovery: HashMap::new(),
                policy_epoch: HashMap::new(),
                higher_layer_epoch: HashMap::new(),
                combined_due: HashMap::new(),
                combined_last: HashMap::new(),
                mlo_push: HashMap::new(),
                last_renew: HashMap::new(),
                renew_attempts: HashMap::new(),
                m2_gate: HashMap::new(),
                resolved_al: None,
                agent_enrollee: None,
                agent_registrars: Vec::new(),
                agent_m2_lists: HashMap::new(),
                agent_last_notify: 0,
                agent_wifi_dirty: false,
                agent_renew_band: 0,
                agent_client_actions: Vec::new(),
                agent_vendor_queries_sent: false,
                agent_vendor_query_mids: Vec::new(),
                agent_vendor_reply_done: Vec::new(),
                last_ban_macs: Vec::new(),
                all_bss_last_push: 0,
                all_bss_sig: String::new(),
                local_acl_sig: acl_sig,
                last_wired: None,
            }),
            started: now_secs(),
            observe,
        }
    }

    pub fn log(&self, msg: impl AsRef<str>) {
        eprintln!("{} {}", timestamp(), msg.as_ref());
    }

    /// Log at most once per `key` for the lifetime of the process.  Used for
    /// conditions that are re-evaluated on every vendor query / housekeeping
    /// tick but only need to be reported once.
    pub fn log_once(&self, key: impl Into<String>, msg: impl AsRef<str>) {
        static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeSet<String>>> =
            std::sync::OnceLock::new();
        let seen = SEEN.get_or_init(|| std::sync::Mutex::new(Default::default()));
        let mut guard = seen.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(key.into()) { self.log(msg); }
    }

    pub fn al_mac(&self) -> [u8; 6] {
        if let Some(a) = lock_m(&self.ctrl).resolved_al { return a; }
        let s = lock_rd(&self.cfg).main.al_mac.clone();
        parse_mac(&s).unwrap_or([0x20, 0x20, 0x51, 0x82, 0x6b, 0xf4])
    }

    fn controller_ip(&self) -> [u8; 4] {
        let s = lock_rd(&self.cfg).main.controller_ip.clone();
        let mut out = [192u8, 168, 1, 1];
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() == 4 {
            for (i, p) in parts.iter().enumerate() {
                if let Ok(x) = p.parse::<u8>() { out[i] = x; }
            }
        }
        out
    }

    pub fn open_socket(&self) -> Result<String, String> {
        let (iface, configured) = {
            let c = lock_rd(&self.cfg);
            (c.main.iface.clone(), c.main.al_mac.clone())
        };
        let sock = RawSocket::open(&iface).map_err(|e| format!("AF_PACKET {iface}: {e}"))?;
        let resolved = if configured.eq_ignore_ascii_case("auto") || configured.trim().is_empty() {
            sock.mac
        } else {
            parse_mac(&configured).unwrap_or(sock.mac)
        };
        lock_m(&self.ctrl).resolved_al = Some(resolved);
        let note = format!("iface={} local_mac={} al_mac={}", iface, mac_text(&sock.mac), mac_text(&resolved));
        *lock_wr(&self.sock) = Some(Arc::new(sock));
        {
            let mut s = lock_wr(&self.state);
            s.running = true;
            s.attached = true;
            s.iface = iface;
            s.al_mac = mac_text(&resolved);
            let role = lock_rd(&self.cfg).main.mesh_role.clone();
            // Only an agent has an *upstream* controller, and master/slave must
            // not carry a stale registrar MAC from a previous agent session.
            // But "who is the controller" is still a meaningful question and
            // the field used to be left empty in that role, so the LuCI
            // controller column was always blank.  Report ourselves.
            s.controller_mac = if role == "agent" { String::new() } else { mac_text(&resolved) };
            s.role = role;
            s.firmware.insert("controller".into(), "ztemeshd (native 1905)".into());
        }
        self.log(format!("1905 controller socket opened: {note}"));
        Ok(note)
    }

    fn next_mid(&self) -> u16 {
        let mut c = lock_m(&self.ctrl);
        c.mid = c.mid.wrapping_add(1);
        if c.mid < 0x3000 { c.mid = 0x3000; }
        c.mid
    }

    pub fn send_frame(&self, f: &m::Frame) -> Result<(), String> {
        if self.observe { return Ok(()); }
        let sock = lock_rd(&self.sock).clone();
        let s = sock.ok_or("1905 socket is not open")?;
        // Refuse to put a frame on the wire that cannot be expressed: an
        // oversized TLV used to be written with a truncated 16-bit length and
        // the full value, which desynchronises the receiver's TLV stream.
        for t in &f.tlvs {
            if t.value.len() > 0xffff {
                return Err(format!(
                    "TLV 0x{:02x} value is {} bytes, which does not fit the 16-bit length field",
                    t.kind, t.value.len()));
            }
        }
        // Keep small frames byte-for-byte identical to before.  Only when the
        // TLV stream exceeds one Ethernet frame do we split it into 1905
        // fragments (fragment id ascending, last-fragment flag on the final
        // one, EOM only in the final fragment).  This lets a multi-TLV vendor
        // ACL reply (up to 4 x ~1KB) actually reach the agent.
        let body: Vec<&m::Tlv> = f.tlvs.iter().filter(|t| t.kind != m::T_EOM).collect();
        let body_bytes: usize = body.iter().map(|t| 3 + t.value.len()).sum();
        if body_bytes <= 1400 {
            let bytes = f.try_bytes(false)?;
            s.send(&bytes, &f.dst).map_err(|e| e.to_string())?;
            let mut st = lock_wr(&self.state);
            st.tx_frames += 1;
            return Ok(());
        }
        let mut chunks: Vec<Vec<m::Tlv>> = Vec::new();
        let mut cur: Vec<m::Tlv> = Vec::new();
        let mut size = 0usize;
        for t in body {
            let need = 3 + t.value.len();
            if !cur.is_empty() && size + need > 1400 {
                chunks.push(std::mem::take(&mut cur));
                size = 0;
            }
            cur.push(t.clone());
            size += need;
        }
        if !cur.is_empty() { chunks.push(cur); }
        if chunks.len() > 255 {
            return Err(format!("frame needs {} fragments (>255)", chunks.len()));
        }
        let n = chunks.len();
        for (i, mut chunk) in chunks.into_iter().enumerate() {
            let last = i + 1 == n;
            if last { chunk.push(m::eom()); }
            let ff = m::Frame {
                dst: f.dst, src: f.src, msg_type: f.msg_type, msg_id: f.msg_id,
                fragment: i as u8,
                flags: if last { f.flags | m::FLAG_LAST_FRAGMENT }
                       else { f.flags & !m::FLAG_LAST_FRAGMENT },
                tlvs: chunk,
            };
            let bytes = ff.try_bytes(false)?;
            s.send(&bytes, &f.dst).map_err(|e| e.to_string())?;
            let mut st = lock_wr(&self.state);
            st.tx_frames += 1;
        }
        Ok(())
    }

    /// Feed one parsed CMDU into the receive path.  0x0009 is deliberately
    /// passed straight through: the WSC M2 path already collects its own
    /// multi-frame WSC TLVs per message id (`agent_m2_lists`), and M1 is a
    /// single frame.  Every other CMDU type goes through generic reassembly.
    pub fn feed_frame(&self, f: m::Frame) {
        if f.msg_type == m::AP_AUTOCONF_WSC {
            self.handle_frame(f);
            return;
        }
        let is_last = f.flags & m::FLAG_LAST_FRAGMENT != 0;
        if f.fragment == 0 && is_last {
            self.handle_frame(f);
            return;
        }
        self.reassemble_frame(f);
    }

    /// Count and (rate-limited) log a malformed 1905 frame.
    fn note_bad_frame(&self, bytes: &[u8], why: &str) {
        let total = {
            let mut st = lock_wr(&self.state);
            st.rx_bad_frames += 1;
            st.rx_bad_frames
        };
        let now = now_secs();
        let due = {
            let mut c = lock_m(&self.ctrl);
            if now - c.rx_bad_log_at >= 10 {
                c.rx_bad_log_at = now;
                true
            } else { false }
        };
        if due {
            let mut hint = String::new();
            if bytes.len() >= 12 {
                let mut s = [0u8; 6];
                s.copy_from_slice(&bytes[6..12]);
                hint = format!(" src={}", mac_text(&s));
            }
            self.log(format!("rx malformed 1905 frame ({} bytes, total {}){}: {why}",
                             bytes.len(), total, hint));
        }
    }

    /// Buffer one 1905 fragment; when the final fragment arrives with a
    /// contiguous sequence from 0, merge TLVs in fragment order and deliver
    /// one `Frame` to `handle_frame`.  Incomplete groups expire after 3 s.
    fn reassemble_frame(&self, f: m::Frame) {
        let now = now_secs();
        let src = mac_text(&f.src);
        let key = (src.clone(), f.msg_id, f.msg_type);
        let is_last = f.flags & m::FLAG_LAST_FRAGMENT != 0;
        let frag = f.fragment;
        let non_eom: Vec<m::Tlv> = f.tlvs.iter()
            .filter(|t| t.kind != m::T_EOM).cloned().collect();
        let flen: usize = non_eom.iter().map(|t| 3 + t.value.len()).sum();
        let mut dropped = 0u64;
        let mut warn: Option<String> = None;
        let mut merged: Option<(m::Frame, usize)> = None;

        {
            let mut c = lock_m(&self.ctrl);
            // expire stale partials
            let stale: Vec<(String, u16, u16)> = c.rx_asm.iter()
                .filter(|(_, a)| now - a.updated > 3)
                .map(|(k, _)| k.clone()).collect();
            for k in stale {
                c.rx_asm.remove(&k);
                dropped += 1;
                if warn.is_none() {
                    warn = Some(format!("fragment group {} mid=0x{:04x} expired", k.0, k.1));
                }
            }
            if frag != 0 && !c.rx_asm.contains_key(&key) {
                dropped += 1;
                warn = Some(format!(
                    "fragment {} from {src} mid=0x{:04x} has no first fragment (dropped)",
                    frag, f.msg_id));
            } else {
                let mut too_big = false;
                let mut complete_parts = false;
                {
                    let a = c.rx_asm.entry(key.clone()).or_insert_with(|| RxAsm {
                        started: now, updated: now, bytes: 0, parts: BTreeMap::new(),
                    });
                    if let Some(prev) = a.parts.get(&frag) {
                        let old: usize = prev.iter().map(|t| 3 + t.value.len()).sum();
                        a.bytes = a.bytes.saturating_sub(old);
                    }
                    a.parts.insert(frag, non_eom);
                    a.bytes = a.bytes.saturating_add(flen);
                    a.updated = now;
                    too_big = a.bytes > 65535 || a.parts.len() > 16;
                    if is_last && !too_big {
                        complete_parts = (0..=frag).all(|i| a.parts.contains_key(&i));
                    }
                }
                if too_big {
                    let asm = c.rx_asm.remove(&key).unwrap();
                    dropped += 1;
                    warn = Some(format!(
                        "fragment group {src} mid=0x{:04x} exceeds limits ({} parts, {} bytes)",
                        f.msg_id, asm.parts.len(), asm.bytes));
                } else if is_last {
                    if complete_parts {
                        let asm = c.rx_asm.remove(&key).unwrap();
                        let count = asm.parts.len();
                        let mut tlvs: Vec<m::Tlv> = Vec::new();
                        for (_, part) in asm.parts { tlvs.extend(part); }
                        tlvs.push(m::eom());
                        let n_tlvs = tlvs.len();
                        let out = m::Frame {
                            dst: f.dst, src: f.src, msg_type: f.msg_type,
                            msg_id: f.msg_id, fragment: 0, flags: f.flags, tlvs,
                        };
                        merged = Some((out, count.max(n_tlvs)));
                    } else {
                        c.rx_asm.remove(&key);
                        dropped += 1;
                        warn = Some(format!(
                            "fragment {frag} from {src} mid=0x{:04x} arrived with a gap (dropped)",
                            f.msg_id));
                    }
                }
            }
        }

        if dropped > 0 {
            let mut st = lock_wr(&self.state);
            st.rx_frag_dropped += dropped;
        }
        if let Some(w) = warn {
            self.log(format!("rx fragment: {w}"));
        }
        if let Some((out, n)) = merged {
            {
                let mut st = lock_wr(&self.state);
                st.rx_reassembled += 1;
            }
            self.log(format!("rx reassembled {} from {src} mid=0x{:04x} ({} fragments, {} TLVs)",
                             m::cmdu_name(out.msg_type), out.msg_id, n, out.tlvs.len()));
            self.handle_frame(out);
        }
    }

    /// True when the user asked this box to be an agent instead of the mesh
    /// controller.  In that mode we keep listening (so the node list still
    /// updates) but never answer discovery / autoconfiguration / WSC, and never
    /// announce or push configuration: otherwise two masters fight over the
    /// same children.
    fn is_slave(&self) -> bool {
        lock_rd(&self.effective).main.mesh_role == "slave"
    }

    /// True in active agent mode: this box is a 1905/Multi-AP child of a real
    /// controller (the factory G100).  Unlike `slave` (pure listener), an agent
    /// answers queries, runs the WSC enrollee flow and applies the issued
    /// profile, but never announces itself as a controller or pushes config.
    fn is_agent(&self) -> bool {
        lock_rd(&self.effective).main.mesh_role == "agent"
    }

    /// True when this box must not act as a controller.
    ///
    /// Both `slave` (pure listener) and `agent` (active child of a real
    /// controller) qualify: in either role, announcing, applying, reconciling
    /// or driving node actions would put a second master on the wire.  The
    /// housekeeping loop in `start()` already skipped all of this for those
    /// roles, but every RPC entry point -- LuCI 下发, 重启控制器, 重启节点,
    /// 指示灯, 封禁/踢出 -- reached them unguarded, so one click in agent mode
    /// re-announced this box as a controller and re-pushed policy to the very
    /// children the real controller owns.
    fn is_passive(&self) -> bool { self.is_slave() || self.is_agent() }

    /// Periodically announce the controller.  Using the factory AL MAC and the
    /// factory identity vendor TLV keeps existing agents from re-pairing.
    pub fn announce(&self) {
        if self.is_passive() { return; }
        let al = self.al_mac();
        let discovery = m::topology_discovery_mid(&al, self.next_mid());
        if let Err(e) = self.send_frame(&discovery) { self.log(format!("WARN announce: {e}")); }
        // Only online agents are worth querying.  A Topology Query to a node
        // that is not answering is pure control-plane noise, and at the default
        // 30 s announce interval that was a permanent drip for every stale
        // entry in the table.
        let macs: Vec<String> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online).map(|a| a.mac.clone()).collect()
        };
        for mac in macs {
            if let Some(dst) = self.dst_for(&mac) { self.query_topology(&mac, &dst, &al); }
        }
        lock_m(&self.ctrl).last_announce = now_secs();
    }

    /// The factory always sends Topology Query and Higher Layer Query as a
    /// pair; the Higher Layer Response is where the agent reports its IPv4.
    ///
    /// The Higher Layer Query (0x000d) goes out **once per online epoch**.  A
    /// node's address does not change while it stays up, the reply is not
    /// trusted on this firmware anyway (node addresses come from the DHCP lease
    /// / ARP table), and repeating it on every announce was pure noise.
    fn query_topology(&self, mac: &str, dst: &[u8; 6], al: &[u8; 6]) {
        let q = m::topology_query(dst, al, self.next_mid());
        if let Err(e) = self.send_frame(&q) { self.log(format!("WARN topo query: {e}")); }
        let epoch = lock_rd(&self.state).agents.iter()
            .find(|a| a.mac.eq_ignore_ascii_case(mac))
            .map(|a| a.online_since).unwrap_or(0);
        let due = {
            let mut c = lock_m(&self.ctrl);
            if c.higher_layer_epoch.get(mac).copied() == Some(epoch) { false }
            else { c.higher_layer_epoch.insert(mac.to_string(), epoch); true }
        };
        if due {
            let h = m::higher_layer_query(dst, al, self.next_mid());
            if let Err(e) = self.send_frame(&h) { self.log(format!("WARN higher layer query: {e}")); }
        }
    }

    /// Periodically ask each online child for its Topology Response.  ZTE
    /// agents list their associated Wi-Fi stations in TLV 0x84 of that reply;
    /// without an active query an already-onboarded child never sends it, so
    /// the controller would see all its stations as wired in the bridge FDB.
    fn query_children_topology(&self) {
        let al = self.al_mac();
        let macs: Vec<String> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online).map(|a| a.mac.clone()).collect()
        };
        for mac in macs {
            let Some(dst) = self.dst_for(&mac) else { continue };
            let q = m::topology_query(&dst, &al, self.next_mid());
            let _ = self.send_frame(&q);
        }
    }

    /// AP Metrics Query listing the BSSIDs the agent reported in its
    /// AP Operational BSS TLV; an empty list means "all BSSes".
    /// A child that answers an AP Metrics Query or sends an Operating Channel
    /// Report is demonstrably already onboarded.
    ///
    /// `joined` used to be set only when this process answered an M1, so after
    /// a controller restart every child looked un-onboarded and channel/power
    /// were never pushed again.  Marking it from these two answers makes a
    /// restart non-destructive without sending a needless Renew.
    fn mark_joined(&self, mac: &str) {
        let mut st = lock_wr(&self.state);
        if let Some(a) = st.agents.iter_mut().find(|a| a.mac == mac) {
            if !a.joined {
                a.joined = true;
                a.joined_at = now_secs();
            }
        }
    }

    fn query_metrics(&self, mac: &str) {
        let dst = match self.dst_for(mac) { Some(d) => d, None => return };
        let bssids: Vec<[u8; 6]> = {
            let s = lock_rd(&self.state);
            s.agents.iter().find(|a| a.mac == mac)
                .map(|a| a.bss.iter().filter_map(|b| parse_mac(&b.bssid)).take(16).collect())
                .unwrap_or_default()
        };
        let q = m::ap_metrics_query_bss(&dst, &self.al_mac(), self.next_mid(), &bssids);
        let _ = self.send_frame(&q);
    }

    /// Normalize a MAC reported in a Neighbor List to an AL MAC we know.
    /// ZTE agents report radio MACs (AL MAC with the first byte bumped), so match
    /// on the middle four bytes, which are stable across AL/radio/4addr forms.
    /// Returns None for nodes we have never seen (not a 1905 agent).
    pub fn neighbor_to_agent(mac: &[u8; 6], agents: &[Agent], self_al: &str) -> Option<String> {
        // A multicast address is never a node.
        if mac[0] & 0x01 != 0 { return None; }
        let mid = |m: &[u8; 6]| -> [u8; 4] { [m[1], m[2], m[3], m[4]] };
        let key = mid(mac);
        // Controller first: a neighbor pointing at us is a direct child.
        //
        // This test deliberately runs BEFORE the locally-administered-bit
        // rejection.  A node names its wired neighbour by that neighbour's
        // *interface* address, and on this controller every interface address
        // is derived from the AL MAC with the local bit set (br-lan
        // `98:1e:89:3b:24:20` -> port/BSS `9a:1e:89:3b:24:2x`).  Rejecting
        // those first meant a cabled child never got an edge to the root, so
        // the BFS could only reach it through a sibling that happened to list
        // it — and the topology showed it as a second-hop node behind that
        // sibling.
        if let Some(me) = parse_mac(self_al) {
            if mid(&me) == key { return Some(self_al.to_ascii_lowercase()); }
        }
        for a in agents {
            if a.mac.eq_ignore_ascii_case(self_al) { continue; }
            if let Some(m) = parse_mac(&a.mac) {
                if mid(&m) == key { return Some(a.mac.to_ascii_lowercase()); }
            }
            // The node may be named by the address it currently answers on
            // (apcli STA MAC on a wireless backhaul, bridge MAC on a cable).
            if !a.wire_mac.is_empty() {
                if let Some(m) = parse_mac(&a.wire_mac) {
                    if mid(&m) == key { return Some(a.mac.to_ascii_lowercase()); }
                }
            }
        }
        // Anything left that carries the local bit is a bridge ID, not a node.
        None
    }

    /// Two nodes can only form a cascade when they reach the controller on the
    /// SAME bridge port: a child behind a parent arrives on the parent's port,
    /// never on a port of its own.  ZTE's TLV 0x07 neighbour list leaks
    /// same-segment peers, so without this test a sibling that merely lists
    /// another sibling becomes its "parent".  Unknown port on either side
    /// means "cannot decide" and is not pruned.
    pub fn same_segment(a: &str, b: &str, ports: &HashMap<String, String>) -> bool {
        match (ports.get(a), ports.get(b)) {
            (Some(pa), Some(pb)) => pa.eq_ignore_ascii_case(pb),
            _ => true,
        }
    }

    /// Pure BFS over the neighbor graph, rooted at the controller.  Returns
    /// (hops, parent) keyed by lowercase AL MAC.  Undirected: an edge counts in
    /// either direction because only one side may have reported it.  Kept
    /// separate from state so the cascade logic can be selftested directly.
    pub fn topology_bfs(
        adj: &HashMap<String, Vec<String>>,
        self_al: &str,
    ) -> (HashMap<String, i64>, HashMap<String, String>) {
        let root = self_al.to_ascii_lowercase();
        let mut hops: HashMap<String, i64> = HashMap::new();
        let mut parent: HashMap<String, String> = HashMap::new();
        let mut queue: Vec<String> = vec![root.clone()];
        hops.insert(root.clone(), 0);
        let mut head = 0usize;
        while head < queue.len() {
            let node = queue[head].clone(); head += 1;
            let d = *hops.get(&node).unwrap_or(&0);
            let mut others = adj.get(&node).cloned().unwrap_or_default();
            for (other, edges) in adj.iter() {
                if edges.contains(&node) { others.push(other.clone()); }
            }
            for next in others {
                if hops.contains_key(&next) || next == root { continue; }
                // Parent must be one the CHILD itself reported, not a same-L2
                // sibling that merely listed the child as its neighbor.  ZTE
                // TLV7 neighbor lists leak same-segment peers: a wired child
                // can appear in an upstreams' list even though it never named
                // that upstream.  Using such reverse edges lets two upstreams
                // fight over the parent (flapping hops/parent/link).  When the
                // child has reported neighbors, only honour an edge the child
                // itself acknowledged; fall back to undirected edges only if
                // the child has not reported any neighbors yet.
                if node != root {
                    if let Some(child_neighbors) = adj.get(&next) {
                        if !child_neighbors.is_empty()
                            && !child_neighbors.iter().any(|x| x.eq_ignore_ascii_case(&node))
                        {
                            continue;
                        }
                    }
                }
                hops.insert(next.clone(), d + 1);
                // Direct children of the controller have no upstream agent:
                // leave their parent empty so only true cascades carry a parent.
                if node != root { parent.insert(next.clone(), node.clone()); }
                queue.push(next);
            }
        }
        (hops, parent)
    }

    /// Rebuild hops + parent for every online agent from the 0x07 Neighbor
    /// List graph (BFS rooted at the controller).  A child that only lists
    /// another agent as its neighbor is one hop further out, and that agent
    /// becomes its parent — so a wireless cascade shows up as hops=2 in the
    /// topology instead of every node looking directly attached.
    fn recompute_topology(&self) {
        let mut st = lock_wr(&self.state);
        let self_al = st.al_mac.to_ascii_lowercase();
        let agents_snapshot = st.agents.clone();
        // Controller-side bridge port per node.  Two agents that reach the
        // controller on DIFFERENT physical ports cannot be a cascade: a child
        // behind a parent arrives on the parent's port, never on a port of its
        // own.  ZTE's TLV 0x07 neighbour list leaks same-segment peers, so
        // without this test a sibling that merely lists another sibling becomes
        // its "parent" — exactly what happened when G1612 was re-cabled from a
        // wireless uplink behind G100 (lan3) to its own cable (lan4).
        let ports: HashMap<String, String> = st.node_ports.iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect();
        // adjacency: AL MAC -> direct neighbor AL MACs (already normalized).
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        for (node, neighbors) in st.agent_neighbors.iter() {
            let mut edges = Vec::new();
            for n in neighbors {
                if let Some(mapped) = Self::neighbor_to_agent(
                    &parse_mac(n).unwrap_or([0u8; 6]), &agents_snapshot, &self_al)
                {
                    if mapped != *node && !edges.contains(&mapped)
                        && Self::same_segment(node, &mapped, &ports)
                    {
                        edges.push(mapped);
                    }
                }
            }
            adj.insert(node.to_ascii_lowercase(), edges);
        }
        let (hops, parent) = Self::topology_bfs(&adj, &self_al);
        for a in st.agents.iter_mut() {
            let key = a.mac.to_ascii_lowercase();
            if let Some(&h) = hops.get(&key) {
                a.hops = h.max(1); // controller itself is 0, every agent >= 1
                a.parent = parent.get(&key).cloned()
                    .filter(|p| !p.eq_ignore_ascii_case(&self_al))
                    .unwrap_or_default();
            }
            // Agents not reachable in the graph stay at hops=1 (direct) — the
            // safe default when no Neighbor List has been seen yet.
        }
    }

    /// Map a frame source MAC onto the AL MAC of the node that owns it.
    /// See [`State::canonical_agent_mac`].
    fn canonical_agent_mac(&self, mac: &str) -> String {
        lock_rd(&self.state).canonical_agent_mac(mac)
    }

    /// Unicast destination for a node, by its identity MAC.
    ///
    /// A ZTE node answers on a different address depending on its backhaul
    /// medium (wireless: the `apcli` STA MAC; wired: the bridge/AL MAC), and
    /// the identity we keep can lag behind that switch.  Addressing the stale
    /// MAC makes every unicast CMDU — Topology Query, Channel Selection,
    /// Renew, Policy Config, MLO, 0x8013 — disappear silently: the node still
    /// looks alive because its multicast announcements arrive, but it never
    /// reacts to anything.  Always send to the address it last spoke from.
    ///
    /// Callers must NOT hold the state lock.
    pub fn dst_for(&self, mac: &str) -> Option<[u8; 6]> {
        let target = {
            let st = lock_rd(&self.state);
            st.agents.iter().find(|a| a.mac.eq_ignore_ascii_case(mac))
                .map(|a| if a.wire_mac.is_empty() { a.mac.clone() } else { a.wire_mac.clone() })
                .unwrap_or_else(|| mac.to_string())
        };
        parse_mac(&target)
    }

    /// Drop agents whose AL MAC is really another node's derived interface MAC.
    /// See [`State::phantom_agents`].
    pub fn prune_phantom_agents(&self) {
        let doomed = lock_rd(&self.state).phantom_agents();
        if doomed.is_empty() { return; }
        for mac in &doomed {
            self.log_once(format!("phantom-agent:{mac}"),
                format!("dropping phantom agent {mac}: it is a derived interface MAC of \
                         another node, not a node of its own"));
        }
        let mut st = lock_wr(&self.state);
        st.agents.retain(|a| !doomed.iter().any(|d| d.eq_ignore_ascii_case(&a.mac)));
    }

    fn upsert_agent(&self, raw_src: &str, role: &str) {
        let canonical = self.canonical_agent_mac(raw_src);
        let mac = canonical.as_str();
        let mut st = lock_wr(&self.state);
        let now = now_secs();
        let mut reonline = false;
        let mut wire_change: Option<(String, String)> = None;
        if let Some(a) = st.agents.iter_mut().find(|a| a.mac == mac) {
            if !a.online {
                // A new online epoch: the 15-second grace period restarts and
                // every channel / policy push has to be sent again.
                reonline = true;
                a.online_since = now;
                a.joined_at = 0;
                a.joined = false;
            }
            a.last_seen = now;
            a.online = true;
            if !role.is_empty() { a.role = role.to_string(); }
            // Remember the address this node currently answers on.  A change
            // means the backhaul medium moved (cable <-> radio), which makes
            // every cached fact collected through the old uplink stale.
            if !a.wire_mac.eq_ignore_ascii_case(raw_src) {
                wire_change = Some((a.wire_mac.clone(), raw_src.to_string()));
                a.wire_mac = raw_src.to_string();
            }
        } else {
            reonline = true;
            st.agents.push(Agent {
                mac: mac.to_string(), wire_mac: raw_src.to_string(),
                online: true, role: role.to_string(),
                last_seen: now, online_since: now, hops: 1, ..Default::default()
            });
        }
        if wire_change.is_some() {
            // The neighbour list we cached for this node was collected through
            // the OLD uplink; keeping it pins the node under its former
            // upstream forever.  Other nodes' lists are keyed by their own MAC
            // and are refreshed by their next Topology Response.
            let key = mac.to_ascii_lowercase();
            st.agent_neighbors.remove(&key);
            st.wireless_backhaul_edges.retain(|k, v|
                !k.eq_ignore_ascii_case(&key) && !v.eq_ignore_ascii_case(&key));
        }
        drop(st);
        if let Some((old, new)) = wire_change {
            // Rate-limit: a node that alternates between two source addresses
            // must not have its push cache wiped every frame.
            let mut c = lock_m(&self.ctrl);
            let last = c.wire_change_at.get(mac).copied().unwrap_or(0);
            if now - last >= 30 {
                c.wire_change_at.insert(mac.to_string(), now);
                let pfx = format!("{mac}:");
                c.radio_push.retain(|k, _| !k.starts_with(&pfx));
                c.policy_epoch.retain(|k, _| !k.starts_with(&pfx));
                c.mlo_push.remove(mac);
                c.higher_layer_epoch.remove(mac);
                drop(c);
                self.log(format!(
                    "agent {mac} changed its wire address {old} -> {new}: \
                     stale topology dropped, config re-push scheduled"));
                self.recompute_topology();
                let al = self.al_mac();
                if let Some(dst) = parse_mac(&new) { self.query_topology(mac, &dst, &al); }
            }
        }
        if reonline {
            let mut c = lock_m(&self.ctrl);
            c.radio_push.retain(|k, _| !k.starts_with(mac));
            c.policy_epoch.retain(|k, _| !k.starts_with(mac));
            // Topology changed: every child's 802.11k neighbour list must be
            // rebuilt, otherwise the children that were online first never
            // learn about the newcomer (and BTM steering has no target).
            let peers: Vec<String> = lock_rd(&self.state).agents.iter()
                .filter(|a| a.online).map(|a| a.mac.clone()).collect();
            for peer in peers {
                c.combined_due.entry(peer).or_insert(now_secs() + 1);
            }
            self.log(format!("agent discovered / re-online: {mac}"));
        }
    }

    fn vendor_identity(&self, f: &m::Frame, src: &str) {
        let mut model = String::new();
        let mut software = String::new();
        for t in f.get_all(m::T_VENDOR) {
            for (kind, v) in m::vendor_subs(&t.value) {
                if kind == 0x40 {
                    let text = String::from_utf8_lossy(&v);
                    if let Some(pos) = text.find("G1") {
                        let tail = &text[pos..];
                        model = tail.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
                    }
                }
            }
        }
        if let Some(t) = f.get(m::T_DEVICE_INVENTORY) {
            let (_, sw, _) = m::device_inventory(&t.value);
            software = sw;
        }
        if model.is_empty() && software.is_empty() { return; }
        let mut st = lock_wr(&self.state);
        if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
            if !model.is_empty() { a.model = model; }
            if !software.is_empty() { a.software = software; }
        }
    }

    /// Learn which stations sit behind a child from the client lists it reports.
    ///
    /// Two independent sources, kept apart on purpose:
    ///
    /// * `0x84` / the private `0xc8` sub-TLV list **Wi-Fi** stations only, as
    ///   `STA -> BSSID`.  That answers "is this terminal wireless, and on which
    ///   BSS" — it is what the UI uses to label a link.
    /// * `0x06` lists **every** terminal attached to the agent, cabled ones
    ///   included, and is the only source that identifies the *owning node*.
    ///   A wired-backhaul node such as G100S-C does not send 0x84 at all, so
    ///   before this was parsed every terminal on such a node was invisible to
    ///   the protocol layer and fell back to the controller's bridge FDB.
    ///
    /// `src` is the frame's source MAC, which is the agent's AL MAC except on a
    /// wireless backhaul (then it is the node's `apcli` STA MAC) — hence the
    /// normalisation through `canonical_agent_mac`.
    fn learn_assoc_stations(&self, f: &m::Frame, src: &str) {
        let mut found: Vec<(String, String)> = Vec::new();
        // Associated Clients arrives as a standard top-level TLV 0x84 on a
        // ZTE Topology Response (confirmed on PonWrt/AIROHA 2026-12-12), and
        // sometimes nested in the private 0xc8 vendor dump.  Both carry the
        // same ZTE layout: ver[1] + repeat{BSSID[6], count[2 BE],
        // (STA[6], metric[2])*count}, possibly several BSS groups.  Use the
        // multi-group parser for both — the old `associated_clients()` reader
        // assumed 6-byte STAs and one group, so it only ever learned the first
        // station of each reply and the rest looked wired.
        // A standard TLV's `value` starts at `ver` (no `84 00 <len>` marker),
        // so parse it directly.  ZTE children use 8-byte STAs (MAC+metric).
        for t in f.get_all(m::T_ASSOC_CLIENTS) {
            let pairs = m::parse_assoc_groups(&t.value, 8);
            let pairs = if pairs.is_empty() { m::associated_clients(&t.value) } else { pairs };
            for (bssid, sta) in pairs {
                found.push((mac_text(&sta), mac_text(&bssid)));
            }
        }
        for t in f.get_all(0xc8) {
            for (bssid, sta) in m::assoc_stations(&t.value) {
                found.push((mac_text(&sta), mac_text(&bssid)));
            }
        }
        // TLV 0x06: this agent's own client list.  Only the client MAC matters
        // here; the leading interface MAC is not a reliable port hint.
        let mut claimed: Vec<String> = Vec::new();
        for t in f.get_all(m::T_CLIENT_PAIRS) {
            for (_iface, client) in m::client_pairs(&t.value) {
                claimed.push(mac_text(&client));
            }
        }
        if found.is_empty() && claimed.is_empty() { return; }
        let now = now_secs();
        // Resolve the owner before taking the write lock — `canonical_agent_mac`
        // reads the same state.
        let agent = if claimed.is_empty() {
            String::new()
        } else {
            lock_rd(&self.state).canonical_agent_mac(src)
        };
        let mut st = lock_wr(&self.state);
        for (mac, bssid) in found {
            st.assoc_stations.insert(mac, (bssid, now));
        }
        if !claimed.is_empty() {
            let entry = st.agent_clients.entry(agent).or_default();
            for mac in claimed {
                entry.insert(mac, now);
            }
        }
    }

    /// BSSIDs currently reported by agents for the hidden 5G slot-3 SSID,
    /// i.e. the mesh backhaul.  "All SSIDs" bans must skip these: blocking
    /// the backhaul BSS would tear down the control plane to that child.
    fn backhaul_bssids(&self, cfg: &crate::uci::Config) -> Vec<String> {
        let Some(bh_ssid) = cfg.bss.iter()
            .find(|b| b.band == "5g" && b.slot == 3)
            .map(|b| b.ssid.clone()) else { return Vec::new(); };
        if bh_ssid.is_empty() { return Vec::new(); }
        let st = lock_rd(&self.state);
        st.agents.iter().flat_map(|a| a.bss.iter())
            .filter(|b| b.ssid == bh_ssid)
            .map(|b| b.bssid.to_ascii_lowercase())
            .collect()
    }

    /// Build the BSS profiles of one radio from the LuCI configuration.
    ///
    /// ZTE same-band slot rule (reference/docs/REAL_CHILD.md sections 3, 4):
    /// the BSS entries inside a WSC M2 are POSITIONAL -- slot 0 main WiFi,
    /// 1 guest, 2 spare, 3 hidden backhaul.  Only a contiguous 1..k prefix may
    /// be declared, and every declared slot must carry a REAL SSID and key.
    /// Pushing placeholder (empty) values makes the agent overwrite its own
    /// local guest / spare / backhaul SSID with an empty name (and can enable
    /// a disabled guest), after which it refuses the M2 and re-sends M1
    /// forever instead of entering the private 0x0004 vendor phase.
    /// So: declare only what the user actually configured, never invent slots.
    fn profiles_for_radio(&self, radio_id: &[u8; 6]) -> Vec<Profile> {
        let cfg = lock_rd(&self.effective).clone();
        let mm = &cfg.main;
        let five = radio_id == &m::RADIO_5G;
        let band = if five { "5g" } else { "24g" };
        let radio_idx = if five { 1usize } else { 0usize };
        let ssid5 = if mm.wifi_dual_band_sync { mm.wifi_24g_ssid.clone() }
                    else if !mm.wifi_5g_ssid.is_empty() { mm.wifi_5g_ssid.clone() }
                    else { format!("{}{}", mm.wifi_24g_ssid, mm.wifi_5g_suffix) };
        let key5 = if mm.wifi_dual_band_sync || mm.wifi_5g_key.is_empty() { mm.wifi_24g_key.clone() }
                   else { mm.wifi_5g_key.clone() };
        let (main_ssid, main_key, main_sec, main_hidden, main_enabled) = if five {
            (ssid5, key5, if mm.wifi_dual_band_sync { mm.wifi_24g_security.clone() } else { mm.wifi_5g_security.clone() },
             if mm.wifi_dual_band_sync { mm.wifi_24g_hidden } else { mm.wifi_5g_hidden }, mm.wifi_5g_enabled)
        } else {
            (mm.wifi_24g_ssid.clone(), mm.wifi_24g_key.clone(), mm.wifi_24g_security.clone(),
             mm.wifi_24g_hidden, mm.wifi_24g_enabled)
        };
        let mut out = vec![Profile {
            ssid: main_ssid.clone(), key: main_key.clone(), security: main_sec.clone(),
            enabled: main_enabled, hidden: main_hidden, radio: radio_idx, slot: 0,
        }];
        // Always emit all four positional profiles so the child's positional
        // slot index stays aligned.  A missing (or disabled) slot becomes a
        // disabled placeholder: SSID/key inherit the main BSS (so decrypting
        // always works) but enabled=false makes build_m2 write role 0x10,
        // which tells a real ZTE agent to switch that slot off.  This mirrors
        // the factory controller, which runs gaps such as 5G 1=off 2=on 3=on.
        for slot in 1..=3u8 {
            let (ssid, key, security, enabled, hidden) =
                match cfg.bss.iter().find(|x| x.band == band && x.slot == slot) {
                    Some(b) => (b.ssid.clone(), b.key.clone(), b.security.clone(),
                                b.enabled, b.hidden || slot == 3),
                    None => (main_ssid.clone(), main_key.clone(), main_sec.clone(),
                             false, slot == 3),
                };
            out.push(Profile {
                ssid, key, security, enabled, hidden, radio: radio_idx, slot,
            });
        }
        out
    }

    /// Answer the ZTE-private CMDU 0x0004 exchange that follows a successful
    /// WSC M2.  Layout is byte-for-byte the factory answer in
    /// golden-coldjoin.pcap frames 116..138:
    ///
    ///   header `01 <band> <class>`
    ///   class 0 (radio): sub 0x02 enable=1, 0x07 BeaconInterval(u32), 0x19 MaxHop(u32)
    ///   class 1 (BSS):   sub 0x0b slot, 0x0c enable, 0x11 ACL policy(u32),
    ///                    0x0f VapIsolation, 0x1e GuestSsid, 0x0d hidden
    ///   class 2 (ACL):   one group of 0x14 interface, 0x11 policy(u32),
    ///                    0x15 name, 0x16 MAC per rule (FINDINGS section 9);
    ///                    an empty list is a bare header, exactly like the
    ///                    factory (frame 136).
    ///
    /// `0x0b` MUST echo the slot the child asked about (frames 122/126/130 ->
    /// 124/128/132): the child uses it as the BSS index it writes the answer to,
    /// so a constant 0 makes every extra network overwrite the main one.
    /// `0x0d` is ESSIDHideEnable, not the ACL policy (FEATURE_MAP section 6).
    fn handle_vendor_query(&self, f: &m::Frame, al: &[u8; 6]) {
        let t = match f.get(m::T_VENDOR) { Some(t) => t, None => return };
        if t.value.len() < 6 || t.value[..3] != m::ZTE_OUI { return; }
        let mut header = [0u8; 3];
        header.copy_from_slice(&t.value[3..6]);
        // Only the configuration-query family (`01 band class`) is answered
        // here; node actions / module tunnels use `02 xx 07` and must not be
        // echoed back as if they were configuration requests.
        if header[0] != 0x01 { return; }
        let band = header[1];
        let class = header[2];

        // Admission gate: answer only peers that actually onboarded (finished a
        // WSC M1 exchange, reported BSS, or sent vendor queries before).  A pure
        // sniffer on the LAN must not be able to pull the SSID key/ACL list by
        // firing a bare 0x0004 query.
        let raw = mac_text(&f.src);
        let canon = lock_rd(&self.state).canonical_agent_mac(&raw);
        let joined = {
            let st = lock_rd(&self.state);
            st.agents.iter().any(|a| a.mac.eq_ignore_ascii_case(&canon)
                && (a.joined || !a.bss.is_empty()))
        };
        let admitted = joined || {
            let prefix = format!("{canon}:");
            lock_m(&self.ctrl).m2_gate.keys().any(|k| k.starts_with(&prefix))
        };
        if !admitted {
            let total = {
                let mut st = lock_wr(&self.state);
                st.acd_dropped += 1;
                st.acd_dropped
            };
            self.log_once(format!("acd-denied:{raw}"),
                format!("ACD query from un-onboarded peer {raw} dropped (total {total})"));
            return;
        }

        let subs = m::vendor_subs(&t.value);
        let slot = subs.iter().find(|(k, _)| *k == 0x0b)
            .and_then(|(_, v)| v.first().copied()).unwrap_or(0) as usize;
        // Optional limits echoed in the query (stock ZTE agent sends them):
        //   0x1b ACL limit (entries over all bands), 0x1c band count,
        //   0x1d BSS count on this band.  Missing values keep the stock
        //   defaults (64 / 2 / 4).  These bound the replies exactly the way
        //   the agent firmware clamps them, so an oversized ACL list can no
        //   longer be silently cut off inside its parser.
        let sub_u32 = |k: u8| -> Option<u32> {
            subs.iter().find(|(t, _)| *t == k).and_then(|(_, v)| {
                if v.len() >= 4 {
                    Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
                } else if v.len() == 1 {
                    Some(v[0] as u32)
                } else { None }
            })
        };
        let bss_num = sub_u32(0x1d).map(|v| v.clamp(1, 4) as usize).unwrap_or(4);
        let acl_limit = sub_u32(0x1b).map(|v| v.clamp(1, 256) as usize).unwrap_or(64);
        let band_num = sub_u32(0x1c).map(|v| v.clamp(1, 2) as usize).unwrap_or(2);

        let cfg = lock_rd(&self.effective).clone();
        let mm = &cfg.main;
        let mut groups: Vec<Vec<(u8, Vec<u8>)>> = vec![Vec::new()];
        let mut truncated: Option<(usize, usize)> = None;

        match class {
            0 => {
                let beacon = if band == 1 { mm.wifi_5g_beacon_interval } else { mm.wifi_24g_beacon_interval };
                groups[0].push((0x02, vec![0x01]));
                groups[0].push((0x07, (beacon.clamp(0, 0xffff) as u32).to_be_bytes().to_vec()));
                // 0x19 is MaxHop (REAL_CHILD.md §"vendor 消息只带
                // BeaconInterval、MaxHop"), NOT transmit power.  Squeezing a
                // power step in here once silently limited the child to one
                // hop, so it stays at the factory value.
                groups[0].push((0x19, 2u32.to_be_bytes().to_vec()));
            }
            1 => {
                // Out-of-range slot (beyond the BSS count this agent admits to
                // having, or beyond the 4 factory slots): answer with the bare
                // echoed header.  The stock client reads that as "controller
                // does not have this SSID" and leaves the slot as it is; an
                // explicit enable=0 would switch it off.
                if slot >= 4 || slot >= bss_num {
                    groups[0].clear();
                } else {
                    let rid = if band == 1 { m::RADIO_5G } else { m::RADIO_24G };
                    let profiles = self.profiles_for_radio(&rid);
                    let p = profiles.iter().find(|p| p.slot as usize == slot);
                    let enabled = p.map(|p| p.enabled).unwrap_or(false);
                    let hidden = p.map(|p| p.hidden).unwrap_or(slot == 3);
                    let band_name = if band == 1 { "5g" } else { "24g" };
                    let policy = if slot == 0 {
                        if band == 1 { mm.wifi_5g_acl_policy.clone() } else { mm.wifi_24g_acl_policy.clone() }
                    } else {
                        cfg.bss.iter().find(|b| b.band == band_name && b.slot as usize == slot)
                            .map(|b| b.acl_policy.clone()).unwrap_or_default()
                    };
                    // WLANCfg.ACLPolicy: 0 off, 1 ban list, 2 allow list.  An empty
                    // option means "off" -- defaulting to 1 would arm a ban list.
                    let acl: u32 = match policy.as_str() {
                        "allow" => 2, "ban" => 1, _ => 0,
                    };
                    groups[0].push((0x0b, vec![slot as u8]));
                    groups[0].push((0x0c, vec![if enabled { 1 } else { 0 }]));
                    groups[0].push((0x11, acl.to_be_bytes().to_vec()));
                    groups[0].push((0x0f, vec![0x00]));
                    groups[0].push((0x1e, vec![0x00]));
                    groups[0].push((0x0d, vec![if hidden { 0x01 } else { 0x00 }]));
                }
            }
            2 => {
                let want = if band == 1 { "5g" } else { "24g" };
                let name_base = if band == 1 { 4u8 } else { 0u8 };
                // Per-band cap from the agent's own declared limit (stock
                // firmware default: 64 entries shared across both bands = 32
                // per band).  Extra entries are dropped with a warning instead
                // of shipping a reply the agent will truncate arbitrarily.
                let cap = (acl_limit / band_num.max(1)).min(32);
                let mut emitted = 0usize;
                'rules: for rule in cfg.acl.iter() {
                    if !rule.band.is_empty() && rule.band != want { continue; }
                    let mac = match parse_mac(&rule.mac) { Some(m) => m, None => continue };
                    let wanted = rule.bss.parse::<u8>().unwrap_or(0);
                    let slots: Vec<u8> = if rule.all_bss {
                        (0..=2).collect()
                    } else if wanted >= 3 {
                        self.log_once(
                            format!("acl-backhaul:{}", rule.name),
                            format!("ACL rule '{}' targets slot {wanted} (the backhaul BSS); \
                                     refusing to ban it -- that would disconnect the mesh",
                                    rule.name));
                        Vec::new()
                    } else {
                        vec![wanted]
                    };
                    for slot in slots {
                        if emitted >= cap {
                            truncated = Some((emitted, cap));
                            break 'rules;
                        }
                        let iface = slot; // band-local 0/1/2 for BOTH bands
                        let name = format!("{}_{}", rule.name, name_base + slot);
                        let entry: Vec<(u8, Vec<u8>)> = vec![
                            (0x14, vec![iface]),
                            (0x11, 1u32.to_be_bytes().to_vec()),
                            (0x15, name.into_bytes()),
                            (0x16, mac.to_vec()),
                        ];
                        let elen: usize = entry.iter().map(|(_, v)| 3 + v.len()).sum();
                        let cur_len: usize = groups.last().unwrap().iter()
                            .map(|(_, v)| 3 + v.len()).sum();
                        // Keep each vendor TLV under the 0x3CA fill limit the
                        // stock agent accepts, and at most 4 vendor TLVs per
                        // CMDU.  Additional chunks are sent as further TLVs in
                        // the same reply (send_frame fragments if needed).
                        if !groups.last().unwrap().is_empty() && cur_len + elen > 0x3ca {
                            if groups.len() >= 4 {
                                truncated = Some((emitted, cap));
                                break 'rules;
                            }
                            groups.push(Vec::new());
                        }
                        groups.last_mut().unwrap().extend(entry);
                        emitted += 1;
                    }
                }
            }
            _ => {}
        }
        if let Some((sent, cap)) = truncated {
            {
                let mut st = lock_wr(&self.state);
                st.acd_acl_truncated += 1;
            }
            self.log_once(format!("acd-acl-trunc:{raw}"),
                format!("ACD ACL reply for {raw} band={band}: {sent}/{cap} entries fit the agent limit; \
                         remaining rules are not sent"));
        }
        let r = m::vendor_query_reply_multi(&f.src, al, f.msg_id, header, &groups);
        if let Err(e) = self.send_frame(&r) {
            self.log(format!("WARN vendor query reply: {e}"));
        } else {
            let subs_n: usize = groups.iter().map(|g| g.len()).sum();
            self.log(format!("ZTE vendor query band={band} class={class} slot={slot} -> 0x0004 ({} TLV(s), {} sub-TLVs)",
                             groups.len(), subs_n));
        }
    }

    fn handle_m1(&self, f: &m::Frame) -> Result<(), String> {
        let wsc_data = f.wsc().ok_or("no WSC TLV")?;
        let m1 = wsc::parse_m1(wsc_data)?;
        // A_RF_BANDS in the M1 is the authoritative band selector (bit0 2.4G,
        // bit1 5G); the AP-Radio-Identifier TLV is only a fallback because some
        // M1s arrive without it.
        let radio = match wsc::m1_band(&m1) {
            Some(b) if b & 0x02 != 0 && b & 0x01 == 0 => m::RADIO_5G,
            Some(_) => m::RADIO_24G,
            None => f.radio_id().unwrap_or(m::RADIO_24G),
        };
        let al = self.al_mac();
        let cfg = lock_rd(&self.cfg);
        let model = cfg.main.controller_model.clone();
        let serial = cfg.main.controller_serial.clone();
        drop(cfg);
        let profiles = self.profiles_for_radio(&radio);
        let mac = mac_text(&f.src);
        // Record who the peer says it is (M1 Manufacturer / Model Name /
        // Serial + auth capability flags).  The node table then shows the
        // real model ("G1612-C") and M2 adapts to the peer's SAE support.
        let peer_sae = wsc::peer_has_sae(&m1);
        {
            let mut st = lock_wr(&self.state);
            if let Some(a) = st.agents.iter_mut().find(|a| a.mac == mac) {
                if !m1.manufacturer.is_empty() { a.manufacturer = m1.manufacturer.clone(); }
                if !m1.model.is_empty() { a.model = m1.model.clone(); }
                if !m1.serial.is_empty() { a.serial = m1.serial.clone(); }
                a.m1_auth_flags = m1.auth_flags as i64;
                a.m1_sae = peer_sae;
            }
        }
        self.log(format!(
            "WSC M1 identity from {mac}: manufacturer=\"{}\" model=\"{}\" serial=\"{}\" auth=0x{:04x} sae={}",
            m1.manufacturer, m1.model, m1.serial, m1.auth_flags, peer_sae));
        // One entry per (agent, radio): both bands run WSC concurrently and
        // share the agent MAC, so a MAC-only key would let the 2.4G and 5G
        // fingerprints overwrite each other and never match again.
        let gate_key = format!("{mac}:{}", String::from_utf8_lossy(&radio));
        // Gate with the same signature that drives Renew in apply().  The old
        // fingerprint only covered slot/radio/enabled/hidden/ssid/key, so a
        // change to security, BeaconInterval or ACL policy sent a Renew but was
        // then suppressed here as an "identical" M2 -- the child kept the old
        // profile forever.  Opening the gate exactly when apply() saw a change
        // keeps the anti-loop suppression for genuine spontaneous M1 retries.
        let sig = m2_gate_signature(&lock_rd(&self.effective), &radio);
        let suppress = {
            let now = now_secs();
            let mut c = lock_m(&self.ctrl);
            let same = matches!(c.m2_gate.get(&gate_key),
                                Some((at, prev)) if *prev == sig && now - *at < 60);
            if !same {
                c.m2_gate.insert(gate_key, (now, sig));
            }
            same
        };
        if suppress {
            // The child re-ran WSC over its own backhaul link.  Handing it the
            // same profile again only makes the firmware restart the radios and
            // drop that link, which is what re-triggers the M1.  Answering with
            // silence breaks the loop; the profile it already has stays valid.
            let mut st = lock_wr(&self.state);
            if let Some(a) = st.agents.iter_mut().find(|a| a.mac == mac) {
                a.joined = true;
            }
            drop(st);
            self.log(format!("WSC M1 from {mac}: M2 suppressed (identical profile already sent)"));
            return Ok(());
        }
        let frames = wsc::m2_fragments(&f.src, &al, f.msg_id, &m1, &profiles,
                                      &radio, &model, &serial)?;
        let n = frames.len();
        for fr in &frames { self.send_frame(fr)?; }
        {
            let mut st = lock_wr(&self.state);
            st.wsc_m2_sent += 1;
            if let Some(a) = st.agents.iter_mut().find(|a| a.mac == mac) {
                a.joined = true;
                a.joined_at = now_secs();
                let r = String::from_utf8_lossy(&radio).into_owned();
                if !a.radios.contains(&r) { a.radios.push(r); }
            }
        }
        // A fresh M2 means the child ran WSC again, and that resets its radio
        // (channel + transmit power) and its vendor-side policy to the factory
        // defaults.  Drop our cached "already pushed" state so reconcile()
        // re-sends 0x8006 / 0x8003 / 0200fe after the 15 s grace period instead
        // of assuming the old values still hold.
        self.invalidate_pushes(&mac);
        self.log(format!("WSC M1 from {} -> {} M2 fragment(s), {} BSS profiles, radio={}",
                         mac, n, profiles.len(), String::from_utf8_lossy(&radio)));
        Ok(())
    }

    /// Build the `(radio_id, bssid, ssid)` triples an agent reports in its
    /// Topology Response / AP Metrics Response.
    ///
    /// The real BSSIDs / SSIDs come from nl80211.  The AL-MAC derivation below
    /// is only the fallback for a box whose nl80211 dump is unavailable; it
    /// cannot know how many BSSes a radio actually runs, which slot is the
    /// backhaul, or which SSID it carries, so it is deliberately conservative.
    fn local_bss_rows(&self) -> Vec<(String, [u8; 6], String)> {
        let real = crate::nl80211::ap_bss_list();
        if !real.is_empty() {
            return real.iter().map(|b| (
                if b.is_5g() { "MAP5GL".to_string() } else { "MAP24G".to_string() },
                b.mac,
                b.ssid.clone(),
            )).collect();
        }
        let cfg = lock_rd(&self.effective).clone();
        let al = self.al_mac();
        let mut out = Vec::new();
        for (five, rid) in [(false, m::RADIO_24G), (true, m::RADIO_5G)] {
            let band = if five { "5g" } else { "24g" };
            let ssid5 = if cfg.main.wifi_dual_band_sync { cfg.main.wifi_24g_ssid.clone() }
                        else if !cfg.main.wifi_5g_ssid.is_empty() { cfg.main.wifi_5g_ssid.clone() }
                        else { format!("{}{}", cfg.main.wifi_24g_ssid, cfg.main.wifi_5g_suffix) };
            let main_ssid = if five { ssid5.clone() } else { cfg.main.wifi_24g_ssid.clone() };
            if main_ssid.is_empty() { continue; }
            let mut bssid = al;
            if five { bssid[5] = bssid[5].wrapping_add(1); }
            out.push((String::from_utf8_lossy(&rid).trim_end().to_string(), bssid, main_ssid));
            for slot in 1..=3u8 {
                // `continue`, not `break`: a gap at slot 1 (say, no guest BSS
                // configured) used to silently drop slots 2 and 3 as well, so a
                // backhaul BSS at slot 3 never appeared in 0x83 at all.
                let Some(b) = cfg.bss.iter().find(|x| x.band == band && x.slot == slot) else { continue };
                if b.ssid.is_empty() { continue; }
                let mut sb = al;
                sb[5] = sb[5].wrapping_add(if five { 1 } else { 0 }).wrapping_add(slot);
                out.push((String::from_utf8_lossy(&rid).trim_end().to_string(), sb, b.ssid.clone()));
            }
        }
        out
    }

    /// Send an AP Autoconfiguration Search (0x0007) as an enrollee, exactly
    /// like a real ZTE child.  Regenerates the DH keypair so a replayed M2 from
    /// an earlier attempt cannot be decrypted.  `band` 0=2.4 GHz, 1=5 GHz.
    fn agent_start_search(&self, band: u8) {
        let al = self.al_mac();
        let sl = match crypto::random_bytes(32) { Ok(v) => v, Err(e) => {
            self.log(format!("agent enrollee: random: {e}")); return;
        } };
        // Preserve bands already configured in earlier rounds.  Each Search
        // regenerates the DH keypair, so the enrollee state is replaced, but
        // "2.4 GHz already joined" must survive or we loop forever on band 0.
        let joined_bands = lock_m(&self.ctrl).agent_enrollee.as_ref()
            .map(|e| e.joined_bands).unwrap_or(0);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&sl);
        let public = crypto::dh_public_key(&secret);
        let nl = match crypto::random_bytes(16) { Ok(v) => v, Err(e) => {
            self.log(format!("agent enrollee: random nonce: {e}")); return;
        } };
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nl);
        let mid_search = u16::from_be_bytes([nl[0], nl[1]]);

        let search = m::Frame {
            dst: MCAST_1905,
            src: al,
            msg_type: m::AP_AUTOCONF_SEARCH,
            msg_id: mid_search,
            fragment: 0,
            flags: m::FLAG_LAST_FRAGMENT | m::FLAG_RELAY,
            tlvs: vec![
                m::tlv(m::T_AL_MAC, al.to_vec()),
                m::tlv(m::T_SEARCHED_ROLE, vec![0x00]),
                // TLV 0x0e selects the band: 00 = 2.4 GHz, 01 = 5 GHz.  A real
                // child sends one Search per band; writing 00 for both (the old
                // behaviour) makes the registrar answer only 2.4 GHz forever.
                m::tlv(m::T_AUTOCONF_BAND, vec![if band == 1 { 1 } else { 0 }]),
                m::tlv(m::T_SUPPORTED_SERVICE, vec![0x01, 0x01]),
                m::tlv(m::T_SEARCHED_SERVICE, vec![0x01, 0x00]),
                m::tlv(m::T_MULTIAP_PROFILE, vec![1]),
                m::zte_agent_vendor(&al),
                m::eom(),
            ],
        };
        if let Err(e) = self.send_frame(&search) {
            self.log(format!("agent enrollee: send Search: {e}"));
            return;
        }
        let mut c = lock_m(&self.ctrl);
        c.agent_enrollee = Some(AgentEnrollee {
            secret, public, nonce, registrar: [0u8; 6],
            mid_search, m1_sent: 0, last_search: now_secs(),
            oper_chan_sent: false, joined: false, band, joined_bands,
        });
        c.agent_m2_lists.clear();
        drop(c);
        self.log(format!("agent enrollee: sent 0x0007 Search mid=0x{mid_search:04x} band={band}"));
    }

    /// Send the WSC M1 to the registrar we learned from 0x0008.  Keeps the DH
    /// key/nonce generated for the Search so the M2 can be decrypted later.
    fn agent_send_m1(&self, registrar: [u8; 6], band: u8) {
        let al = self.al_mac();
        let (public, nonce) = {
            let c = lock_m(&self.ctrl);
            let Some(e) = c.agent_enrollee.as_ref() else { return };
            (e.public, e.nonce)
        };
        let m1 = crate::probe::m1_list(&al, &nonce, &public, band);
        let mid_m1 = {
            let mut c = lock_m(&self.ctrl);
            let Some(e) = c.agent_enrollee.as_mut() else { return };
            let m = e.mid_search.wrapping_add(0x10);
            e.m1_sent = now_secs();
            e.registrar = registrar;
            m
        };
        // Remember the real controller so the topology view can show it as the
        // root while this box runs as an agent.  M1 is only sent to the WSC
        // registrar (the factory master learned from 0x0008), so this MAC is
        // authoritative; keep it stable across per-band enrollee restarts.
        {
            let mut s = lock_wr(&self.state);
            if s.controller_mac.is_empty() {
                s.controller_mac = mac_text(&registrar);
            }
        }
        // Ask the registrar for its IPv4 via Higher Layer Query.  When it
        // answers, the HIGHER_LAYER_RESPONSE handler fills agent.ip and the
        // topology view switches the root label from MAC to IP automatically.
        {
            let h = m::higher_layer_query(&registrar, &al, self.next_mid());
            let _ = self.send_frame(&h);
        }
        let frame = m::Frame {
            dst: registrar,
            src: al,
            msg_type: m::AP_AUTOCONF_WSC,
            msg_id: mid_m1,
            fragment: 0,
            flags: m::FLAG_LAST_FRAGMENT,
            tlvs: vec![
                m::tlv(m::T_WSC, m1.clone()),
                m::tlv(0x85, crate::probe::radio_caps(band)),
                m::zte_agent_vendor(&al),
                m::eom(),
            ],
        };
        let m1_ok = match self.send_frame(&frame) {
            Ok(_) => {
                self.log(format!("agent enrollee: sent M1 mid=0x{mid_m1:04x} to {}", mac_text(&registrar)));
                true
            }
            Err(e) => { self.log(format!("agent enrollee: send M1: {e}")); false }
        };
        // ZTE children report their operating channels right after M1.  The
        // factory controller ACKs 0x8008 and uses that receive hook to arm the
        // 0x8013 timer, which is the gate into the private 0x0004 phase.  Send
        // once per Search/M1 round; mid is fresh so the ACK pairs correctly.
        if m1_ok {
            let need_report = lock_m(&self.ctrl).agent_enrollee.as_ref()
                .map(|e| !e.oper_chan_sent).unwrap_or(false);
            if need_report && self.agent_send_operating_channel_report(registrar, band) {
                if let Some(e) = lock_m(&self.ctrl).agent_enrollee.as_mut() {
                    e.oper_chan_sent = true;
                }
            }
        }
    }

    /// Send a one-TLV Operating Channel Report (0x8008) as an enrollee.  The
    /// payload is the golden ZTE report for this band; the controller does not
    /// validate channel numbers here, it only needs the report as a phase gate.
    fn agent_send_operating_channel_report(&self, registrar: [u8; 6], band: u8) -> bool {
        let al = self.al_mac();
        let mid = self.next_mid();
        let f = m::operating_channel_report(&registrar, &al, mid, band);
        match self.send_frame(&f) {
            Ok(_) => {
                self.log(format!("agent enrollee: sent 0x8008 OperChanReport mid=0x{mid:04x} band={} to {}",
                                 if band == 1 { 5 } else { 24 }, mac_text(&registrar)));
                true
            }
            Err(e) => { self.log(format!("agent enrollee: send 0x8008: {e}")); false }
        }
    }

    /// Collect M2 WSC lists from the registrar (may arrive in several 0x0009
    /// fragments), decrypt them with our DH secret, and apply the SSID/key/
    /// security/Multi-AP role to the local WiFi config via localwifi::apply.
    fn agent_handle_m2(&self, f: &m::Frame) {
        let al = self.al_mac();
        let lists: Vec<Vec<u8>> = f.get_all(m::T_WSC).into_iter()
            .filter(|t| crate::wsc::find_attr(&t.value, crate::wsc::A_MSG_TYPE)
                .map(|v| v.first() == Some(&5)).unwrap_or(false))
            .map(|t| t.value.clone()).collect();
        let (secret, nonce, registrar) = {
            let c = lock_m(&self.ctrl);
            let Some(e) = c.agent_enrollee.as_ref() else { return };
            (e.secret, e.nonce, e.registrar)
        };
        if f.src != registrar {
            self.log(format!("agent M2 from {} (not registrar {}) ignored", mac_text(&f.src), mac_text(&registrar)));
            return;
        }
        // Merge this fragment's WSC lists into the message group.  The final
        // fragment (frag 2 on ZTE) carries only EOM, so an empty `lists` here
        // is normal -- never return early before merging, or the last fragment
        // never triggers decryption.
        if !lists.is_empty() {
            let mut c = lock_m(&self.ctrl);
            c.agent_m2_lists.entry(f.msg_id).or_default().extend(lists);
        }
        if f.flags & m::FLAG_LAST_FRAGMENT == 0 {
            return; // wait for the remaining fragments
        }
        let all = {
            let mut c = lock_m(&self.ctrl);
            c.agent_m2_lists.remove(&f.msg_id).unwrap_or_default()
        };
        self.log(format!("agent enrollee: M2 complete mid=0x{:04x} {} BSS list(s)", f.msg_id, all.len()));

        // Decrypt every BSS list and collect the profiles it carries.  ZTE's
        // M2 carries one WSC attribute list per BSS slot, in POSITIONAL order:
        // slot 0 main, 1 guest, 2 spare, 3 hidden backhaul.  The last byte of
        // A_MULTI_AP_EXT is the BSS role: 0x00 fronthaul, 0x40 backhaul,
        // 0x10 disabled (confirmed 2026-12-12 from factory .4 Renew M2).
        // (slot, ssid, key, backhaul, disabled)
        let mut profiles: Vec<(usize, String, String, bool, bool)> = Vec::new();
        let mut band5g = false;
        for list in &all {
            if let Some(rf) = crate::wsc::find_attr(list, crate::wsc::A_RF_BANDS) {
                if rf.first() == Some(&2) { band5g = true; }
            }
            match crate::probe::decrypt_m2(list, &secret, &nonce, &al) {
                Ok(plain) => {
                    let ssid = crate::wsc::find_attr(&plain, crate::wsc::A_SSID)
                        .map(|v| String::from_utf8_lossy(&v).trim_end_matches('\0').to_string()).unwrap_or_default();
                    let key = crate::wsc::find_attr(&plain, crate::wsc::A_NETWORK_KEY)
                        .map(|v| String::from_utf8_lossy(&v).trim_end_matches('\0').to_string()).unwrap_or_default();
                    let role = crate::wsc::find_attr(&plain, crate::wsc::A_MULTI_AP_EXT)
                        .and_then(|v| v.last().copied()).unwrap_or(0);
                    let backhaul = role & 0x40 != 0;
                    let disabled = role & 0x10 != 0;
                    let slot = profiles.len(); // positional slot index
                    self.log(format!("agent M2 BSS slot={slot} ssid=\"{ssid}\" key_len={} backhaul={} disabled={} {}",
                                     key.len(), backhaul, disabled,
                                     crate::wsc::find_attr(&plain, crate::wsc::A_MULTI_AP_EXT)
                                        .map(|v| v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "))
                                        .unwrap_or_default()));
                    if !ssid.is_empty() || disabled {
                        profiles.push((slot, ssid, key, backhaul, disabled));
                    }
                }
                Err(e) => self.log(format!("agent M2 decrypt failed: {e}")),
            }
        }
        if !profiles.is_empty() {
            match self.agent_apply_profiles(&profiles, band5g) {
                Ok(note) => self.log(format!("agent enrollee: applied profiles ({note})")),
                Err(e) => self.log(format!("agent enrollee: apply failed: {e}")),
            }
            let mut c = lock_m(&self.ctrl);
            let mut both = false;
            if let Some(e) = c.agent_enrollee.as_mut() {
                // Mark the band the registrar actually answered with.  It may
                // differ from the band we requested in Search/M1 (the factory
                // drives its own per-enrollee progression), so trust the M2's
                // A_RF_BANDS, not our request.
                e.joined_bands |= if band5g { 0b10 } else { 0b01 };
                e.joined = true;
                both = e.joined_bands == 0b11;
            }
            self.log(format!("agent enrollee: joined band={} ({} BSS profile(s), both_bands={both})",
                             if band5g { "5g" } else { "24g" }, profiles.len()));
        }
        // A ZTE child enters the private configuration phase by asking for it.
        // Factories with no ZTEDevFlag row for us never send 0x8013, so start
        // the 12-query exchange ourselves once, right after M2 has landed.
        let need_queries = {
            let c = lock_m(&self.ctrl);
            !c.agent_vendor_queries_sent
        };
        if need_queries {
            lock_m(&self.ctrl).agent_vendor_queries_sent = true;
            self.agent_send_vendor_queries(registrar);
        }
    }

    /// Send the twelve private configuration queries a real ZTE child emits
    /// after WSC.  A factory controller that has no P1905DeviceInfo.ZTEDevFlag
    /// row for our AL MAC still ACKs 0x8008 but never sends 0x8013, so without
    /// this we would wait forever for the phase gate.  The payloads are the
    /// golden G1612 query set (frames 111-138): class 0 per band, class 1 for
    /// slots 0..3 on both bands, class 2 ACL lists on both bands.
    fn agent_send_vendor_queries(&self, registrar: [u8; 6]) {
        let al = self.al_mac();
        let mut queries: Vec<([u8; 3], Vec<(u8, Vec<u8>)>)> = Vec::new();
        queries.push(([0x01, 0x00, 0x00], Vec::new()));
        queries.push(([0x01, 0x01, 0x00], Vec::new()));
        for band in 0..=1u8 {
            for slot in 0..=3u8 {
                queries.push(([0x01, band, 0x01], vec![(0x0b, vec![slot])]));
            }
        }
        for band in 0..=1u8 {
            queries.push(([0x01, band, 0x02], vec![
                (0x1b, vec![0x00, 0x00, 0x00, 0x40]),
                (0x1c, vec![0x00, 0x00, 0x00, 0x02]),
                (0x1d, vec![0x04]),
            ]));
        }
        let mut sent = 0;
        {
            let mut c = lock_m(&self.ctrl);
            c.agent_vendor_query_mids.clear();
            c.agent_vendor_reply_done.clear();
        }
        for (header, subs) in queries {
            let mid = self.next_mid();
            let f = m::Frame {
                dst: registrar,
                src: al,
                msg_type: m::VENDOR_SPECIFIC,
                msg_id: mid,
                fragment: 0,
                flags: m::FLAG_LAST_FRAGMENT,
                tlvs: vec![m::tlv_vendor_zte(header, &subs), m::eom()],
            };
            match self.send_frame(&f) {
                Ok(_) => {
                    sent += 1;
                    lock_m(&self.ctrl).agent_vendor_query_mids.push(mid);
                }
                Err(e) => self.log(format!("agent vendor query send: {e}")),
            }
        }
        self.log(format!("agent enrollee: sent {sent}/12 ZTE 0x0004 queries to {}", mac_text(&registrar)));
    }

    /// Consume a factory controller's 0x0004 reply (header 01 band class plus
    /// sub-TLVs).  A query has the same header but no sub-TLVs, so the presence
    /// of sub-TLVs is what distinguishes "master answered us" from "master is
    /// asking us".  Replies are applied to the local UCI config and picked up
    /// by the same coalesced `agent_wifi_dirty` reload used for M2.
    fn agent_apply_vendor_reply(&self, f: &m::Frame, al: &[u8; 6]) {
        let t = match f.get(m::T_VENDOR) { Some(t) => t, None => return };
        if t.value.len() < 9 || t.value[..3] != m::ZTE_OUI { return; }
        let header = [t.value[3], t.value[4], t.value[5]];
        if header[0] != 0x01 { return; }
        let band = header[1];
        let class = header[2];
        let subs = m::vendor_subs(&t.value);
        // An empty class-2 reply is meaningful: it clears all ACL rules for
        // that band.  Empty class-0/1 payloads are queries, not replies.
        if subs.is_empty() && class != 0x02 { return; }
        let band_name = if band == 1 { "5g" } else { "24g" };
        let mut cfg = lock_rd(&self.cfg).clone();
        let before_wsc = wsc_signature(&cfg);
        let before_acl = local_acl_signature(&cfg);
        let sub = |kind: u8| -> Option<&Vec<u8>> {
            subs.iter().find(|(k, _)| *k == kind).map(|(_, v)| v)
        };
        match class {
            0 => {
                if let Some(v) = sub(0x07) {
                    if v.len() >= 4 {
                        let n = u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as i64;
                        if (20..=1000).contains(&n) {
                            if band == 1 { cfg.main.wifi_5g_beacon_interval = n; }
                            else { cfg.main.wifi_24g_beacon_interval = n; }
                        }
                    }
                }
            }
            1 => {
                let slot = sub(0x0b).and_then(|v| v.first().copied()).unwrap_or(0) as usize;
                let enabled = sub(0x0c).and_then(|v| v.first().copied()).unwrap_or(0) != 0;
                let hidden = sub(0x0d).and_then(|v| v.first().copied()).unwrap_or(0) != 0;
                let code = sub(0x11).and_then(|v| {
                    if v.len() >= 4 { Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])) } else { None }
                }).unwrap_or(0);
                // 1 = ban list, 2 = allow list, 0/15 = off.  The factory uses
                // 0x0f for "not configured"; treating it as ban would lock us.
                let policy = match code { 1 => "ban", 2 => "allow", _ => "disabled" };
                if slot == 0 {
                    if band == 1 { cfg.main.wifi_5g_acl_policy = policy.into(); }
                    else { cfg.main.wifi_24g_acl_policy = policy.into(); }
                } else if let Some(b) = cfg.bss.iter_mut()
                    .find(|b| b.band == band_name && b.slot as usize == slot) {
                    b.enabled = enabled;
                    b.hidden = hidden;
                    b.acl_policy = policy.into();
                }
            }
            2 => {
                // Factory ACL class2 is authoritative for this band: an empty
                // reply means "delete all rules", so we replace (not append).
                cfg.acl.retain(|r| r.band != band_name);
                let mut iface: Option<u8> = None;
                let mut name = String::new();
                let mut mac: Option<[u8; 6]> = None;
                let mut policy: u32 = 0;
                let mut flush = |iface: &mut Option<u8>, name: &mut String,
                                 mac: &mut Option<[u8; 6]>, policy: &mut u32| {
                    if let (Some(ap), Some(m)) = (iface.take(), mac.take()) {
                        if *policy != 1 { return; } // only blacklist entries fit our model
                        let b = if ap < 4 { "24g" } else { "5g" };
                        if b != band_name { return; }
                        let slot = ap % 4;
                        cfg.acl.push(crate::uci::AclRule {
                            mac: crate::rawsock::mac_text(&m),
                            name: name.clone(),
                            band: band_name.to_string(),
                            bss: slot.to_string(),
                            all_bss: false,
                        });
                    }
                };
                for (k, v) in &subs {
                    match *k {
                        0x14 => {
                            flush(&mut iface, &mut name, &mut mac, &mut policy);
                            iface = v.first().copied();
                        }
                        0x15 => name = String::from_utf8_lossy(v).trim_end_matches('\0').to_string(),
                        0x16 => {
                            if v.len() >= 6 {
                                let mut m = [0u8; 6];
                                m.copy_from_slice(&v[..6]);
                                mac = Some(m);
                            }
                        }
                        0x11 => {
                            if v.len() >= 4 {
                                policy = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
                            }
                        }
                        _ => {}
                    }
                }
                flush(&mut iface, &mut name, &mut mac, &mut policy);
            }
            _ => return,
        }
        let changed = wsc_signature(&cfg) != before_wsc || local_acl_signature(&cfg) != before_acl;
        if let Err(e) = self.write_config(cfg) {
            self.log(format!("ZTE 0x0004 reply apply failed: {e}"));
            return;
        }
        if changed { lock_m(&self.ctrl).agent_wifi_dirty = true; }
        self.log(format!("ZTE vendor reply from {} band={band} class={class} ({} sub-TLVs, changed={changed})",
                         mac_text(&f.src), subs.len()));
        let _ = al;
    }

    /// Write controller-issued WSC profiles into our zte_mesh config so the
    /// child's SSIDs/keys match the master.  Slot 0 updates the band's main
    /// SSID; slots 1..3 update the BSS sections.  A backhaul slot (0x40) is
    /// recorded with hidden=true.  When the WiFi-relevant fields actually
    /// change we flag `agent_wifi_dirty` so `agent_tick` can reconcile the
    /// local APs (one `wifi reload`) off the receive thread.  A repeated M2
    /// with identical profiles only rewrites the config -- no radio churn.
    fn agent_apply_profiles(&self, profiles: &[(usize, String, String, bool, bool)], band5g: bool)
        -> Result<String, String>
    {
        let band = if band5g { "5g" } else { "24g" };
        let mut cfg = lock_rd(&self.cfg).clone();
        let before = wsc_signature(&cfg);
        let mut notes = Vec::new();
        for (slot, ssid, key, backhaul, disabled) in profiles {
            if *disabled {
                // Factory role 0x10: switch the BSS off but keep its stored
                // SSID/key so re-enabling does not lose the profile.
                if *slot == 0 {
                    if band5g { cfg.main.wifi_5g_enabled = false; }
                    else { cfg.main.wifi_24g_enabled = false; }
                } else if let Some(b) = cfg.bss.iter_mut()
                    .find(|b| b.band == band && b.slot as usize == *slot) {
                    b.enabled = false;
                }
                notes.push(format!("slot{slot} disabled"));
                continue;
            }
            if *slot == 0 {
                if band5g {
                    cfg.main.wifi_5g_ssid = ssid.clone();
                    cfg.main.wifi_5g_key = key.clone();
                    cfg.main.wifi_5g_enabled = true;
                } else {
                    cfg.main.wifi_24g_ssid = ssid.clone();
                    cfg.main.wifi_24g_key = key.clone();
                    cfg.main.wifi_24g_enabled = true;
                }
                notes.push(format!("slot0 ssid={ssid}"));
            } else {
                if let Some(b) = cfg.bss.iter_mut().find(|b| b.band == band && b.slot as usize == *slot) {
                    b.ssid = ssid.clone();
                    b.key = key.clone();
                    b.hidden = b.hidden || *backhaul;
                    b.enabled = true;
                }
                notes.push(format!("slot{slot} ssid={ssid}"));
            }
        }
        let changed = wsc_signature(&cfg) != before;
        self.write_config(cfg)?;
        if changed {
            lock_m(&self.ctrl).agent_wifi_dirty = true;
        }
        Ok(format!("{band}: {}", notes.join(", ")))
    }

    /// Enumerate local hostapd BSS interfaces from their ctrl sockets.  The
    /// controller sends client-control frames with a broadcast BSSID (ff:ff..)
    /// meaning "every BSS on this agent", so the action is applied to all of
    /// them.  `global` is the hostapd global ctrl socket, not a BSS.
    fn hostapd_ifaces() -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/var/run/hostapd") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n == "global" || n.is_empty() { continue; }
                out.push(n);
            }
        }
        out.sort();
        out
    }

    /// Apply one queued client-control action via hostapd's ubus API.  Mirrors
    /// the factory's effect: 0x8016 ban/allow manipulates the timed deny list
    /// on every BSS; 0x8014 steers a station away with a deauth and no ban.
    fn apply_client_action(&self, a: &AgentClientAction) {
        let (mac, json_args) = match a {
            AgentClientAction::Ban { mac, seconds } => {
                // ubus ban_time=0 *clears* a ban (verified on device), but the
                // 1905 protocol uses seconds=0 for "ban until lifted".  Map
                // that to the largest u16 value so the station stays denied.
                let ban = if *seconds == 0 { 65535u32 } else { *seconds as u32 };
                (*mac, format!("\"reason\":8,\"deauth\":true,\"ban_time\":{ban}"))
            }
            AgentClientAction::Allow { mac } => {
                (*mac, "\"reason\":8,\"deauth\":false,\"ban_time\":0".to_string())
            }
            AgentClientAction::Kick { mac } => {
                (*mac, "\"reason\":8,\"deauth\":true,\"ban_time\":0".to_string())
            }
        };
        let mac_text = mac_text(&mac);
        let ifaces = Self::hostapd_ifaces();
        if ifaces.is_empty() {
            self.log(format!("agent client action {mac_text}: no hostapd ifaces found"));
            return;
        }
        let mut ok = 0;
        for iface in &ifaces {
            let obj = format!("hostapd.{iface}");
            let payload = format!("{{{json_args},\"addr\":\"{mac_text}\"}}");
            match std::process::Command::new("ubus")
                .args(["call", &obj, "del_client", &payload])
                .output()
            {
                Ok(o) if o.status.success() => ok += 1,
                Ok(o) => self.log(format!("agent client action {mac_text} on {iface}: ubus rc={:?} {}",
                                          o.status.code(), String::from_utf8_lossy(&o.stderr).trim())),
                Err(e) => self.log(format!("agent client action {mac_text} on {iface}: {e}")),
            }
        }
        let verb = match a {
            AgentClientAction::Ban { .. } => "banned",
            AgentClientAction::Allow { .. } => "allowed",
            AgentClientAction::Kick { .. } => "kicked",
        };
        self.log(format!("agent client {verb} {mac_text} on {ok}/{} BSS(es)", ifaces.len()));
    }

    /// Periodic agent tick: (1) announce ourselves so the controller's mesh
    /// topology map shows this node, and (2) drive the two-band WSC enrollee
    /// until both 2.4 GHz and 5 GHz profiles have been collected.
    fn agent_tick(&self) {
        if !self.is_agent() { return; }
        let now = now_secs();

        // --- 0a. Client control from the controller --------------------------
        // Bans/kicks were queued by the RX thread: run the ubus calls here so a
        // slow hostapd never stalls 1905 reception.  Dedupe by MAC+action so a
        // retransmitted CMDU does not thrash the deny lists each tick.
        {
            let actions: Vec<AgentClientAction> = {
                let mut c = lock_m(&self.ctrl);
                if c.agent_client_actions.is_empty() { Vec::new() }
                else { c.agent_client_actions.drain(..).collect() }
            };
            let mut seen: Vec<AgentClientAction> = Vec::new();
            for a in actions {
                if seen.contains(&a) { continue; }
                seen.push(a.clone());
                self.apply_client_action(&a);
            }
        }

        // --- 0. Reconcile WiFi changed by the registrar's M2 -----------------
        // Runs here, not in the receive thread: `wifi reload` takes seconds and
        // would stall 1905 RX.  The dirty flag coalesces both bands' M2s into a
        // single reload and stays clear when a repeated M2 carries no change.
        {
            let cfg = lock_rd(&self.cfg).clone();
            let sig = local_acl_signature(&cfg);
            let mut c = lock_m(&self.ctrl);
            if c.local_acl_sig != sig {
                c.local_acl_sig = sig;
                c.agent_wifi_dirty = true; // reuse the coalesced reload below
            }
        }
        if lock_m(&self.ctrl).agent_wifi_dirty {
            let cfg = lock_rd(&self.cfg).clone();
            if cfg.main.apply_local {
                match apply_local_wifi(&cfg) {
                    Ok(note) => self.log(format!("agent local WiFi applied ({note})")),
                    Err(e) => self.log(format!("agent local WiFi apply failed: {e}")),
                }
            }
            lock_m(&self.ctrl).agent_wifi_dirty = false;
        }

        // --- 1. Topology Notification (0x0001) -------------------------------
        // A real child broadcasts this every ~15-30 s.  The factory controller
        // does not put a node on its topology map until it sees one; answering
        // Topology Queries is not enough.  Multicast with relay, AL MAC + ZTE
        // identity, exactly like the frame 80:2d:1a:70:8c:f0 sends on wire.
        let last_notify = lock_m(&self.ctrl).agent_last_notify;
        if last_notify == 0 || now - last_notify >= 15 {
            let al = self.al_mac();
            // 主控凭 0x0000 建立与我们的邻居关系，只发 0x0001 不够。
            let d = m::topology_discovery_agent(&al, self.next_mid());
            if let Err(e) = self.send_frame(&d) { self.log(format!("agent topo discovery: {e}")); }
            let mid = self.next_mid();
            let r = m::topology_notification(&al, mid);
            match self.send_frame(&r) {
                Ok(_) => {
                    lock_m(&self.ctrl).agent_last_notify = now;
                    self.log(format!("agent announced in topology (0x0001 mid=0x{mid:04x})"));
                }
                Err(e) => self.log(format!("agent topo notification: {e}")),
            }
        }

        // --- 2. Two-band WSC enrollee ----------------------------------------
        let (joined_bands, last_search) = {
            let c = lock_m(&self.ctrl);
            match c.agent_enrollee.as_ref() {
                Some(e) => (e.joined_bands, e.last_search),
                None => (0, 0),
            }
        };
        if joined_bands == 0b11 { return; }  // both bands configured -- done
        if last_search != 0 && now - last_search < 30 { return; } // retry every 30 s

        // Pick the next missing band, alternating so a registrar that answers
        // only one band per round still gets both over two rounds.  Prefer the
        // band we have not seen yet; if both are pending start with 2.4 GHz
        // (matches the factory's own 2.4-first progression).
        let next_band = if joined_bands & 0b01 == 0 { 0 } else { 1 };
        self.agent_start_search(next_band);
    }

    /// 链路上的 1905 邻居：Discovery 不会被中继，所以近 3 分钟内直接收到过其
    /// Discovery 的节点就是邻居（原厂发送间隔 60 秒）。
    fn agent_neighbors(&self) -> Vec<[u8; 6]> {
        let now = now_secs();
        lock_m(&self.ctrl).last_discovery.iter()
            .filter(|(_, &t)| now - t < 180)
            .filter_map(|(k, _)| parse_mac(k.strip_suffix(":discovery")?))
            .collect()
    }

    /// Active agent mode: answer the queries a controller sends to a child,
    /// and consume the WSC / Channel / Policy frames that configure us.  This
    /// mirrors the controller-side query replies in `handle_frame` but marks
    /// our service as IEEE 1905 agent (0x01) instead of controller (0x00).
    fn handle_agent_frame(&self, f: m::Frame) {
        let src = mac_text(&f.src);
        let al = self.al_mac();
        let bss = self.local_bss_rows();
        match f.msg_type {
            m::TOPO_DISCOVERY => {
                // Acknowledge the controller's announcement with our own
                // Topology Response so it promotes us to a 1905 neighbour.
                // Rate-limit per source: the factory child (.209) floods
                // Topology Discovery when it does not see a Topology
                // Notification back, and answering each one produced >1200
                // responses/second that starved the agent tick (and the 0001
                // announcement that would have stopped the flood in the first
                // place).  One answer per source per 3 s is plenty.
                let key = format!("{src}:discovery");
                let now = now_secs();
                let due = {
                    let mut c = lock_m(&self.ctrl);
                    let last = c.last_discovery.get(&key).copied().unwrap_or(0);
                    if now - last >= 3 { c.last_discovery.insert(key, now); true } else { false }
                };
                if due {
                    let r = m::topology_response_agent(&f.src, &al, f.msg_id, &bss, &self.agent_neighbors());
                    if let Err(e) = self.send_frame(&r) { self.log(format!("agent topo discovery reply: {e}")); }
                }
            }
            m::TOPO_QUERY => {
                let r = m::topology_response_agent(&f.src, &al, f.msg_id, &bss, &self.agent_neighbors());
                if let Err(e) = self.send_frame(&r) { self.log(format!("agent topo response: {e}")); }
            }
            m::HIGHER_LAYER_QUERY => {
                let ip = self.my_ip();
                let version = format!("ztemeshd-agent {}", env!("CARGO_PKG_VERSION"));
                let r = m::higher_layer_response_agent(&f.src, &al, f.msg_id, &ip, &version);
                if let Err(e) = self.send_frame(&r) { self.log(format!("agent higher layer response: {e}")); }
            }
            m::LINK_METRIC_QUERY => {
                // Answer with real 0x09 / 0x0a TLVs.  We used to reply with a
                // bare End-Of-Message, which made us the only node in the mesh
                // that reports no link metrics at all -- G100 answers 647 bytes
                // and G1612 301 bytes for the same query.
                let metrics = self.link_metrics_for(&al);
                let r = m::link_metric_response(&f.src, &al, f.msg_id, &metrics);
                let _ = self.send_frame(&r);
            }
            m::AP_METRICS_QUERY => {
                // Real BSSes with real station counts, in the 22-byte ZTE 0x94
                // form (the 9-byte form we used to send is spec-legal but is
                // not what any ZTE device emits).
                let real = crate::nl80211::ap_bss_list();
                let metrics: Vec<([u8; 6], u8, u16, bool)> = if real.is_empty() {
                    bss.iter().map(|(radio, bssid, _)| (
                        *bssid, 0u8, 0u16, radio.contains('5'))).collect()
                } else {
                    real.iter().map(|b| (
                        b.mac,
                        0u8,
                        crate::nl80211::ap_station_count(&b.ifname)
                            .clamp(0, u16::MAX as i64) as u16,
                        b.is_5g(),
                    )).collect()
                };
                let r = m::ap_metrics_response(&f.src, &al, f.msg_id, &metrics);
                if let Err(e) = self.send_frame(&r) { self.log(format!("agent ap metrics response: {e}")); }
            }
            m::CHAN_SEL_REQ => {
                // Accept both radios; applying the channel/power is handled by
                // the local-wifi path once WSC has populated the profile.
                let r = m::channel_select_response(&f.src, &al, f.msg_id,
                    &[(m::RADIO_24G, 0), (m::RADIO_5G, 0)]);
                if let Err(e) = self.send_frame(&r) { self.log(format!("agent chan sel response: {e}")); }
            }
            m::AP_AUTOCONF_RESPONSE => {
                // The registrar answers our Search with 0x0008 carrying the
                // same message id.  That is our cue to send the WSC M1.
                let picked = lock_m(&self.ctrl).agent_enrollee.as_ref()
                    .map(|e| (e.mid_search, e.band));
                if let Some((mid, band)) = picked {
                    if f.msg_id == mid {
                        self.log(format!("agent enrollee: registrar {} answered Search mid=0x{:04x} band={band}", src, f.msg_id));
                        // Use OUR Search band for the M1 so TLV 0x0e and
                        // A_RF_BANDS agree.  The registrar's T_SUPPORTED_BAND
                        // describes its own radios, not the band we asked for.
                        self.agent_send_m1(f.src, band);
                    }
                }
            }
            m::AP_AUTOCONF_WSC => {
                // M2 carries WSC message type 5; our own M1 is type 4.  A frame
                // may hold several WSC TLVs (ZTE M2 fragments carry two), so
                // inspect all of them, not just the first.
                let is_m2 = f.get_all(m::T_WSC).iter().any(|t|
                    crate::wsc::find_attr(&t.value, crate::wsc::A_MSG_TYPE)
                        .map(|v| v.first() == Some(&5)).unwrap_or(false));
                // The final fragment carries no WSC TLV (just EOM), but it is
                // still part of the M2 and must trigger decryption of the
                // lists buffered from fragments 0/1.
                let is_last = f.flags & m::FLAG_LAST_FRAGMENT != 0;
                self.log(format!("agent enrollee: 0x0009 from {src} mid=0x{:04x} frag={} flags=0x{:02x} wsc_tlvs={} is_m2={}",
                                 f.msg_id, f.fragment, f.flags, f.get_all(m::T_WSC).len(), is_m2));
                if is_m2 || is_last { self.agent_handle_m2(&f); }
            }
            m::AP_AUTOCONF_RENEW => {
                // Registrar asks us to re-run WSC.  Renew carries no band hint,
                // and the factory controller drives WSC one band at a time.
                // Alternate 2.4 GHz / 5 GHz across consecutive Renews: a
                // hard-coded 5 GHz search never pulls a changed 2.4 GHz profile
                // down, which is exactly the "2.4G does not follow but 5G does"
                // symptom.  `agent_tick` cannot help here because it stops once
                // both bands are marked joined, so Renew is the only trigger.
                let band = {
                    let mut c = lock_m(&self.ctrl);
                    let b = c.agent_renew_band;
                    c.agent_renew_band = if b == 0 { 1 } else { 0 };
                    b
                };
                self.log(format!("agent enrollee: Renew received, restarting WSC band={band}"));
                self.agent_start_search(band);
            }
            m::VENDOR_SPECIFIC => {
                // A bare header is the controller asking us for our settings;
                // header + sub-TLVs is the controller answering the 12 queries
                // we sent after M2.  Distinguish them before touching config.
                // Keep the ids until the next query batch: the factory
                // retransmits class-2 replies, and treating a retransmission
                // as a fresh query would restart the ping-pong.
                let (ours, done) = {
                    let c = lock_m(&self.ctrl);
                    (c.agent_vendor_query_mids.contains(&f.msg_id),
                     c.agent_vendor_reply_done.contains(&f.msg_id))
                };
                // Interop note: factory ZTE agents/controllers may push a
                // 0x0004 reply without a matching local query batch, so the
                // "looks_reply" path must stay.  We deliberately do NOT add
                // 1905 message authentication, AL-MAC allowlists, replay
                // windows or an explicit WSC onboarding window here: the peer
                // devices are stock vendor firmware and cannot be changed, so
                // a unilateral protocol change would break cold join.  The
                // unauthenticated-input risk is contained instead at the config
                // boundary (uci::uci_quote + Config::validate reject control
                // characters and injected lines before any file is written).
                let looks_reply = f.get(m::T_VENDOR)
                    .map(|t| t.value.len() >= 9 && t.value[..3] == m::ZTE_OUI
                         && t.value[3] == 0x01 && !m::vendor_subs(&t.value).is_empty())
                    .unwrap_or(false);
                if ours && done {
                    // retransmission: already applied, stay silent
                } else if ours || looks_reply {
                    if ours { lock_m(&self.ctrl).agent_vendor_reply_done.push(f.msg_id); }
                    self.agent_apply_vendor_reply(&f, &al);
                } else {
                    // Our own effective settings, so a controller that does
                    // issue queries still sees a normal ZTE-style child.
                    self.handle_vendor_query(&f, &al);
                }
            }
            m::CLIENT_ASSOC_CONTROL_REQ => {
                // Controller bans/unbans a station on all our BSSes.  Queue the
                // hostapd work instead of doing it in the receive thread.
                let mut queued = 0;
                if let Some(t) = f.get(m::T_ASSOC_CONTROL) {
                    if let Some((_bssid, allow, seconds, stas)) = m::parse_assoc_control(&t.value) {
                        for mac in stas {
                            let action = if allow {
                                AgentClientAction::Allow { mac }
                            } else {
                                AgentClientAction::Ban { mac, seconds }
                            };
                            lock_m(&self.ctrl).agent_client_actions.push(action);
                            queued += 1;
                        }
                    } else {
                        self.log(format!("agent 0x8016: malformed assoc-control TLV from {src}"));
                    }
                }
                self.log(format!("agent client assoc-control from {src} mid=0x{:04x}: {queued} action(s) queued", f.msg_id));
                // 1905 unicast CMDU: acknowledge so the controller stops retrying.
                let r = m::ack(&f.src, &al, f.msg_id);
                let _ = self.send_frame(&r);
            }
            m::CLIENT_STEERING_REQ => {
                // Controller asks to steer a station away (disassociation
                // imminent).  On our hostapd that is a deauth with no ban.
                let mut queued = 0;
                if let Some(t) = f.get(m::T_STEERING_REQ) {
                    if let Some((_bssid, _mode, _opp, timer, sta)) = m::parse_steering_request(&t.value) {
                        lock_m(&self.ctrl).agent_client_actions.push(AgentClientAction::Kick { mac: sta });
                        queued = 1;
                        if timer > 0 {
                            self.log(format!("agent 0x8014: steering timer={timer} TBTT from {src}"));
                        }
                    } else {
                        self.log(format!("agent 0x8014: malformed steering TLV from {src}"));
                    }
                }
                self.log(format!("agent client steering from {src} mid=0x{:04x}: {queued} action(s) queued", f.msg_id));
                let r = m::ack(&f.src, &al, f.msg_id);
                let _ = self.send_frame(&r);
            }
            m::HIGHER_LAYER_RESPONSE => {
                // A controller that answers our Higher Layer Query carries its
                // own IPv4.  Learn it so the topology view can replace the
                // registrar's MAC with a real IP as soon as it is discovered.
                if let Some(t) = f.get(m::T_IPV4) {
                    if t.value.len() >= 5 && t.value[0] == 4
                        && matches!(t.value[1], 10 | 172 | 192 | 100 | 169) {
                        let ip = format!("{}.{}.{}.{}", t.value[1], t.value[2], t.value[3], t.value[4]);
                        let mut st = lock_wr(&self.state);
                        if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
                            a.ip = ip;
                        }
                    }
                }
            }
            m::TOPO_NOTIFICATION | m::ACK | m::TOPO_RESPONSE
            | m::AP_METRICS_RESP | m::CHAN_SEL_RESP | m::OPER_CHAN_REPORT
            | m::CLIENT_STEERING_BTM_REPORT => {}
            other => {
                self.log(format!("agent rx {} from {}", m::cmdu_name(other), src));
            }
        }
    }

    /// Best-effort local IPv4 for the Higher Layer Response: read the bridge
    /// address, falling back to the configured controller/management IP.
    /// Read one `/sys/class/net/<iface>/statistics/<name>` counter.
    fn net_stat(iface: &str, name: &str) -> u32 {
        std::fs::read_to_string(format!("/sys/class/net/{iface}/statistics/{name}"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|v| v.min(u32::MAX as u64) as u32)
            .unwrap_or(0)
    }

    /// Real 1905.1 link metrics for every neighbour we currently have a link to.
    ///
    /// Counters come from the kernel (`/sys/class/net/<bridge>/statistics`) and
    /// the peer's interface MAC from its TLV 0x03.  The three trailing u16s of
    /// 0x09 mirror the factory constants -- see below.  Nothing here is a
    /// placeholder: the old handler answered every 0x0005 with a bare
    /// End-Of-Message.
    fn link_metrics_for(&self, al: &[u8; 6]) -> Vec<m::LinkMetric> {
        let bridge = lock_rd(&self.effective).main.scan_bridge();
        let iface_mac = crate::nl80211::hwaddr(&bridge).unwrap_or(*al);
        let tx_pkts = Self::net_stat(&bridge, "tx_packets");
        let tx_err = Self::net_stat(&bridge, "tx_errors");
        let rx_pkts = Self::net_stat(&bridge, "rx_packets");
        let rx_err = Self::net_stat(&bridge, "rx_errors");
        // The three trailing u16s of TLV 0x09 are NOT derived from the link
        // speed.  Every one of the captured factory samples -- G100 and G1612,
        // wired and wireless -- carries the same constants:
        //
        //   mac throughput        0x2710 (10000)
        //   available throughput  0x0064 (100)
        //   vendor extension      0x03e8 (1000)
        //
        // only the packet counters move.  The unit of 0x2710 is unknown (it is
        // not kbit/s -- a 1000 Mbit/s LAN would overflow u16 by 15x), so the
        // previous `speed_mbps * 1000` computation simply saturated to 0xffff
        // and reported a meaningless maximum.  We mirror the factory constants
        // instead: a value the ZTE peers demonstrably accept, and one that does
        // not pretend to encode a measurement we cannot make.
        const FACTORY_MAC_THROUGHPUT: u16 = 0x2710;
        const FACTORY_AVAILABLE: u16 = 0x0064;
        const FACTORY_VENDOR_EXT: u16 = 0x03e8;

        let peers: Vec<(String, String)> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online)
                .map(|a| (a.mac.clone(), a.iface_mac.clone())).collect()
        };
        let mut out = Vec::with_capacity(peers.len() * 2);
        for (peer_al, peer_iface) in peers {
            let Some(neighbor_al) = parse_mac(&peer_al) else { continue };
            let neighbor_iface = parse_mac(&peer_iface).unwrap_or(neighbor_al);
            let base = m::LinkMetric {
                al: *al, neighbor_al, iface: iface_mac, neighbor_iface,
                iface_type: 0x0001, bridge: true, ..Default::default()
            };
            out.push(m::LinkMetric {
                transmitter: true,
                packet_errors: tx_err, packets: tx_pkts,
                mac_throughput: FACTORY_MAC_THROUGHPUT,
                available_throughput: FACTORY_AVAILABLE,
                vendor_ext: FACTORY_VENDOR_EXT,
                ..base.clone()
            });
            out.push(m::LinkMetric {
                transmitter: false,
                packet_errors: rx_err, packets: rx_pkts,
                ..base
            });
        }
        out
    }

    fn my_ip(&self) -> [u8; 4] {
        let iface = lock_rd(&self.effective).main.scan_bridge();
        if let Ok(out) = std::process::Command::new("ip")
            .args(["-4", "-o", "addr", "show", &iface]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for tok in text.split_whitespace() {
                if tok.contains('/') {
                    let addr = tok.split('/').next().unwrap_or("");
                    let p: Vec<&str> = addr.split('.').collect();
                    if p.len() == 4 {
                        let mut v = [0u8; 4];
                        let mut ok = true;
                        for (i, x) in p.iter().enumerate() {
                            match x.parse::<u8>() { Ok(n) => v[i] = n, Err(_) => { ok = false; break; } }
                        }
                        if ok { return v; }
                    }
                }
            }
        }
        self.controller_ip()
    }

    pub fn handle_frame(&self, f: m::Frame) {
        // Two different views of the sender:
        //  * `raw_src` — the address on the wire.  Replies to this frame and
        //    every proactive unicast must use it, because that is the only
        //    address the node currently answers on.
        //  * `src`     — the canonical identity of the node.  ALL state lookups
        //    (BSS list, neighbour list, link metrics, channel cache, push
        //    bookkeeping) must use it.  Using the raw address there made every
        //    `find(|a| a.mac == src)` miss whenever a node's source address
        //    differed from its stored identity — i.e. after any backhaul
        //    switch — so its Topology Response was parsed and thrown away.
        let raw_src = mac_text(&f.src);
        let src = self.canonical_agent_mac(&raw_src);
        let src = src.as_str();
        let al = self.al_mac();
        if f.src == al { return; }
        {
            let mut st = lock_wr(&self.state);
            st.rx_frames += 1;
            st.last_rx = format!("{} {}", timestamp(), f.describe());
            st.epoch = now_secs();
        }
        // AF_PACKET is promiscuous.  A demoted factory master keeps exchanging
        // topology frames with the other agents; replying to those queries
        // makes two controllers fight over the same child.  Only frames
        // addressed to our AL MAC or to the 1905 group address may be answered.
        let for_us = f.dst == al || f.dst == MCAST_1905;
        if !for_us { return; }
        self.upsert_agent(&raw_src, "agent");
        self.vendor_identity(&f, src);
        self.learn_assoc_stations(&f, src);
        // Slave role: stay passive.  Learning the topology is useful for the
        // status page, answering it is not -- the real master owns the network.
        if self.is_slave() { return; }
        // Active agent: answer the controller's queries as a child instead of
        // running the controller-side command handling below.
        if self.is_agent() {
            self.handle_agent_frame(f);
            return;
        }

        match f.msg_type {
            m::TOPO_DISCOVERY => {
                // The factory emits several identical announcements in one
                // burst; answer at most once every 3 seconds per agent.
                let key = format!("{src}:discovery");
                let now = now_secs();
                let due = {
                    let mut c = lock_m(&self.ctrl);
                    let last = c.last_discovery.get(&key).copied().unwrap_or(0);
                    if now - last >= 3 {
                        c.last_discovery.insert(key, now);
                        true
                    } else { false }
                };
                if due { self.query_topology(&src, &f.src, &al); }
            }
            // The agent probes us as a 1905 neighbour.  Without a response the
            // ZTE firmware never promotes us to a valid controller and drops
            // the subsequent Autoconfig Search.
            m::TOPO_QUERY => {
                let r = m::topology_response(&f.src, &al, f.msg_id, Some(&f.src));
                if let Err(e) = self.send_frame(&r) { self.log(format!("WARN topo response: {e}")); }
            }
            m::HIGHER_LAYER_QUERY => {
                let version = format!("ztemeshd {}", env!("CARGO_PKG_VERSION"));
                let r = m::higher_layer_response(&f.src, &al, f.msg_id,
                                                 &self.controller_ip(), &version);
                if let Err(e) = self.send_frame(&r) { self.log(format!("WARN higher layer response: {e}")); }
            }
            m::LINK_METRIC_QUERY => {
                // Answer with real 0x09 / 0x0a TLVs.  We used to reply with a
                // bare End-Of-Message, which made us the only node in the mesh
                // that reports no link metrics at all -- G100 answers 647 bytes
                // and G1612 301 bytes for the same query.
                let metrics = self.link_metrics_for(&al);
                let r = m::link_metric_response(&f.src, &al, f.msg_id, &metrics);
                if let Err(e) = self.send_frame(&r) { self.log(format!("WARN link metric response: {e}")); }
            }
            m::LINK_METRIC_RESPONSE => {
                // Keep the agent's own view of its uplink: available throughput
                // and packet errors from TLV 0x09.  This is what fills the
                // per-node rate / error columns that used to be permanently
                // blank.
                let mut tx: Option<m::LinkMetric> = None;
                for t in f.get_all(m::T_TRANSMITTER_LINK_METRIC) {
                    if let Some(lm) = m::parse_link_metric(&t.value, true) { tx = Some(lm); break; }
                }
                let mut rx: Option<m::LinkMetric> = None;
                for t in f.get_all(m::T_RECEIVER_LINK_METRIC) {
                    if let Some(lm) = m::parse_link_metric(&t.value, false) { rx = Some(lm); break; }
                }
                if tx.is_some() || rx.is_some() {
                    let now = now_secs();
                    let mut st = lock_wr(&self.state);
                    if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
                        if let Some(t) = &tx {
                            a.link_rate = t.available_throughput as i64;
                            a.link_errors = t.packet_errors as i64;
                        } else if let Some(r) = &rx {
                            a.link_errors = r.packet_errors as i64;
                        }
                        a.link_metrics_at = now;
                    }
                }
            }
            m::TOPO_RESPONSE => {
                // A Topology Response carrying AP Operational BSS means the
                // child is up and running its radios.  After a controller
                // restart no M1/M2 happens at all, so without this the child
                // would never look "joined" and channel / power would not be
                // re-pushed.
                if !f.get_all(m::T_AP_OPER_BSS).is_empty() { self.mark_joined(&src); }
                let mut bss = Vec::new();
                // Snapshot the 0x8f channel cache once; never take the state
                // lock per row, and never hold it across the rebuild below.
                let cached_channels = lock_rd(&self.state).radio_channels.clone();
                for t in f.get_all(m::T_AP_OPER_BSS) {
                    for (radio, bssid, ssid) in m::ap_operational_bss(&t.value) {
                        let mut row = BssRow {
                            bssid: mac_text(&bssid), ssid, radio, ..Default::default()
                        };
                        // Band comes from the radio identifier ("MAP24G" /
                        // "MAP5GL"), backhaul from the locally-administered bit
                        // on the BSSID.  Channel / utilisation arrive later in
                        // 0x800c.
                        row.annotate();
                        // Replay the last 0x8f channel for this radio.  0x8f is
                        // far rarer than a Topology Response, so without this
                        // the freshly built row would show `channel: ""` again
                        // seconds after the report that filled it.
                        if let Some(ch) = cached_channels
                            .get(&format!("{}|{}", src.to_ascii_lowercase(), row.radio))
                        {
                            row.channel = ch.clone();
                        }
                        bss.push(row);
                    }
                }
                // 1905 Neighbor List (TLV 0x07) is the only protocol-level
                // vantage that exposes a child whose backhaul runs through
                // another child.  Remember each node's neighbors so the graph
                // can be rebuilt into real hops + parent below.
                let mut neighbors: Vec<String> = Vec::new();
                // If a neighbor is reported with an `iface` that is one of our
                // own BSSIDs, that neighbor radio-associated to us: a wireless
                // (4addr) backhaul edge.  Plain wired neighbors use an AL/radio
                // MAC as `iface` instead, which never matches a BSSID.
                let mut wireless_edges: Vec<(String, String)> = Vec::new();
                // (neighbor AL, backhaul BSSID it radio-associated to) — the
                // BSSID is needed to check whether that association is still
                // live via AP Metrics before using the neighbor as a heartbeat.
                let mut assoc_alive: Vec<(String, String)> = Vec::new();
                let own_bssids: Vec<String> = bss.iter()
                    .map(|b| b.bssid.to_ascii_lowercase()).collect();
                for t in f.get_all(m::T_NEIGHBOR_LIST) {
                    if let Some((iface, ns)) = m::neighbor_list(&t.value) {
                        let iface_txt = mac_text(&iface).to_ascii_lowercase();
                        let iface_is_bss = State::iface_is_backhaul_bss(&iface_txt, &own_bssids);
                        for n in ns {
                            let nt = mac_text(&n);
                            neighbors.push(nt.clone());
                            if iface_is_bss {
                                wireless_edges.push((nt.to_ascii_lowercase(), src.to_ascii_lowercase()));
                                assoc_alive.push((nt.to_ascii_lowercase(), iface_txt.clone()));
                            }
                        }
                    }
                }
                let mut st = lock_wr(&self.state);
                // TLV 0x03: remember the agent's bridge / Ethernet interface MAC
                // (media type 0x0001).  ZTE puts that address -- not the AL MAC
                // -- into the "interface MAC of this device" field of 0x09 /
                // 0x0a, so our own Link Metric Response has to use it too.
                let mut iface_mac = String::new();
                for t in f.get_all(m::T_DEV_INFO) {
                    if let Some((_al, ifaces)) = m::device_info(&t.value) {
                        if let Some((mac, _, _)) =
                            ifaces.iter().find(|(_, media, _)| *media == 0x0001)
                        {
                            iface_mac = mac_text(mac);
                            break;
                        }
                    }
                }
                if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
                    a.bss = bss.clone();
                    if !iface_mac.is_empty() { a.iface_mac = iface_mac; }
                }
                // A cascaded child (4addr backhaul STA) rarely sends frames with
                // itself as src, so use its parent's report as an indirect
                // heartbeat — BUT ZTE's TLV 0x07 neighbor list is a STALE cache:
                // after the child powers off the parent keeps listing it for
                // minutes (measured 111.1: dead child stayed "online" 5 min).
                // The reliable liveness signal is the parent's BACKHAUL BSS
                // station count: a live wireless child keeps that BSS at
                // stations>=1, and it drops to 0 within ~10s of power-off.
                // So only refresh a neighbor when the specific backhaul BSSID
                // it associated to still reports stations>0.  Wired children
                // never enter `assoc_alive` and are unaffected.
                if !neighbors.is_empty() {
                    let self_al = st.al_mac.to_ascii_lowercase();
                    let agents_snapshot = st.agents.clone();
                    let now = now_secs();
                    let mut live: Vec<String> = Vec::new();
                    for (neighbor, bssid) in &assoc_alive {
                        // Is this backhaul BSS still carrying an associated STA?
                        let bss_sta = st.bss.iter()
                            .find(|b| b.bssid.eq_ignore_ascii_case(bssid))
                            .map(|b| b.stations).unwrap_or(0);
                        if bss_sta <= 0 { continue; }
                        if let Some(al) = Self::neighbor_to_agent(
                            &parse_mac(neighbor).unwrap_or([0u8; 6]), &agents_snapshot, &self_al)
                        {
                            if al != src.to_ascii_lowercase() && !live.contains(&al) {
                                live.push(al);
                            }
                        }
                    }
                    for al in live {
                        if let Some(a) = st.agents.iter_mut().find(|a| a.mac.eq_ignore_ascii_case(&al)) {
                            a.last_seen = now;
                            a.online = true;
                        }
                    }
                    st.agent_neighbors.insert(src.to_ascii_lowercase(), neighbors);
                }
                for (neighbor, upstream) in wireless_edges {
                    st.wireless_backhaul_edges.insert(neighbor, upstream);
                }
                // Keep the topology list as the union of every agent's report:
                // with more than one child, the last TOPO_RESPONSE used to wipe
                // the others out of the UI.
                let mut all: Vec<BssRow> = Vec::new();
                for a in st.agents.iter() {
                    for b in a.bss.iter() {
                        if !all.iter().any(|x| x.radio == b.radio && x.bssid == b.bssid) {
                            all.push(b.clone());
                        }
                    }
                }
                st.bss = all;
                drop(st);
                self.recompute_topology();
            }
            m::CLIENT_STEERING_BTM_REPORT => {
                // 0x8015 + TLV 0x9e: agent reports the outcome of a BTM steering
                // attempt.  Record the last 32 receipts so weak-signal steering
                // is no longer fire-and-forget; ACK the unicast frame.
                let mut parsed = Vec::new();
                for t in f.get_all(m::T_STEERING_BTM_REPORT) {
                    if let Some(r) = m::parse_btm_report(&t.value) { parsed.push(r); }
                }
                if parsed.is_empty() {
                    {
                        let mut st = lock_wr(&self.state);
                        st.rx_bad_frames += 1;
                    }
                    self.log_once(format!("btm-bad:{src}"),
                        format!("0x8015 from {src} has no decodable 0x9e TLV"));
                } else {
                    let now = now_secs();
                    let n = parsed.len();
                    let summary: Vec<String> = parsed.iter().map(|r|
                        format!("{} status={} target={}", mac_text(&r.sta), r.status,
                                r.target.map(|t| mac_text(&t)).unwrap_or_else(|| "-".into()))
                    ).collect();
                    {
                        let mut st = lock_wr(&self.state);
                        st.btm_reports_rx += n as u64;
                        for r in parsed {
                            st.btm_reports.push(BtmReportRow {
                                agent: src.to_string(),
                                bssid: mac_text(&r.bssid),
                                sta: mac_text(&r.sta),
                                status: r.status,
                                target: r.target.map(|t| mac_text(&t)).unwrap_or_default(),
                                at: now,
                            });
                        }
                        if st.btm_reports.len() > 32 {
                            let cut = st.btm_reports.len() - 32;
                            st.btm_reports.drain(0..cut);
                        }
                    }
                    self.log(format!("BTM Report from {src}: {} ({})", n, summary.join("; ")));
                }
                let r = m::ack(&f.src, &al, f.msg_id);
                let _ = self.send_frame(&r);
            }
            m::HIGHER_LAYER_RESPONSE => {
                // Some agents put an interface address here with a type byte in
                // front; anything that does not look like a LAN IPv4 is ignored
                // (the host table below is the authoritative source of node IPs).
                if let Some(t) = f.get(m::T_IPV4) {
                    if t.value.len() >= 5 && t.value[0] == 4
                        && matches!(t.value[1], 10 | 172 | 192 | 100 | 169) {
                        let ip = format!("{}.{}.{}.{}", t.value[1], t.value[2], t.value[3], t.value[4]);
                        let mut st = lock_wr(&self.state);
                        if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
                            if a.ip.is_empty() { a.ip = ip; }
                        }
                    }
                }
            }
            m::AP_AUTOCONF_SEARCH => {
                let band = f.get(m::T_AUTOCONF_BAND)
                    .and_then(|t| t.value.first().copied()).unwrap_or(0);
                let r = m::autoconfig_response(&f.src, &al, f.msg_id, band);
                match self.send_frame(&r) {
                    Ok(_) => {
                        lock_wr(&self.state).autoconf_responses += 1;
                        self.log(format!("AP Autoconf Search from {src} band={band} -> 0x0008"));
                    }
                    Err(e) => self.log(format!("WARN autoconfig response: {e}")),
                }
            }
            m::AP_AUTOCONF_WSC => {
                // The agent's M1 carries WSC message type 4; our own M2 is 5.
                let is_m1 = f.wsc()
                    .and_then(|d| wsc::find_attr(d, wsc::A_MSG_TYPE))
                    .map(|v| v.first() == Some(&4)).unwrap_or(false);
                if is_m1 {
                    if let Err(e) = self.handle_m1(&f) {
                        self.log(format!("WARN WSC M1: {e}"));
                    }
                }
            }
            m::AP_METRICS_RESP => {
                self.mark_joined(&src);
                let mut total = 0i64;
                // (bssid, stations, utilisation)
                let mut detail: Vec<(String, i64, i64)> = Vec::new();
                for t in f.get_all(m::T_AP_METRICS) {
                    if let Some((bssid, util, stations)) = m::ap_metrics(&t.value) {
                        total += stations as i64;
                        detail.push((mac_text(&bssid), stations as i64, util as i64));
                    }
                }
                let mut st = lock_wr(&self.state);
                // `st.bss` is a flattened union of every agent's BSS list, so
                // patch both or the topology view keeps showing stale counters
                // until the next Topology Response rebuilds the union.
                let mut patch = |rows: &mut Vec<BssRow>| {
                    for b in rows.iter_mut() {
                        let Some((_, n, util)) =
                            detail.iter().find(|(m, ..)| m == &b.bssid) else { continue };
                        b.stations = *n;
                        b.util = *util;
                        // `channel` is deliberately NOT touched here.  The
                        // 22-byte ZTE 0x94 carries an *operating class* at
                        // offset 10 (0x0d / 0x28); the old code accepted it as
                        // a channel whenever it happened to fall inside the
                        // band's numeric range, which it always does (13 is a
                        // valid 2.4 GHz channel, 40 a valid 5 GHz one).  The
                        // real channel comes from TLV 0x8f -- see
                        // `BssRow::apply_channel_report`.
                    }
                };
                if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
                    a.stations = total;
                    patch(&mut a.bss);
                }
                patch(&mut st.bss);
            }
            m::CHAN_SEL_RESP => {
                let mut notes = Vec::new();
                {
                    let mut c = lock_m(&self.ctrl);
                    for (idx, radio) in [m::RADIO_24G, m::RADIO_5G].iter().enumerate() {
                        if let Some(code) = m::chan_sel_response_code(&f, radio) {
                            let key = format!("{src}:{idx}");
                            if let Some(p) = c.radio_push.get_mut(&key) {
                                // The "auto" request is a two-frame sequence
                                // (current channel, then 0).  An ACK for the
                                // priming frame proves only that the child is
                                // alive -- the frame that actually re-arms
                                // AutoChannelEnabled has not gone out yet.
                                let final_frame = p.sent_channel == p.channel;
                                if code == 0 && final_frame { p.acked = true; p.attempts = 0; }
                                notes.push(format!("radio={idx} code={code}{}{}",
                                                   if code == 0 { " (accepted)" } else { " (rejected)" },
                                                   if !final_frame { " [priming frame]" } else { "" }));
                            }
                        }
                    }
                }
                if !notes.is_empty() {
                    self.log(format!("Channel Selection Response from {src}: {}", notes.join(", ")));
                }
            }
            m::OPER_CHAN_REPORT => {
                self.mark_joined(&src);
                // The factory controller always ACKs an Operating Channel
                // Report with the same message id (golden frames 24/37/85/97).
                // Its receive hook is also what marks the child as "ZTE ready".
                let a = m::ack(&f.src, &al, f.msg_id);
                if let Err(e) = self.send_frame(&a) {
                    self.log(format!("WARN operating channel ACK: {e}"));
                } else {
                    self.log(format!("Operating Channel Report from {src} -> ACK mid=0x{:04x}", f.msg_id));
                }
                // TLV 0x8f is the only place the real channel number appears,
                // so this is where `channel` finally gets filled.  One report
                // per radio; match each to the BSS rows that share its radio
                // identifier ("MAP24G" / "MAP5GL").  Rows belonging to other
                // agents are untouched -- a report from G1612 says nothing
                // about G100's channel even when both run on channel 9.
                let mut filled = 0usize;
                {
                    let mut st = lock_wr(&self.state);
                    for t in f.get_all(m::T_OPER_CHAN_REPORT) {
                        let Some((rid, entries, util)) =
                            m::operating_channel_report_tlv(&t.value) else { continue };
                        let radio = m::radio_text(&rid);
                        // Log what each TLV actually carried.  A ZTE child
                        // reports one radio at a time and only when that radio
                        // moves, so "the 2.4 GHz channel is still empty" is
                        // expected rather than a parsing failure -- but only
                        // this line can tell the two apart.
                        self.log(format!(
                            "0x8f from {src}: radio={radio} entries={} util={util}",
                            entries.iter().map(|(c, ch)| format!("{c}/{ch}"))
                                .collect::<Vec<_>>().join(",")));
                        let mut apply = |rows: &mut Vec<BssRow>| {
                            for b in rows.iter_mut() {
                                if b.radio != radio { continue; }
                                if b.apply_channel_report(&entries, util) { filled += 1; }
                            }
                        };
                        if let Some(ag) = st.agents.iter_mut().find(|a| a.mac == src) {
                            apply(&mut ag.bss);
                        }
                        apply(&mut st.bss);
                        // Remember it: the next Topology Response rebuilds every
                        // row and would otherwise drop the channel again.  A
                        // report lists one entry per operating class, so pick the
                        // one that belongs to this radio's band rather than
                        // blindly taking the first.
                        let want_5g = BssRow::band_of_radio(&radio) == "5g";
                        if let Some(ch) = entries.iter()
                            .find(|(class, _)| m::operating_class_is_5g(*class) == Some(want_5g))
                            .map(|(_, c)| *c)
                        {
                            st.radio_channels.insert(
                                format!("{}|{}", src.to_ascii_lowercase(), radio),
                                ch.to_string());
                        }
                    }
                }
                if filled > 0 {
                    self.log(format!("0x8f from {src}: channel set on {filled} BSS row(s)"));
                }
                // The factory's OperatingChannelReportReceive hook also arms
                // master_set_combined_timer(reason 2).  Its 0x8013 answer is
                // what advances the child into the private vendor phase
                // (REPLAY_RESULTS section 7.2, golden frames 85 -> 109 -> 111).
                {
                    let mut c = lock_m(&self.ctrl);
                    c.combined_due.entry(src.to_string()).or_insert(now_secs() + 1);
                }
                lock_wr(&self.state).oper_chan_reports += 1;
            }
            m::VENDOR_SPECIFIC => {
                // Our own 0200fe tunnel is filtered out by `f.src == al`.
                // A private query from a child means it reached the vendor
                // configuration phase (golden frame 111 onwards).
                {
                    let mut st = lock_wr(&self.state);
                    st.vendor_queries += 1;
                    if let Some(a) = st.agents.iter_mut().find(|a| a.mac == src) {
                        a.vendor += 1;
                    }
                }
                self.handle_vendor_query(&f, &al);
            }
            m::TOPO_NOTIFICATION | m::ACK => {}
            other => {
                if other != m::AP_METRICS_QUERY && other != m::TOPO_QUERY {
                    self.log(format!("rx {} from {}", m::cmdu_name(other), src));
                }
            }
        }
    }

    pub fn receive_loop(self: Arc<Self>) {
        // Rate-limit real receive errors.  A persistent failure (interface
        // removed, socket died) used to write one syslog line every 300 ms,
        // which flushed the log ring buffer and pushed every real protocol
        // event out of `logread` within minutes.
        let mut err_count: u64 = 0;
        let mut err_window: i64 = 0;
        loop {
            let sock = lock_rd(&self.sock).clone();
            match sock {
                Some(s) => match s.recv() {
                    Ok(Some(bytes)) => {
                        match m::Frame::parse_checked(&bytes) {
                            Ok(f) => self.feed_frame(f),
                            Err(e) => self.note_bad_frame(&bytes, &e),
                        }
                    }
                    // Timeout expiry and EINTR both land here; neither is an
                    // error, so retry immediately without logging or sleeping.
                    Ok(None) => {}
                    Err(e) => {
                        let now = now_secs();
                        err_count += 1;
                        if now - err_window >= 60 {
                            self.log(format!(
                                "recv error: {e} ({} occurrence(s) in the last {} s)",
                                err_count, now - err_window.max(now - 60)));
                            err_count = 0;
                            err_window = now;
                        }
                        thread::sleep(Duration::from_millis(300));
                    }
                },
                None => thread::sleep(Duration::from_millis(500)),
            }
        }
    }

    /// Apply the LuCI configuration.  Onboarding (0x0003 / 0x0008 / 0x0009)
    /// is answered by the receive loop as agents ask for it; channel, power and
    /// policy CMDUs are gated by `reconcile()` because ZTE firmware silently
    /// drops them during the first 15 seconds after a child comes online.
    /// `apply()` triggers a fresh Renew on a real configuration change and
    /// delivers the one-shot client ban / kick actions.
    pub fn apply(&self, reason: &str) -> Result<Value, String> {
        if self.observe {
            return Ok(crate::obj! {
                "ok" => true, "observe" => true, "reason" => reason,
                "agents" => 0, "frames_sent" => 0,
                "notes" => vec!["receive-only mode: no CMDU was transmitted"]
            });
        }
        if self.is_passive() {
            let role = lock_rd(&self.effective).main.mesh_role.clone();
            return Ok(crate::obj! {
                "ok" => true, "role" => role, "reason" => reason,
                "agents" => 0, "frames_sent" => 0,
                "notes" => vec![format!(
                    "{role} role: this box is not the controller, no CMDU was sent")]
            });
        }
        let cfg = lock_rd(&self.effective).clone();
        cfg.validate()?;
        let al = self.al_mac();
        let agent_macs: Vec<String> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online).map(|a| a.mac.clone()).collect()
        };
        let agents: Vec<(String, [u8; 6])> = agent_macs.iter()
            .filter_map(|m| self.dst_for(m).map(|d| (m.clone(), d))).collect();
        let mut notes = Vec::new();
        let mut sent = 0usize;
        let mut delivered: Vec<String> = Vec::new();
        let config_changed = reason != "startup";
        let sig = wsc_signature(&cfg);
        let wsc_changed = {
            let mut s = lock_m(&self.wsc_sig);
            if *s == sig { false } else { *s = sig; true }
        };
        if config_changed {
            if wsc_changed {
                // A controller-initiated onboarding round gets a fresh retry
                // budget.  Without this, an agent that had already burned its
                // four unicast Renew attempts could never be re-onboarded after
                // a later configuration change.
                lock_m(&self.ctrl).renew_attempts.clear();
                // Factory-style Renew, one per band.  Agents reply with a fresh
                // AP Autoconf Search / WSC M1 and the receive loop delivers the
                // new M2.
                for band in [0u8, 1u8] {
                    let renew = m::autoconfig_renew(&al, self.next_mid(), band);
                    if self.send_frame(&renew).is_ok() { sent += 1; }
                }
                notes.push("Renew sent; agents re-run WSC M1/M2 for the new profile".into());
            } else {
                notes.push("channel/power/policy only: no Renew, 0x8006/0x8003 re-pushed".into());
            }
            let mut c = lock_m(&self.ctrl);
            for p in c.radio_push.values_mut() {
                p.acked = false; p.attempts = 0; p.last_sent = 0;
                // A configuration change restarts the "auto" sequence too:
                // the priming frame has to be re-sent for the new value.
                p.auto_primed = false; p.sent_channel = -1;
            }
            c.policy_epoch.clear();
            // The Renew above already restarts onboarding; keep the
            // vendor-phase retry loop from queuing a duplicate one.  Per child,
            // because the loop is per child now.
            let stamp = now_secs();
            for (mac, _) in &agents {
                c.last_renew.insert(mac.clone(), stamp);
            }
        } else {
            *lock_m(&self.wsc_sig) = wsc_signature(&cfg);
            notes.push("startup: onboarding handled by the receive loop, channel/power deferred 15 s".into());
        }
        // Client actions (ban / kick) must be unicast to the agent the station
        // is actually associated with, carrying that BSS's real BSSID.  ZTE
        // agents ACK a steering / assoc-control CMDU with a broadcast BSSID but
        // silently ignore it (no BTM, no deauth) -- which is exactly what the
        // LuCI "kick" button produced because its client list only stores
        // `mac`+`action` and left `bssid` empty.  Resolve the real target from
        // the live state: the bridge table maps the station to its parent
        // agent (`hosts[].parent`) and AP metrics report per-BSS station counts,
        // so the BSS with stations>0 on that agent is where the station sits.
        // Snapshot the state we need BEFORE sending anything.  send_frame()
        // takes the state write lock (to bump tx_frames), so holding a state
        // read guard across send_frame() would deadlock every HTTP status
        // reader -- that made the LuCI page hang and show no nodes/stations.
        let client_snapshot: Vec<(String, Vec<(String, i64)>)> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online)
                .map(|a| (a.mac.clone(), a.bss.iter()
                    .map(|b| (b.bssid.clone(), b.stations)).collect()))
                .collect()
        };
        // BSSID -> (operating class, channel) for the steering target list.
        // A BTM target with class/channel 0 is rejected by ZTE firmware, which
        // is why "kick" used to leave the station where it was.
        let bss_radio: HashMap<String, (u8, u8)> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online)
                .flat_map(|a| a.bss.iter())
                .map(|b| (b.bssid.to_ascii_lowercase(),
                          (steer_opclass(&b.band), steer_channel(&b.channel))))
                .collect()
        };
        let hosts_parent: Vec<(String, String)> = {
            let st = lock_rd(&self.state);
            st.hosts.iter().filter(|h| !h.parent.is_empty())
                .map(|h| (h.mac.to_ascii_lowercase(), h.parent.clone())).collect()
        };

        // Never touch a child's mesh backhaul BSS: that is the link the
        // control plane itself rides on.  Cached once here for both the
        // pre-clear and the "all SSIDs" ban expansion below.
        let backhaul_bssids = self.backhaul_bssids(&cfg);

        // Declarative ban state: the UCI client list is the single source of
        // truth.  Before re-applying it, clear every MAC we previously banned
        // (plus the ones about to be banned) on each agent's real BSSIDs.  A
        // rule removed from UCI therefore gets un-banned on the children, and
        // an empty list means "no restrictions" everywhere.  ZTE ignores an
        // 0x8016 with a broadcast BSSID, so we unicast one allow frame per
        // (agent, real BSSID) carrying all MACs in a single 0x9d TLV.
        let clear_macs: Vec<[u8; 6]> = {
            let mut seen: Vec<String> = Vec::new();
            let mut out = Vec::new();
            let prev = lock_m(&self.ctrl).last_ban_macs.clone();
            let all = prev.into_iter().chain(cfg.client.iter().filter(|c| c.action == "ban")
                .map(|c| c.mac.clone()));
            for m in all {
                let key = m.to_ascii_lowercase();
                if seen.iter().any(|x| x == &key) { continue; }
                if let Some(mac) = parse_mac(&m) {
                    seen.push(key);
                    out.push(mac);
                }
            }
            out
        };
        if !clear_macs.is_empty() {
            let mut cleared = 0;
            for (agent_mac, bss) in &client_snapshot {
                let Some((_, dst)) = agents.iter().find(|(m, _)| m.eq_ignore_ascii_case(agent_mac)) else { continue };
                for (bssid_str, _) in bss {
                    if backhaul_bssids.iter().any(|x| x == &bssid_str.to_ascii_lowercase()) { continue; }
                    let Some(bssid) = parse_mac(bssid_str) else { continue };
                    let f = m::assoc_control_request_multi(dst, &al, self.next_mid(),
                        &clear_macs, &bssid, true, 0);
                    if self.send_frame(&f).is_ok() { cleared += 1; }
                }
            }
            if cleared > 0 {
                self.log(format!("ban pre-clear: {} mac(s) allowed on {} agent BSS(es)", clear_macs.len(), cleared));
            }
        }
        // Remember the MACs we are about to push so a future apply() can lift
        // them when they disappear from the UCI list.
        {
            let now_bans: Vec<String> = cfg.client.iter().filter(|c| c.action == "ban")
                .filter(|c| parse_mac(&c.mac).is_some())
                .map(|c| c.mac.to_ascii_lowercase()).collect();
            lock_m(&self.ctrl).last_ban_macs = now_bans;
        }

        for c in &cfg.client {
            let Some(client) = parse_mac(&c.mac) else { continue };
            let ckey = c.mac.to_ascii_lowercase();

            // "All SSIDs" is expanded here into one unicast 0x8016 per real
            // BSSID of every online agent.  Sending one frame with a broadcast
            // BSSID would be ACKed but silently ignored by ZTE firmware, so a
            // single CMDU cannot express this option.  The declarative
            // pre-clear above already lifted this MAC from every BSS, then we
            // rebuild the ban BSS by BSS.  A rule with no known agent BSS is
            // skipped (and retried on the next apply) instead of falling back
            // to the ineffective broadcast.
            if c.action == "ban" && c.all_bss {
                let secs = ban_seconds(c.minutes);
                let mut n = 0usize;
                for (agent_mac, bss) in &client_snapshot {
                    let Some((_, dst)) = agents.iter()
                        .find(|(m, _)| m.eq_ignore_ascii_case(agent_mac)) else { continue };
                for (bssid_str, _) in bss {
                    if backhaul_bssids.iter().any(|x| x == &bssid_str.to_ascii_lowercase()) { continue; }
                    let Some(bssid) = parse_mac(bssid_str) else { continue };
                    let f = m::assoc_control_request(dst, &al, self.next_mid(),
                        &client, &bssid, false, secs);
                    if self.send_frame(&f).is_ok() { n += 1; }
                }
                }
                if n > 0 {
                    self.log(format!("client {} ban ALL BSS: {} BSS(es), {}s", ckey, n, secs));
                    sent += n;
                    delivered.push(ckey);
                } else {
                    self.log(format!("client {} ban ALL BSS: no agent BSS known, skipped", ckey));
                }
                continue;
            }

            // (agent MAC, BSSID) target.  An explicit UCI bssid wins;
            // otherwise discover it from the live topology.
            let mut target: Option<(String, [u8; 6])> = None;
            let explicit = parse_mac(&c.bssid);
            if let Some(bssid) = explicit {
                let bss_hex = mac_text(&bssid);
                if let Some((am, _)) = client_snapshot.iter()
                    .find(|(_, bss)| bss.iter().any(|(b, _)| b.eq_ignore_ascii_case(&bss_hex))) {
                    target = Some((am.clone(), bssid));
                }
                // BSSID given but owner unknown: fall through to the
                // broadcast-to-all fallback below with this BSSID.
            }
            if target.is_none() {
                // Station -> parent agent from the bridge table.
                let parent = hosts_parent.iter()
                    .find(|(m, _)| m.eq_ignore_ascii_case(&ckey))
                    .map(|(_, p)| p.clone());
                if let Some(pm) = parent {
                    if let Some((am, bss)) = client_snapshot.iter()
                        .find(|(m, _)| m.eq_ignore_ascii_case(&pm)) {
                        // Prefer the BSS currently carrying stations; fall
                        // back to a primary (non-guest) BSS on that agent.
                        let bssid = bss.iter().find(|(_, n)| *n > 0)
                            .and_then(|(b, _)| parse_mac(b))
                            .or_else(|| bss.iter().find(|(b, _)| !b.contains("82:2d") && !b.contains("f2:1b") && !b.contains("22:20"))
                                .and_then(|(b, _)| parse_mac(b)));
                        if let Some(b) = bssid { target = Some((am.clone(), b)); }
                    }
                }
            }

            // Candidate target BSS list: every other online agent's BSSes.
            let targets_for = |agent_mac: &str, bssid: [u8; 6]| -> Vec<([u8; 6], u8, u8)> {
                let mut out: Vec<([u8; 6], u8, u8)> = Vec::new();
                for (am, bss) in client_snapshot.iter().filter(|(m, _)| m.as_str() != agent_mac) {
                    for (b, _) in bss {
                        if let Some(m) = parse_mac(b) {
                            if m != bssid && !out.iter().any(|t| t.0 == m) {
                                let (oc, ch) = bss_radio.get(&b.to_ascii_lowercase())
                                    .copied().unwrap_or((0, 0));
                                out.push((m, oc, ch));
                            }
                        }
                    }
                }
                out.truncate(16);
                out
            };
            let build_frame = |agent_mac: &str, bssid: [u8; 6]| -> Option<m::Frame> {
                let (_, dst) = agents.iter().find(|(m, _)| m.eq_ignore_ascii_case(agent_mac))?;
                Some(if c.action == "kick" {
                    // ZTE .215 did not fill a BTM target from its own neighbour
                    // table even after 0x8013 taught it the other agents, so
                    // supply the candidates ourselves.
                    m::client_steering_request(dst, &al, self.next_mid(), &client, &bssid, &targets_for(agent_mac, bssid))
                } else {
                    let secs = ban_seconds(c.minutes);
                    m::assoc_control_request(dst, &al, self.next_mid(), &client, &bssid, false, secs)
                })
            };

            let ok = if let Some((agent_mac, bssid)) = target {
                self.log(format!("client {} {} -> agent {} bss {}", ckey, c.action, agent_mac, mac_text(&bssid)));
                if let Some(f) = build_frame(&agent_mac, bssid) { self.send_frame(&f).is_ok() } else { false }
            } else {
                // Station not discovered yet (or explicit BSSID owner unknown):
                // fall back to every agent with the given BSSID (or broadcast).
                let bssid = explicit.unwrap_or([0xff; 6]);
                let mut any = false;
                for (agent_mac, _) in &agents {
                    if let Some(f) = build_frame(agent_mac, bssid) {
                        if self.send_frame(&f).is_ok() { any = true; }
                    }
                }
                any
            };
            if ok {
                sent += 1;
                delivered.push(ckey);
            }
        }
        for (mac, _) in &agents {
            self.query_metrics(mac);
            sent += 1;
        }
        // The action list used to sit on "pending" forever even after the frame
        // left; record what actually went out.
        if !delivered.is_empty() {
            let now = now_secs();
            let mut st = lock_wr(&self.state);
            for c in st.clients.iter_mut() {
                if delivered.contains(&c.mac) { c.state = "sent".into(); c.last = now; }
            }
        }
        // The optional "broadcast the mesh SSID here as well" switch.  Called
        // even when off so the dedicated sections are removed again.
        match apply_local_wifi(&cfg) {
            Ok(note) => {
                if cfg.main.apply_local { notes.push(note); }
            }
            Err(e) => notes.push(format!("local Wi-Fi not applied: {e}")),
        }
        notes.push(format!("{} agent(s), {} CMDU frames sent", agents.len(), sent));
        notes.push("configuration delivered as native 1905 CMDU (no sendcmd, no vendor daemon)".into());
        let mut st = lock_wr(&self.state);
        st.config_applied += 1;
        st.config_error.clear();
        st.last_apply = timestamp();
        st.apply_notes = notes.clone();
        drop(st);
        self.log(format!("apply({reason}): {sent} frames to {} agent(s)", agents.len()));
        self.persist_state();
        Ok(crate::obj! {
            "ok" => true, "reason" => reason, "agents" => agents.len() as i64,
            "frames_sent" => sent as i64, "notes" => notes
        })
    }

    /// Housekeeping push for channel / transmit power and the roaming policy.
    ///
    /// REAL_CHILD.md §4 and SERVICE.md §"守护进程重启" both record the same
    /// factory quirk: a ZTE child discards 0x8006 / 0x8003 during the first
    /// 15 seconds after it comes online (and while the topology is still
    /// settling), so the shim waits for `P1905DevNum >= 2` + 15 s and retries
    /// up to four times.  We reproduce that gate here instead of blasting the
    /// frames at controller startup.
    /// BSS entries for the 0x8013 neighbour table: our own BSSes plus the BSSes
    /// of every online agent, learned from their AP Operational BSS TLV.
    ///
    /// The factory fills this table with *all* devices it knows, which is how
    /// a ZTE child builds its 802.11k neighbour list.  Sending only the
    /// controller plus the addressed agent leaves a third device invisible:
    /// .215's neighbour table had only us and itself, so its BTM steering had
    /// no candidate BSSID for G1615 and `target` in 0x8015 was all zeroes.
    /// The addressed agent stays first so the golden 8-entry frame is still
    /// byte-identical when there is only one child.
    ///
    /// Two rules this function now obeys, both of which the previous version
    /// broke:
    ///
    /// 1. **Our own BSSIDs come from nl80211, not from the AL MAC.**  The old
    ///    derivation produced `9a:1e:99:3b:24:21` / `9a:1e:99:3b:24:22`, neither
    ///    of which exists on the air (the real backhaul BSSID is
    ///    `9a:1e:89:3b:24:22`), so half of our advertised BSSes were fiction.
    /// 2. **A peer's entry is only emitted if the peer actually reported it.**
    ///    The old loop padded every agent to exactly four BSSes and filled the
    ///    gaps with `local_bssids(peer_al)` plus *our own* SSID, which invented
    ///    `ca:98:38:bd:0e:52` for G1612 (it reports three BSSes) and gave it
    ///    our backhaul SSID.
    fn infra_entries(&self, agent: &str, al: &[u8; 6]) -> Vec<m::InfraBss> {
        // One BSS as an agent reported it, with everything 0x8013 needs.
        struct PeerBss { bssid: String, ssid: String, band: String, backhaul: bool, util: i64 }

        let mut out: Vec<m::InfraBss> = Vec::new();
        let real = crate::nl80211::ap_bss_list();
        if real.is_empty() {
            // No nl80211 (no wifi on this box, or the dump was refused): fall
            // back to the AL-MAC derivation rather than emitting nothing.  Log
            // it once so the degradation is visible instead of silent.
            static WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                self.log("0x8013: nl80211 BSS dump is empty, falling back to AL-MAC-derived BSSIDs");
            }
            let cfg = lock_rd(&self.effective).clone();
            let mm = &cfg.main;
            let name5g = if mm.wifi_5g_ssid.is_empty() {
                format!("{}-5G", mm.wifi_24g_ssid)
            } else { mm.wifi_5g_ssid.clone() };
            let ssids: [Vec<u8>; 4] = [
                mm.wifi_24g_ssid.as_bytes().to_vec(),
                format!("{}-G", mm.wifi_24g_ssid).into_bytes(),
                name5g.into_bytes(),
                format!("{}-Mesh", mm.wifi_24g_ssid).into_bytes(),
            ];
            let own = m::local_bssids(al);
            for i in 0..4 {
                let five = i >= 2;
                out.push(m::InfraBss {
                    bssid: own[i], ssid: ssids[i].clone(),
                    flags: if five { [0x30, 0x03] } else { [0x03, 0x03] },
                    local: true, util: 0,
                    link_base: m::operating_class(five),
                });
            }
        } else {
            for b in &real {
                let five = b.is_5g();
                out.push(m::InfraBss {
                    bssid: b.mac,
                    ssid: b.ssid.as_bytes().to_vec(),
                    // Flag pairs are preserved exactly as the golden frame had
                    // them (2.4 GHz fronthaul 03 03, 5 GHz 30 03).  Their
                    // semantics are still unverified -- see the factory
                    // comparison checklist, items E1/E2.
                    flags: if five { [0x30, 0x03] } else { [0x03, 0x03] },
                    local: true,
                    // We do not sample our own channel utilisation; 0 is the
                    // value the golden frame used.
                    util: 0,
                    // The old code hard-coded 0x0d for all four local slots,
                    // so both 5 GHz BSSes advertised a 2.4 GHz operating class.
                    link_base: m::operating_class(five),
                });
            }
        }

        // Snapshot once; never hold the state lock while building frames.
        let agents: Vec<(String, Vec<PeerBss>)> = {
            let st = lock_rd(&self.state);
            let mut list: Vec<(String, Vec<PeerBss>)> = st.agents.iter()
                .filter(|a| a.online)
                .map(|a| (a.mac.clone(), a.bss.iter().map(|b| PeerBss {
                    bssid: b.bssid.clone(),
                    ssid: b.ssid.clone(),
                    band: b.band.clone(),
                    backhaul: b.backhaul,
                    util: b.util,
                }).collect::<Vec<_>>()))
                .collect();
            // The target must come first: it is the only child guaranteed to
            // accept its own BSS, and this preserves the factory ordering.
            if let Some(pos) = list.iter().position(|a| a.0 == agent) {
                let target = list.remove(pos);
                list.insert(0, target);
            }
            list
        };

        let mut extras: Vec<m::InfraBss> = Vec::new();
        for (idx, (_mac, learned)) in agents.into_iter().enumerate() {
            let mut group: Vec<m::InfraBss> = Vec::new();
            let mut group_bh: Vec<bool> = Vec::new();
            for p in learned {
                // No padding, no substitution: an entry that the agent did not
                // report is not emitted, and an entry whose BSSID or SSID we
                // cannot use is dropped rather than filled with our own data.
                let Some(bssid) = parse_mac(&p.bssid) else { continue };
                if p.ssid.is_empty() { continue; }
                // One BSS can be reported by two agents (e.g. a shared mesh
                // BSSID); duplicating it only wastes the one-byte TLV budget.
                if out.iter().any(|e: &m::InfraBss| e.bssid == bssid)
                    || extras.iter().any(|e: &m::InfraBss| e.bssid == bssid)
                    || group.iter().any(|e: &m::InfraBss| e.bssid == bssid) { continue; }
                let five = p.band == "5g";
                group.push(m::InfraBss {
                    bssid,
                    ssid: p.ssid.into_bytes(),
                    flags: if five { [0x0b, 0x03] } else { [0x30, 0x03] },
                    local: false,
                    // Real channel utilisation from the agent's last 0x800c.
                    // The old constants were 0x02 / 0x82 -- and 0x82 is 130,
                    // which is outside the 0..=100 range the field allows.
                    util: if (0..=100).contains(&p.util) { p.util as u8 } else { 0 },
                    link_base: m::operating_class(five),
                });
                group_bh.push(p.backhaul);
            }
            if idx == 0 {
                // Addressed agent: keep factory slot order (golden frame 49).
                out.extend(group);
            } else {
                // Other agents: put a fronthaul BSS first so every device is
                // represented even when the one-byte vendor TLV truncates the
                // tail.  ZTE builds its 802.11k list from the first TLV only.
                // The old code looked for *our* 5 GHz SSID in the peer's list,
                // which never matches a differently-named mesh.
                let rep = group_bh.iter().position(|bh| !*bh)
                    .or_else(|| if group.is_empty() { None } else { Some(0) });
                if let Some(p) = rep { out.push(group.remove(p)); }
                extras.extend(group);
            }
        }
        out.extend(extras);
        out
    }

    /// Forget everything we believe was already delivered to a child.
    ///
    /// WSC onboarding resets the child's radio to the factory profile, so the
    /// cached "channel/power/policy already sent" bookkeeping becomes a lie the
    /// moment a new M2 goes out.  Dropping it makes reconcile() re-push the
    /// configured values instead of silently keeping the factory ones.
    fn invalidate_pushes(&self, mac: &str) {
        let pfx = format!("{mac}:");
        let mut c = lock_m(&self.ctrl);
        // A fresh M2 resets the child's radio, so stale push-cache entries
        // must go: keeping the power-only ones left `attempts>=1` forever and
        // the desired tx_power was never re-applied after re-onboarding
        // (in contradiction with the handle_m1 note).  Defer the replacement
        // power frame briefly instead of suppressing it indefinitely.
        c.radio_push.retain(|k, _| !k.starts_with(&pfx));
        c.radio_defer.insert(mac.to_string(), now_secs() + 20);
        c.policy_epoch.retain(|k, _| !k.starts_with(&pfx));
        c.mlo_push.remove(mac);
        // Fresh M2 just arrived: the vendor-phase Renew retry must not fire
        // again in the same breath, otherwise the child re-onboards twice.
        c.last_renew.insert(mac.to_string(), now_secs());
    }

    /// FDB is re-read every housekeeping tick, so a change in the wired MAC
    /// set is an immediate link event.  Without this, a node that loses its
    /// cable waits the full 60/90 s online timeout before the topology reacts.
    /// A node with a live 4addr port or a TLV-0x07 wireless edge is left
    /// alone: it is genuinely reachable over the wireless backhaul.
    pub fn link_transitions(&self) {
        if self.observe || self.is_agent() || self.is_slave() { return; }
        let bridge = lock_rd(&self.effective).main.scan_bridge();
        let wired = hosts::wired_macs(&bridge);
        let (gone, came) = {
            let mut c = lock_m(&self.ctrl);
            match c.last_wired.replace(wired.clone()) {
                None => return, // first sample: establish the baseline
                Some(prev) => (
                    prev.difference(&wired).cloned().collect::<Vec<_>>(),
                    wired.difference(&prev).cloned().collect::<Vec<_>>(),
                ),
            }
        };
        if gone.is_empty() && came.is_empty() { return; }
        let now = now_secs();
        let mut shortened = 0;
        {
            let mut st = lock_wr(&self.state);
            for mac in &gone {
                let wireless = st.node_ports.get(mac)
                    .map(|p| p.contains('.')).unwrap_or(false)
                    || st.wireless_backhaul_edges.contains_key(mac);
                if wireless { continue; }
                if let Some(a) = st.agents.iter_mut()
                    .find(|a| a.mac.eq_ignore_ascii_case(mac) && a.online) {
                    // Collapse the offline grace period to 12 s for a node
                    // whose wired uplink demonstrably disappeared.
                    a.last_seen = now - Engine::online_timeout(a) + 12;
                    shortened += 1;
                }
            }
        }
        self.log(format!(
            "link event: {} wired lost, {} gained, {} offline grace shortened",
            gone.len(), came.len(), shortened));
        if shortened > 0 { self.persist_state(); }
    }

    pub fn reconcile(&self) {
        if self.observe || self.is_passive() { return; }
        let now = now_secs();
        let cfg = lock_rd(&self.effective).clone();
        let al = self.al_mac();
        // "All SSIDs" bans are expanded into one unicast 0x8016 per real BSSID.
        // apply() does this too, but at controller startup the agents have not
        // reported their BSS list yet, so it can legitimately send nothing.
        // Re-push here (idempotent) once BSSIDs are known, whenever the BSS
        // list or the rule set changes, and once a minute as a safety net.
        let (agent_macs, snapshot) = {
            let st = lock_rd(&self.state);
            let a = st.agents.iter().filter(|x| x.online)
                .map(|x| x.mac.clone()).collect::<Vec<_>>();
            let b = st.agents.iter().filter(|x| x.online)
                .map(|x| (x.mac.clone(), x.bss.iter()
                    .filter_map(|y| parse_mac(&y.bssid)).collect::<Vec<_>>()))
                .collect::<Vec<_>>();
            (a, b)
        };
        let agents: Vec<(String, [u8; 6])> = agent_macs.iter()
            .filter_map(|m| self.dst_for(m).map(|d| (m.clone(), d))).collect();
        let rule_sig = cfg.client.iter()
            .filter(|c| c.action == "ban" && c.all_bss && parse_mac(&c.mac).is_some())
            .map(|c| format!("{}:{}", c.mac.to_ascii_lowercase(), c.minutes))
            .collect::<Vec<_>>().join(",");
        let bss_sig = snapshot.iter()
            .map(|(m, v)| format!("{}={}", m,
                v.iter().map(|b| mac_text(b)).collect::<Vec<_>>().join(";")))
            .collect::<Vec<_>>().join(",");
        let all_bss_sig = format!("{}|{}", rule_sig, bss_sig);
        let (last_push, prev_sig) = {
            let c = lock_m(&self.ctrl);
            (c.all_bss_last_push, c.all_bss_sig.clone())
        };
        if !rule_sig.is_empty()
            && (last_push == 0 || all_bss_sig != prev_sig || now - last_push >= 60)
        {
            let backhaul_bssids = self.backhaul_bssids(&cfg);
            let mut pushed = 0usize;
            for c in cfg.client.iter().filter(|c| c.action == "ban" && c.all_bss) {
                let Some(client) = parse_mac(&c.mac) else { continue };
                let secs = ban_seconds(c.minutes);
                for (am, dst) in &agents {
                    let Some((_, bssids)) = snapshot.iter()
                        .find(|(m, _)| m.eq_ignore_ascii_case(am)) else { continue };
                    for bssid in bssids {
                        if backhaul_bssids.iter().any(|x| x == &mac_text(bssid).to_ascii_lowercase()) { continue; }
                        let f = m::assoc_control_request(dst, &al, self.next_mid(),
                            &client, bssid, false, secs);
                        if self.send_frame(&f).is_ok() { pushed += 1; }
                    }
                }
            }
            {
                let mut c = lock_m(&self.ctrl);
                c.all_bss_last_push = now;
                c.all_bss_sig = all_bss_sig;
            }
            if pushed > 0 {
                self.log(format!("all-bss ban re-push: {} BSS frame(s)", pushed));
            }
        }
        // The factory's OperatingChannelReportReceive hook ACKs 0x8008 and
        // then, on a short timer, emits Combined Infrastructure Metrics.  This
        // is the gate into the ZTE private configuration phase (golden frames
        // 85 -> 109 -> 111); without it the child stays in WSC forever.
        let mut combined: Vec<(String, [u8; 6])> = Vec::new();
        {
            let mut c = lock_m(&self.ctrl);
            let due: Vec<String> = c.combined_due.iter()
                .filter(|(_, t)| now >= **t).map(|(m, _)| m.clone()).collect();
            for mac in due {
                c.combined_due.remove(&mac);
                let last = c.combined_last.get(&mac).copied().unwrap_or(0);
                if now - last < 5 { continue; }  // timer coalescing
                c.combined_last.insert(mac.clone(), now);
                combined.push((mac, [0u8; 6])); // dst resolved after the lock
            }
        }
        // A child that boots with an already-valid profile never sends an
        // Operating Channel Report, so the factory's 0x8013 trigger never
        // fires and its 802.11k neighbour table stays empty (observed on .215
        // after a plain multiapd restart).  Refresh the table periodically as
        // well; 0x8013 is only a neighbour/metrics update and is safe to repeat.
        let refresh: Vec<String> = {
            let st = lock_rd(&self.state);
            // `joined` is deliberately not required: a child that boots with
            // an existing profile never re-runs WSC, so it never flips the
            // joined flag even though its neighbor table needs refreshing.
            st.agents.iter().filter(|a| a.online).map(|a| a.mac.clone()).collect()
        };
        {
            let mut c = lock_m(&self.ctrl);
            for mac in refresh {
                let last = c.combined_last.get(&mac).copied().unwrap_or(0);
                // 0x8013 carries the whole neighbour/BSS table, so refreshing
                // it every 120 s grows linearly with the mesh size.  Five
                // minutes keeps 802.11k tables fresh without flooding the
                // control plane; the event-driven `combined_due` path above
                // (the gate into the ZTE private phase) is unchanged.
                if now - last < 300 { continue; }
                c.combined_last.insert(mac.clone(), now);
                combined.push((mac, [0u8; 6]));
            }
        }
        // Resolve every destination now that no lock is held: a node must be
        // addressed on the MAC it currently answers on, not on its identity.
        let combined: Vec<(String, [u8; 6])> = combined.into_iter()
            .filter_map(|(mac, _)| self.dst_for(&mac).map(|d| (mac, d))).collect();
        for (mac, dst) in combined {
            let entries = self.infra_entries(&mac, &al);
            let f = m::combined_infrastructure_metrics(&dst, &al, self.next_mid(), &entries);
            match self.send_frame(&f) {
                Ok(_) => {
                    lock_wr(&self.state).combined_metrics_sent += 1;
                    self.log(format!("Combined Infrastructure Metrics -> {mac} ({} BSS entries)", entries.len()));
                }
                Err(e) => self.log(format!("WARN combined metrics: {e}")),
            }
        }
        let agents: Vec<(String, [u8; 6], i64)> = {
            let st = lock_rd(&self.state);
            st.agents.iter()
                // A child that just re-ran WSC (fresh M2) throws away channel
                // selection for 15 s, so the gate follows the newest of the
                // online and joined timestamps.
                // `joined` is deliberately NOT required: a slave that booted
                // already configured never asks for an M2, and gating the
                // policy push on it left exactly those children with the
                // factory policy -- i.e. the mesh-compatibility flag we send in
                // 0x8003 never reached them.
                .filter(|a| a.online && now - a.online_since.max(a.joined_at) >= 15)
                .map(|a| (a.mac.clone(), a.online_since.max(a.joined_at)))
                .collect::<Vec<_>>()
        }
        .into_iter()
        // Address the node on the MAC it currently answers on.  Sending Channel
        // Selection / Policy Config to its identity MAC after a backhaul switch
        // is silently dropped by the node — it looks alive but never reacts.
        .filter_map(|(m, epoch)| self.dst_for(&m).map(|d| (m, d, epoch)))
        .collect();
        // Both-band AP Autoconfiguration Renew.  FEATURE_MAP section 9 records
        // "both bands Renew (M2 x2, 3 fragments each) -> 12 vendor query
        // pairs": this is what advances a child into the private vendor
        // configuration phase.  Renews sent while the child is still joining
        // are discarded, so retry up to 4 times after the 15 s grace period.
        {
            // A Renew is what makes a child start WSC at all, so this list must
            // NOT require `joined`: a slave that came up already configured —
            // or one that missed the controller restart — never sends M1 on its
            // own, and gating on `joined` would deadlock it out of onboarding
            // forever.  Only `online` (plus the 15 s settle window) and "has not
            // reached the private vendor phase yet" are required, per agent.
            let pending: Vec<String> = {
                let st = lock_rd(&self.state);
                st.agents.iter()
                    .filter(|a| a.online && now - a.online_since >= 15)
                    // Done means we answered its M1 *and* it reached the
                    // private phase.  A vendor query on its own proves nothing:
                    // a ZTE slave that booted already configured sends them
                    // without ever asking for an M2, and treating that as done
                    // leaves it onboarded to nobody.
                    .filter(|a| !(a.joined && a.vendor > 0))
                    .map(|a| a.mac.clone())
                    .collect()
            };
            // One unicast Renew per pending child.  Multicast would be cheaper,
            // but every child that is already onboarded answers it by re-running
            // WSC and dropping back to factory channel/power, so a Renew meant
            // for one straggler must not be heard by the finished ones.
            let mut charged: Vec<String> = Vec::new();
            for m in &pending {
                let ready = {
                    let c = lock_m(&self.ctrl);
                    c.renew_attempts.get(m).copied().unwrap_or(0) < 4
                        && now - c.last_renew.get(m).copied().unwrap_or(0) >= 20
                };
                if !ready {
                    continue;
                }
                let Some(dst) = self.dst_for(m) else { continue };
                for band in [0u8, 1u8] {
                    let f = m::autoconfig_renew_to(&dst, &al, self.next_mid(), band);
                    match self.send_frame(&f) {
                        Ok(_) => { lock_wr(&self.state).renew_sent += 1; }
                        Err(e) => self.log(format!("WARN autoconfig renew: {e}")),
                    }
                }
                charged.push(m.clone());
            }
            if !charged.is_empty() {
                let mut c = lock_m(&self.ctrl);
                for m in &charged {
                    *c.renew_attempts.entry(m.clone()).or_insert(0) += 1;
                    c.last_renew.insert(m.clone(), now);
                }
                drop(c);
                self.log(format!(
                    "two-band AP Autoconfiguration Renew (unicast) -> {}",
                    charged.join(", ")
                ));
            }
        }
        let desired = [
            (cfg.main.wifi_24g_channel, cfg.main.wifi_24g_tx_power),
            (cfg.main.wifi_5g_channel, cfg.main.wifi_5g_tx_power),
        ];
        // Channel each child currently runs on, per radio, as learned from its
        // Operating Channel Report (0x8f).  Needed to re-arm automatic channel
        // selection: a ZTE child only sets `AutoChannelEnabled` back to 1 when
        // it is first told the channel it is already on and then told 0.
        let current: HashMap<String, [i64; 2]> = {
            let st = lock_rd(&self.state);
            st.agents.iter().map(|a| {
                let mut out = [0i64; 2];
                for b in &a.bss {
                    let Ok(c) = b.channel.parse::<i64>() else { continue };
                    if c <= 0 { continue; }
                    match b.band.as_str() {
                        "24g" => out[0] = c,
                        "5g" => out[1] = c,
                        _ => {}
                    }
                }
                (a.mac.to_ascii_lowercase(), out)
            }).collect()
        };
        for (mac, dst, epoch) in agents {
            let mut to_send: Vec<(usize, i64, i64)> = Vec::new();
            let mut send_policy = false;
            {
                let mut c = lock_m(&self.ctrl);
                let power_deferred = c.radio_defer.get(&mac).copied().unwrap_or(0) > now;
                for (idx, (ch, pw)) in desired.iter().enumerate() {
                    let key = format!("{mac}:{idx}");
                    let p = c.radio_push.entry(key).or_default();
                    if p.channel != *ch || p.power != *pw {
                        p.channel = *ch;
                        p.power = *pw;
                        p.acked = false;
                        p.attempts = 0;
                        p.last_sent = 0;
                        p.auto_primed = false;
                        p.sent_channel = -1;
                    }
                    if p.acked || p.attempts >= 4 || now - p.last_sent < 3 { continue; }
                    // Wait out the post-M2 radio reset window before a frame
                    // that does not move the channel; a channel move is never
                    // deferred.  "auto" (0) counts as a reconfiguration, not a
                    // move, so it waits out the window too.
                    if power_deferred && *ch <= 0 { continue; }
                    // ZTE children never answer Channel Selection, so `acked`
                    // stays false and every retry re-applies channel + power.
                    // Applying power restarts the radio, which drops the
                    // child's own backhaul link and therefore the control
                    // plane — a 4-round retry becomes a 25 s
                    // disconnect/reconnect loop that eats 50-70% of the pings.
                    // When nothing needs to change (channel -1 = "leave the
                    // child's channel alone"), one frame is enough; retries
                    // are reserved for an actual channel change, where the
                    // child has to come back on a new frequency and a lost
                    // frame would strand it.  "auto" needs two frames
                    // (current channel, then 0), so it keeps its budget.
                    if *ch < 0 && p.attempts >= 1 { continue; }
                    let mut wire_ch = *ch;
                    if *ch == 0 && !p.auto_primed {
                        // Priming frame for "auto": tell the child the channel
                        // it is already on.  Without it the child keeps its
                        // fixed channel and never re-arms AutoChannelEnabled.
                        let cur = current.get(&mac.to_ascii_lowercase())
                            .map(|v| v[idx]).unwrap_or(0);
                        if cur > 0 { wire_ch = cur; }
                        p.auto_primed = true;
                    }
                    p.attempts += 1;
                    p.last_sent = now;
                    p.sent_channel = wire_ch;
                    to_send.push((idx, wire_ch, *pw));
                }
                let pk = format!("{mac}:policy");
                if c.policy_epoch.get(&pk).copied().unwrap_or(0) != epoch {
                    c.policy_epoch.insert(pk, epoch);
                    send_policy = true;
                }
            }
            for (idx, ch, pw) in to_send {
                if ch >= 0 || pw >= 0 {
                    let f = m::channel_select_request(&dst, &al, self.next_mid(), idx, ch, pw);
                    match self.send_frame(&f) {
                        Ok(_) => {
                            lock_wr(&self.state).unacked_control_frames += 1;
                            self.log(format!(
                                "Channel Selection (best-effort, no ACK) -> {mac} radio={idx} channel={ch} power={pw}"));
                        },
                        Err(e) => self.log(format!("WARN channel selection: {e}")),
                    }
                }
            }
            if send_policy {
                // Band steering only makes sense while MLO is enabled (factory
                // logic: MLO on → both bands aggregated and steering allowed).
                let band_steer_effective = cfg.main.band_steer && cfg.main.mlo_enable;
                let p = m::policy_config_request(&dst, &al, self.next_mid(),
                    cfg.main.roam_rssi_24g, cfg.main.roam_rssi_5g,
                    band_steer_effective, cfg.main.roam_force,
                    cfg.main.mesh_compatible);
                if let Err(e) = self.send_frame(&p) {
                    self.log(format!("WARN policy config: {e}"));
                } else {
                    lock_wr(&self.state).unacked_control_frames += 1;
                    self.log(format!("Policy Config Request (best-effort, no ACK) -> {mac}"));
                }
            }
            // 0200fe / cspd.wlan_manage.wlan_mgr publishes MLOEnable to every
            // child that comes online.  The ZTE firmware discards it before
            // the 15 s grace period (same rule as channel/power), so only
            // joined agents from the filtered list above reach this point.
            // Up to 4 attempts, 10 s apart, a fresh set per online epoch.
            // When MLO is disabled we still publish the `false` value once so
            // a child cannot keep a stale factory `true`, but the 4 retries
            // were pure control-plane noise (observed: 4 frames per epoch).
            let send_mlo = {
                let mut c = lock_m(&self.ctrl);
                let e = c.mlo_push.entry(mac.clone()).or_insert((epoch, 0, 0));
                if e.0 != epoch { *e = (epoch, 0, 0); }
                let max = if cfg.main.mlo_enable { 4 } else { 1 };
                if e.1 >= max || now - e.2 < 10 { false }
                else { e.1 += 1; e.2 = now; true }
            };
            if send_mlo {
                let t = m::mlo_tunnel(&dst, &al, self.next_mid(), cfg.main.mlo_enable);
                match self.send_frame(&t) {
                    Ok(_) => {
                        lock_wr(&self.state).mlo_tunnels_sent += 1;
                        self.log(format!("MLO tunnel 0200fe -> {mac} mlo_enable={}", cfg.main.mlo_enable));
                    }
                    Err(e) => self.log(format!("WARN MLO tunnel: {e}")),
                }
            }
        }
    }

    /// Recompute the effective profile from Wi-Fi schedules and guest timers.
    pub fn recompute_effective(&self) -> bool {
        let base = lock_rd(&self.cfg).clone();
        let mut eff = base.clone();
        let now = now_secs();
        let (wd, hour, min) = local_parts(now);
        let mut off_all = false;
        let mut off_guest = false;
        for t in &base.timer {
            let days: Vec<&str> = t.days.split_whitespace().collect();
            let today = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][wd];
            if !days.is_empty() && !days.contains(&today) { continue; }
            let mins = hour * 60 + min;
            let parse = |s: &str| -> i64 {
                let mut it = s.split(':');
                it.next().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0) * 60
                    + it.next().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0)
            };
            let (s, e) = (parse(&t.start), parse(&t.end));
            let inside = if s <= e { mins >= s && mins < e } else { mins >= s || mins < e };
            if inside { if t.scope == "guest" { off_guest = true; } else { off_all = true; } }
        }
        if off_all { eff.main.wifi_24g_enabled = false; eff.main.wifi_5g_enabled = false; }
        if off_guest || off_all {
            for b in eff.bss.iter_mut() { if off_all || b.slot == 1 { b.enabled = false; } }
        }
        let h = hash_str(&json::stringify(&eff.to_json()));
        let changed = lock_m(&self.ctrl).last_config_hash != h;
        *lock_wr(&self.effective) = eff;
        {
            let mut st = lock_wr(&self.state);
            st.sched = SchedState { rules: base.timer.len(), off_all, off_guest };
        }
        changed
    }

    pub fn reload_config_file(&self) -> Result<bool, String> {
        let text = std::fs::read_to_string(&self.config_path)
            .map_err(|e| format!("cannot read {}: {e}", self.config_path.display()))?;
        let cfg = Config::from_uci(&UciDoc::parse(&text));
        let h = hash_str(&json::stringify(&cfg.to_json()));
        if hash_str(&json::stringify(&lock_rd(&self.cfg).to_json())) == h { return Ok(false); }
        cfg.validate().map_err(|e| format!("invalid configuration: {e}"))?;
        *lock_wr(&self.cfg) = cfg;
        self.log("configuration reloaded");
        Ok(true)
    }

    /// Persist a config change.  This is reachable from the 1905 receive path
    /// (a controller's 0x0004 reply), so it must be defensive:
    ///  * merge into the on-disk document instead of rebuilding it, keeping
    ///    sections/options we do not own (UCI staging/rollback is bypassed by
    ///    the atomic replace, so preserving them here is the only safeguard);
    ///  * validate the exact bytes before installing and after the rename;
    ///  * keep a `.bak` copy and restore it if the installed file is invalid.
    pub fn write_config(&self, cfg: Config) -> Result<(), String> {
        cfg.validate()?;
        let existing_text = std::fs::read_to_string(&self.config_path).unwrap_or_default();
        let existing = UciDoc::parse(&existing_text);
        let text = UciDoc::preserving_unknown(&existing, &cfg.to_uci()).render();
        // Dry-run on the exact bytes that will be installed.
        Config::from_uci(&UciDoc::parse(&text)).validate()
            .map_err(|e| format!("refusing to write invalid config: {e}"))?;
        let bak = self.config_path.with_extension("bak");
        if !existing_text.is_empty() {
            std::fs::write(&bak, existing_text.as_bytes())
                .map_err(|e| format!("config backup failed: {e}"))?;
        }
        let tmp = self.config_path.with_extension("tmp");
        std::fs::write(&tmp, text.as_bytes()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.config_path).map_err(|e| e.to_string())?;
        // Post-install verification: a bad file must never become the source
        // of truth for the next housekeeping pass.
        let installed = std::fs::read_to_string(&self.config_path).unwrap_or_default();
        if Config::from_uci(&UciDoc::parse(&installed)).validate().is_err() {
            if !existing_text.is_empty() {
                let _ = std::fs::write(&self.config_path, existing_text.as_bytes());
            }
            return Err("installed config failed verification; restored backup".into());
        }
        *lock_wr(&self.cfg) = cfg;
        self.log(format!("configuration saved (backup {})", bak.display()));
        Ok(())
    }

    pub fn persist_state(&self) {
        let _ = std::fs::create_dir_all(&self.run_dir);
        let st = lock_rd(&self.state).clone();
        let text = json::stringify_pretty(&st.to_json());
        let tmp = self.run_dir.join("state.json.tmp");
        if std::fs::write(&tmp, text.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, self.run_dir.join("state.json"));
        }
        let _ = std::fs::write(
            self.run_dir.join("wlan-sync.status"),
            format!("epoch={}\nresult={}\nbands=2.4G+5G\nmessage={}\n",
                    now_secs(), if st.config_error.is_empty() { "ok" } else { "error" }, st.last_apply),
        );
    }

    pub fn status_wrapper(&self) -> Value {
        let s = lock_rd(&self.state).clone();
        let cfg = lock_rd(&self.cfg).clone();
        let ep = std::fs::metadata(self.run_dir.join("state.json"))
            .and_then(|m| m.modified()).ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64).unwrap_or(0);
        crate::obj! {
            "installed" => true,
            "running" => s.running,
            "attached" => s.attached,
            "observe" => self.observe,
            "backend" => "AF_PACKET ethertype 0x893a (native Rust, no vendor daemon)",
            "role" => cfg.main.mesh_role.clone(),
            "local" => cfg.main.apply_local,
            "sync" => crate::obj! {
                "epoch" => s.epoch, "result" => if s.config_error.is_empty() { "ok" } else { "error" },
                "bands" => "2.4G+5G", "message" => s.last_apply
            },
            "age" => now_secs() - ep,
            "state" => s.to_json()
        }
    }

    /// Immediately ban/kick/allow one station, without writing UCI.  Backs the
    /// LuCI "封禁"/"踢出" buttons on the per-station rows: a click should take
    /// effect at once, not require a separate "save & apply".  Resolves the
    /// station's real agent + BSSID from live state (see the apply() client
    /// block) and unicasts the CMDU there.  "allow" sends a 0x8016 with the
    /// permit flag and ban_time=0, which clears a previously applied ban on
    /// every agent BSS (used to unban a station removed from the ban list).
    pub fn client_action_now(&self, mac: &str, action: &str) -> (i32, String) {
        if self.observe || self.is_passive() {
            return (-2, "controller is passive (observe/slave)".into());
        }
        let Some(client) = parse_mac(mac) else {
            return (-3, "bad station MAC".into());
        };
        if action != "kick" && action != "ban" && action != "allow" {
            return (-3, "action must be kick, ban or allow".into());
        }
        let cfg = lock_rd(&self.effective).clone();
        let al = self.al_mac();
        let agent_macs: Vec<String> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online).map(|a| a.mac.clone()).collect()
        };
        let agents: Vec<(String, [u8; 6])> = agent_macs.iter()
            .filter_map(|m| self.dst_for(m).map(|d| (m.clone(), d))).collect();
        if agents.is_empty() { return (-4, "no agent online".into()); }

        // Snapshot state, then release every guard before send_frame() (which
        // takes the state write lock) -- holding a read guard across it deadlocks
        // the HTTP status readers.
        let snapshot: Vec<(String, Vec<(String, i64)>)> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online)
                .map(|a| (a.mac.clone(), a.bss.iter().map(|b| (b.bssid.clone(), b.stations)).collect()))
                .collect()
        };
        // BSSID -> (operating class, channel); see the batch path above.
        let bss_radio: HashMap<String, (u8, u8)> = {
            let st = lock_rd(&self.state);
            st.agents.iter().filter(|a| a.online)
                .flat_map(|a| a.bss.iter())
                .map(|b| (b.bssid.to_ascii_lowercase(),
                          (steer_opclass(&b.band), steer_channel(&b.channel))))
                .collect()
        };
        let parent = {
            let st = lock_rd(&self.state);
            st.hosts.iter().find(|h| h.mac.eq_ignore_ascii_case(mac) && !h.parent.is_empty())
                .map(|h| h.parent.clone())
        };
        let ckey = mac.to_ascii_lowercase();
        let mut target: Option<(String, [u8; 6])> = None;
        if let Some(pm) = parent {
            if let Some((am, bss)) = snapshot.iter().find(|(m, _)| m.eq_ignore_ascii_case(&pm)) {
                let bssid = bss.iter().find(|(_, n)| *n > 0)
                    .and_then(|(b, _)| parse_mac(b))
                    .or_else(|| bss.iter().find(|(b, _)| !b.contains("82:2d") && !b.contains("f2:1b") && !b.contains("22:20"))
                        .and_then(|(b, _)| parse_mac(b)));
                if let Some(b) = bssid { target = Some((am.clone(), b)); }
            }
        }
        let targets_for = |agent_mac: &str, bssid: [u8; 6]| -> Vec<([u8; 6], u8, u8)> {
            let mut out = Vec::new();
            for (am, bss) in snapshot.iter().filter(|(m, _)| m.as_str() != agent_mac) {
                for (b, _) in bss {
                    if let Some(m) = parse_mac(b) {
                        if m != bssid && !out.iter().any(|t: &([u8; 6], u8, u8)| t.0 == m) {
                            let (oc, ch) = bss_radio.get(&b.to_ascii_lowercase())
                                .copied().unwrap_or((0, 0));
                            out.push((m, oc, ch));
                        }
                    }
                }
            }
            out.truncate(16);
            out
        };
        let mut frames: Vec<m::Frame> = Vec::new();
        if let Some((agent_mac, bssid)) = target {
            self.log(format!("client-now {} {} -> agent {} bss {}", ckey, action, agent_mac, mac_text(&bssid)));
            if let Some((_, dst)) = agents.iter().find(|(m, _)| m.eq_ignore_ascii_case(&agent_mac)) {
                frames.push(if action == "kick" {
                    m::client_steering_request(dst, &al, self.next_mid(), &client, &bssid, &targets_for(&agent_mac, bssid))
                } else if action == "allow" {
                    m::assoc_control_request(dst, &al, self.next_mid(), &client, &bssid, true, 0)
                } else {
                    let secs = ban_seconds(cfg.main.ban_minutes);
                    m::assoc_control_request(dst, &al, self.next_mid(), &client, &bssid, false, secs)
                });
            }
        } else {
            // Station not in the bridge table yet: broadcast to all agents.
            for (agent_mac, dst) in &agents {
                frames.push(if action == "kick" {
                    m::client_steering_request(dst, &al, self.next_mid(), &client, &[0xff; 6], &targets_for(agent_mac, [0xff; 6]))
                } else if action == "allow" {
                    m::assoc_control_request(dst, &al, self.next_mid(), &client, &[0xff; 6], true, 0)
                } else {
                    let secs = ban_seconds(cfg.main.ban_minutes);
                    m::assoc_control_request(dst, &al, self.next_mid(), &client, &[0xff; 6], false, secs)
                });
            }
        }
        let mut sent = 0;
        for f in &frames { if self.send_frame(f).is_ok() { sent += 1; } }
        if sent == 0 { return (-5, "failed to send on the 1905 socket".into()); }
        (0, format!("{} sent to {} agent(s)", action, sent))
    }

    pub fn restart_controller(&self) -> (i32, String) {
        if self.is_passive() {
            let role = lock_rd(&self.effective).main.mesh_role.clone();
            return (-4, format!("{role} role: this box is not the controller, nothing to restart"));
        }
        // A native controller restart = re-announce and re-apply (no daemon to kill).
        // LuCI's save flow is `uci save/apply` followed by this RPC.  Reload the
        // config file synchronously first: the 2s housekeeping poll may not have
        // picked up the just-written client/ACL changes yet, and apply() reads
        // the in-memory `cfg`/`effective`.  Without this a "kick" clicked in LuCI
        // could be applied against stale state and silently do nothing.
        let reloaded = self.reload_config_file().unwrap_or(false);
        let _ = self.recompute_effective();
        if reloaded { self.mark_clients(); }
        self.announce();
        match self.apply("restart") {
            Ok(_) => (0, "controller re-announced and configuration re-applied".into()),
            Err(e) => (-5, e),
        }
    }

    /// Reboot an agent the way the factory topology page does: a unicast
    /// VendorSpecific tunnel carrying inner TLV 0x20 (FEATURE_MAP section 17).
    /// Telnet `/sbin/reboot -f` is kept only as a fallback so the LuCI button
    /// still works while the vendor frame is being validated on real hardware.
    /// Reboot a child node purely over 1905: unicast VendorSpecific CMDU with
    /// ZTE inner TLV 0x20.  No telnet, no sendcmd, no vendor daemon.
    pub fn reboot_node(&self, mac: &str) -> (i32, String) {
        if self.is_passive() {
            let role = lock_rd(&self.effective).main.mesh_role.clone();
            return (-4, format!("{role} role: only a controller may reboot a node"));
        }
        let Some(node) = parse_mac(mac) else { return (-3, "bad MAC".into()) };
        // Outer destination follows the address the node currently answers on;
        // the inner TLV keeps naming the node by its identity MAC.
        let dst = match self.dst_for(mac) { Some(d) => d, None => return (-3, "bad MAC".into()) };
        let al = self.al_mac();
        let f = m::vendor_node_action(&dst, &al, self.next_mid(), &node, true, 1);
        match self.send_frame(&f) {
            Ok(_) => {
                self.log(format!("reboot: 1905 vendor tunnel (0x20) -> {mac}"));
                (0, "1905 vendor tunnel 0x20 sent".into())
            }
            Err(e) => {
                self.log(format!("reboot: 1905 tunnel failed: {e}"));
                (-1, format!("1905 tunnel failed: {e}"))
            }
        }
    }

    /// LED control: inner TLV 0x21 of the same factory node-action tunnel.
    pub fn light_node(&self, mac: &str, on: bool) -> (i32, String) {
        if self.is_passive() {
            let role = lock_rd(&self.effective).main.mesh_role.clone();
            return (-4, format!("{role} role: only a controller may toggle a node LED"));
        }
        let Some(node) = parse_mac(mac) else { return (-3, "bad MAC".into()) };
        let dst = match self.dst_for(mac) { Some(d) => d, None => return (-3, "bad MAC".into()) };
        let al = self.al_mac();
        let f = m::vendor_node_action(&dst, &al, self.next_mid(), &node, false,
                                      if on { 1 } else { 0 });
        match self.send_frame(&f) {
            Ok(_) => (0, format!("LED 1905 vendor tunnel 0x21 sent (on={on})")),
            Err(e) => (-5, e.to_string()),
        }
    }

    /// Forget a stale child from the controller's live state.  Only offline
    /// agents may be removed; the node is discovered again if it comes back.
    /// The remembered bridge port is dropped too, otherwise hosts.rs would
    /// immediately re-attach that port's stations to the removed node.
    pub fn forget_node(&self, mac: &str) -> (i32, String) {
        let key = mac.trim().to_ascii_lowercase();
        if parse_mac(&key).is_none() {
            return (-3, "bad MAC".into());
        }
        let mut st = lock_wr(&self.state);
        match st.agents.iter().find(|a| a.mac.eq_ignore_ascii_case(&key)) {
            None => return (-4, "node not found".into()),
            Some(a) if a.online => return (-6, "online node cannot be removed".into()),
            _ => {}
        }
        let hosts_before = st.hosts.len();
        st.agents.retain(|a| !a.mac.eq_ignore_ascii_case(&key));
        st.node_ports.retain(|m, _| !m.eq_ignore_ascii_case(&key));
        st.hosts.retain(|h| !h.parent.eq_ignore_ascii_case(&key));
        st.devices.retain(|d| !(d.node && d.mac.eq_ignore_ascii_case(&key)));
        let detached = hosts_before - st.hosts.len();
        let note = format!("offline node {key} removed from controller state ({detached} client row(s) detached)");
        drop(st);
        // A forgotten child must come back with a fresh onboarding budget;
        // otherwise its exhausted Renew counter survives in the ctrl maps.
        {
            let mut c = lock_m(&self.ctrl);
            let pfx = format!("{key}:");
            c.renew_attempts.remove(&key);
            c.last_renew.remove(&key);
            c.m2_gate.retain(|k, _| !k.starts_with(&pfx));
        }
        self.log(format!("forget node: {note}"));
        (0, note)
    }

    pub fn record_action(&self, action: &str, mac: &str, status: i32, note: &str) {
        let mut st = lock_wr(&self.state);
        st.actions.insert(0, ActionResult {
            action: action.into(), mac: mac.into(), status, note: note.into(),
        });
        st.actions.truncate(8);
    }

    pub fn mark_clients(&self) {
        let cfg = lock_rd(&self.cfg).clone();
        let now = now_secs();
        let mut st = lock_wr(&self.state);
        st.clients = cfg.client.iter().map(|c| ClientState {
            mac: c.mac.to_lowercase(), action: c.action.clone(),
            state: "pending".into(), last: now,
        }).collect();
    }

    /// Every interface MAC a ZTE node derives from its AL MAC.
    ///
    /// ZTE keeps bytes 1..5 of the AL MAC and rewrites the low nibble of
    /// byte 0, which sets the locally-administered bit.  Observed on G1612
    /// (AL `c8:98:28:bd:0e:50`): `ca:98:28:bd:0e:50` backhaul BSS,
    /// `c2:98:28:bd:0e:50` `apcli5g0` wireless-backhaul STA, plus the
    /// `..:bd:0e:51` family for the 5 GHz radio.
    ///
    /// Both the byte-0 variants and the byte-5 variants are generated.  The
    /// byte-5 offset is NOT always +0/+1: G1612 reuses its AL MAC as wlan0, so
    /// its two radios are `..:0e:50` / `..:0e:51` (AL+0, AL+1), but G100's
    /// wlan0 is `20:20:51:82:6b:f5` while its AL MAC is `..:6b:f4`, so its two
    /// radios are AL+1 and AL+2.  Covering +0..+2 keeps both devices' radios
    /// out of the host list; being generous here is safe -- these are all
    /// addresses of a mesh node's own interfaces, never a terminal -- while
    /// missing one means a phantom host in the UI.
    ///
    /// The secondary radios add a third axis that earlier versions missed:
    /// on the "AL low nibble + 2" byte-0 family the **high nibble of byte 3**
    /// also varies.  Full inventory read off two live devices:
    ///
    /// ```text
    /// G1612  AL c8:98:28:bd:0e:50 -> wlan1 ca:98:28:9d:0e:50   (b3 bd -> 9d)
    ///                               wlan2 ca:98:28:ad:0e:50   (b3 bd -> ad)
    ///                               wlan5 ca:98:28:9d:0e:51
    ///                               wlan6 ca:98:28:ad:0e:51
    /// G100   AL 20:20:51:82:6b:f4 -> wlan1 22:20:51:92:6b:f5   (b3 82 -> 92)
    ///                               wlan2 22:20:51:a2:6b:f5   (b3 82 -> a2)
    ///                               wlan3 22:20:51:b2:6b:f5   (b3 82 -> b2)
    /// ```
    ///
    /// So byte-3 high nibbles 9/a/b are generated for the byte-0 families that
    /// set the locally-administered bit to the "secondary radio" value -- both
    /// devices use `AL low nibble + 2` for that: G1612 `c8` -> `ca` (nib 0xa),
    /// G100 `20` -> `22` (nib 0x2).  The other byte-0 families keep the AL
    /// MAC's own byte 3.  Without this, enabling wlan1/2/3/5/6 would register
    /// each as a phantom terminal.
    pub fn derived_iface_macs(al: &str) -> Vec<String> {
        let Some(m) = parse_mac(al) else { return Vec::new() };
        let mut out = Vec::with_capacity(72);
        for last in [m[5], m[5].wrapping_add(1), m[5].wrapping_add(2)] {
            for nib in 0u8..16 {
                let mut d = m;
                d[0] = (m[0] & 0xf0) | nib;
                d[5] = last;
                out.push(mac_text(&d));
                // Secondary-radio variants: only the "+2" family carries them,
                // and only in the high nibble of byte 3.  The low nibble of
                // byte 3 is always the AL MAC's own.  The condition is written
                // as a wrap-around nibble add so a device whose AL low nibble
                // is 0xe or 0xf still gets its variants (0x0 / 0x1).
                let secondary = nib == (m[0] & 0x0f).wrapping_add(2) & 0x0f;
                if secondary {
                    for hi in [0x9u8, 0xa, 0xb] {
                        let mut d = d;
                        d[3] = (hi << 4) | (m[3] & 0x0f);
                        out.push(mac_text(&d));
                    }
                }
            }
        }
        out
    }

    /// Refresh "which station sits behind which node" from the LAN bridge table.
    /// Read-only, no extra traffic; the agents already bridge their stations in.
    pub fn scan_hosts(&self) {
        let iface = lock_rd(&self.effective).main.scan_bridge();
        // Complete mesh-infrastructure MAC set: local AP BSSIDs (nl80211 live
        // view, not only the cached rows), the scan bridge MAC and every
        // wiphy MAC.  These are mesh infrastructure, never terminals, so they
        // must not appear as phantom hosts even if the FDB briefly learns one
        // of them on a LAN port.
        let local_macs: Vec<String> = {
            let mut v = Vec::new();
            for b in crate::nl80211::ap_bss_list() {
                v.push(mac_text(&b.mac));
            }
            if let Ok(addr) = std::fs::read_to_string(format!("/sys/class/net/{iface}/address")) {
                let a = addr.trim().to_ascii_lowercase();
                if !a.is_empty() { v.push(a); }
            }
            if let Ok(dir) = std::fs::read_dir("/sys/class/ieee80211") {
                for phy in dir.flatten() {
                    if let Ok(addr) = std::fs::read_to_string(phy.path().join("macaddress")) {
                        let a = addr.trim().to_ascii_lowercase();
                        if !a.is_empty() { v.push(a); }
                    }
                }
            }
            v
        };
        let (nodes, exclude, known, mac_aliases) = {
            let st = lock_rd(&self.state);
            let mut nodes = Vec::new();
            let mut exclude = Vec::new();
            let mut mac_aliases: HashMap<String, String> = HashMap::new();
            exclude.extend(local_macs.iter().cloned());
            for m in [&st.al_mac, &st.controller_mac] {
                if !m.is_empty() { exclude.push(m.clone()); }
            }
            for a in &st.agents {
                nodes.push(a.mac.clone());
                exclude.push(a.mac.clone());
                // Every interface a ZTE node owns is derived from its AL MAC by
                // keeping bytes 1..5 and rewriting the low nibble of byte 0
                // (which also sets the locally-administered bit).  G1612's AL
                // MAC is `c8:98:28:bd:0e:50` and it owns `ca:98:28:bd:0e:50`
                // (backhaul BSS), `c8:98:28:bd:0e:51` (5 GHz fronthaul) and --
                // the one that matters here -- `c2:98:28:bd:0e:50`, its
                // `apcli5g0` wireless-backhaul STA.
                //
                // On a wireless backhaul that STA MAC shows up in the bridge
                // FDB and was listed as a phantom `wired` host with no IP and
                // no parent, i.e. a second "terminal" that does not exist.
                // Exclude the whole derived family, not just the AL MAC.
                //
                // The same family is also *evidence of where the node is*: on a
                // wireless backhaul the node's AL MAC may not be learned on the
                // radio port at all while its `apcli` STA is, and without this
                // map the node would look unlocated and its wired terminals
                // would fall back to the controller.
                for d in State::agent_family(a) {
                    mac_aliases.insert(d, a.mac.clone());
                }
                exclude.extend(State::agent_family(a));
                for b in &a.bss {
                    exclude.push(b.bssid.clone());
                    exclude.push(b.radio.clone());
                }
            }
            for b in &st.bss {
                exclude.push(b.bssid.clone());
                exclude.push(b.radio.clone());
            }
            (nodes, exclude, st.node_ports.clone(), mac_aliases)
        };
        let (mut list, ports) = hosts::scan(&iface, &nodes, &exclude, &known, &mac_aliases);
        let mut st = lock_wr(&self.state);
        // hosts::scan() already attributes a station to the node that owns its
        // bridge port, which is what puts a terminal cabled into a child node
        // under that child instead of under the controller.  Two cases remain
        // where the port is not enough:
        //
        //   * a shared trunk port (several agents behind one switch) has no
        //     unique owner, so those stations stay at the controller;
        //   * in a cascade the port only identifies the *first* hop, so a
        //     terminal on a grandchild is attributed to its parent.
        //
        // TLV 0x06 resolves both.  Each agent reports the terminals attached to
        // itself and nothing else — verified on a live cascade: a terminal
        // cabled into G100S-C was claimed by G100S-C alone, and G1612 behind it
        // reported only its own Wi-Fi station.  So "which agent claimed this
        // MAC" is authoritative and overrides the port-derived parent.
        //
        // The 0x84 associated-client list stays in use as the *link type*
        // source (STA -> BSSID proves the terminal is wireless); its
        // BSSID -> agent mapping is now only a fallback for a terminal that
        // some agent reported through 0x84 but not through 0x06.
        let now = now_secs();
        let mut bss_owner: HashMap<String, String> = HashMap::new();
        for a in &st.agents {
            for b in &a.bss {
                bss_owner.insert(b.bssid.to_ascii_lowercase(), a.mac.clone());
            }
        }
        // client MAC -> the single agent claiming it; `None` marks a MAC two
        // agents both claimed, which must not be guessed at.
        let mut claimed: HashMap<String, Option<String>> = HashMap::new();
        for (agent, clients) in st.agent_clients.iter() {
            for (mac, seen) in clients.iter() {
                if now - *seen > 300 { continue; }
                let key = mac.to_ascii_lowercase();
                match claimed.get(&key) {
                    Some(Some(prev)) if !prev.eq_ignore_ascii_case(agent) => {
                        claimed.insert(key, None);
                    }
                    Some(_) => {}
                    None => { claimed.insert(key, Some(agent.clone())); }
                }
            }
        }
        for h in list.iter_mut() {
            let key = h.mac.to_ascii_lowercase();
            if let Some(Some(agent)) = claimed.get(&key) {
                h.parent = agent.clone();
                continue;
            }
            if let Some((bssid, seen)) = st.assoc_stations.get(&key) {
                if now - *seen <= 300 {
                    if let Some(agent) = bss_owner.get(&bssid.to_ascii_lowercase()) {
                        h.parent = agent.clone();
                    }
                }
            }
        }
        // An idle terminal stops forwarding, so its bridge FDB entry ages out
        // and `hosts::scan()` stops returning it -- the terminal then vanished
        // from the UI even though the agent still reports it every 8-16 s in
        // its 0x06 client list.  The agent's own claim is the better liveness
        // signal (it stops the moment the terminal disassociates), so add a
        // row for every claimed MAC that no FDB entry covers any more.
        //
        // Only unambiguous claims are added: a MAC two agents both claim is
        // left out rather than pinned to a guessed owner.  0x84 evidence marks
        // the row wireless so the UI does not degrade it to "unknown".
        let present: HashSet<String> = list.iter()
            .map(|h| h.mac.to_ascii_lowercase()).collect();
        let mut extra: Vec<hosts::HostRow> = Vec::new();
        for (mac, owner) in claimed.iter() {
            let Some(agent) = owner else { continue };
            if present.contains(mac) { continue; }
            let wireless = st.assoc_stations.get(mac)
                .map(|(_, seen)| now - *seen <= 300).unwrap_or(false);
            if let Some(row) = hosts::claimed_row(mac, agent, wireless) {
                extra.push(row);
            }
        }
        if !extra.is_empty() {
            list.extend(extra);
            list.sort_by(|a, b| (a.parent.clone(), a.mac.clone())
                .cmp(&(b.parent.clone(), b.mac.clone())));
        }
        // Drop claims that stopped being reported, so a terminal that moved to
        // another node is not pinned to its old owner by a stale entry.
        for clients in st.agent_clients.values_mut() {
            clients.retain(|_, seen| now - *seen <= 600);
        }
        st.agent_clients.retain(|_, clients| !clients.is_empty());
        st.hosts = list;
        st.node_ports = ports;
        st.hosts_scanned = now_secs();
        // Node management addresses come from the DHCP lease / ARP table; the
        // 1905 Higher Layer Response is not trustworthy on this firmware.
        let aliases = lock_rd(&self.cfg).node.clone();
        for a in st.agents.iter_mut() {
            a.name = aliases.iter()
                .find(|n| n.mac.eq_ignore_ascii_case(&a.mac))
                .map(|n| n.name.clone()).unwrap_or_default();
            match hosts::lookup_ip(&a.mac) {
                Some(ip) => a.ip = ip,
                None => {
                    let first = a.ip.split('.').next().and_then(|x| x.parse::<u8>().ok());
                    if !matches!(first, Some(10) | Some(100) | Some(169) | Some(172) | Some(192)) {
                        a.ip.clear();
                    }
                }
            }
        }
    }

    /// Maintain the hand-written 4-address backhaul data path (opt-in legacy).
    ///
    /// On this branch hostapd owns 4-address ports: localwifi sets `wds=1` on
    /// the backhaul BSS and hostapd/mac80211 builds and bridges the AP_VLAN
    /// itself, so this manager is only called when `ZTEMESH_CUSTOM_4ADDR=1`.
    /// The old path remains here for A/B testing:
    /// hostapd used to name its netdev `<parent>.sta<N>`, and this vendor
    /// 802.11 stack rejected that creation with EPERM.  The kernel only needs
    /// NEW_INTERFACE(AP_VLAN,4ADDR) -> up -> SET_STATION(STA_VLAN), so the
    /// controller drove the sequence itself; nl80211.rs documents why the
    /// order is mandatory.  Runs every two seconds from the housekeeping
    /// thread; `debugfs_stations()` is the liveness probe, the netlink dump is
    /// only a fallback for kernels without debugfs.
    pub fn manage_backhaul_ports(&self) {
        if self.observe || self.is_slave() {
            return;
        }
        if !lock_rd(&self.state).running {
            return;
        }
        // Only 5G slot 3 carries a 4-address BSS; ZTE hardware gives 2.4G no
        // backhaul slot.
        let ssid = {
            let cfg = lock_rd(&self.effective);
            cfg.bss.iter()
                .find(|b| b.band == "5g" && b.slot == 3 && b.enabled && !b.ssid.is_empty())
                .map(|b| b.ssid.clone())
        };
        let Some(ssid) = ssid else {
            let mut e = lock_m(&self.port_errors);
            if !e.iter().any(|p| p == "@no-ssid") {
                e.push("@no-ssid".into());
                self.log("bh ports: effective config has no 5g slot3 backhaul SSID");
            }
            return;
        };
        let Some(ap) = crate::nl80211::find_bss_iface(&ssid, true) else {
            let mut e = lock_m(&self.port_errors);
            if !e.iter().any(|p| p == "@no-bss") {
                e.push("@no-bss".into());
                self.log(format!("bh ports: no running BSS broadcasts {ssid}"));
            }
            return;
        };
        // Liveness.  A station bound to an AP_VLAN disappears from every
        // GET_STATION dump: the dump walks `sdata->sta_list` and skips entries
        // whose `sta->sdata` no longer matches the interface being asked, so
        // the parent BSS reports zero while the station is alive and
        // forwarding.  mac80211 debugfs still files it under the parent BSS
        // for the whole association, so that is the probe of record; the dump
        // stays only as a fallback for kernels without debugfs.
        let live = crate::nl80211::debugfs_stations();
        let stas: Vec<[u8; 6]> = match &live {
            Some(v) => v.iter().filter(|(dev, _)| dev == &ap).map(|(_, m)| *m).collect(),
            None => match crate::nl80211::station_macs(&ap) {
                Ok(v) => v,
                Err(e) => {
                    let mut errs = lock_m(&self.port_errors);
                    if !errs.iter().any(|p| p == "@dump") {
                        errs.push("@dump".into());
                        self.log(format!("bh ports: station dump on {ap} failed: {e}"));
                    }
                    return;
                }
            },
        };

        // A wired node keeps its 4-address STA associated on our BSS as a
        // standby backhaul — debugfs still lists it, so the "station present"
        // probe says online even though every data frame now comes in over a
        // cable.  The bridge, however, relearns the node's AL MAC on the
        // physical port the moment traffic moves.  That FDB move is the
        // authoritative answer to "is this node on the wire right now", and
        // is recomputed every tick, so it needs no latch to undo: when the
        // cable is pulled the MAC disappears from the wired set and the port
        // is built again on the next pass.
        let bridge = lock_rd(&self.effective).main.scan_bridge();
        let wired_agents: Vec<[u8; 6]> = {
            let wired = hosts::wired_macs(&bridge);
            let st = lock_rd(&self.state);
            st.agents.iter()
                .filter(|a| a.online && wired.contains(&a.mac.to_ascii_lowercase()))
                .filter_map(|a| parse_mac(&a.mac))
                .collect()
        };
        // On a ZTE node the 4-address STA MAC differs from the AL MAC only in
        // its first and last byte (80:2d:1a:70:8c:f0 -> 86:2d:1a:70:8c:f1),
        // so the middle four bytes identify the device across both roles.
        let wired_sta = |sta: &[u8; 6]| -> bool {
            wired_agents.iter().any(|w| w[1..5] == sta[1..5])
        };

        // Retire ports that can no longer do any work.  Grounds:
        //   * the parent netdev is gone (BSS renamed or torn down) — the port
        //     can never be reused under that name, so drop it at once;
        //   * the node has moved back to its wire (FDB evidence above) — the
        //     lingering STA must not keep a phantom port that steals FDB
        //     entries from every other 4-address station on the BSS;
        //   * the station is no longer associated, past the grace window;
        //   * without a debugfs probe, five minutes of zero traffic.
        let now = now_secs();
        let mut retire = Vec::new();
        let mut reasons: HashMap<String, &'static str> = HashMap::new();
        {
            let mut absent = lock_m(&self.port_absent);
            let mut idle = lock_m(&self.port_idle);
            for name in crate::nl80211::ports_all() {
                let Some(parent) = crate::nl80211::port_parent(&name) else { continue };
                if !crate::nl80211::iface_exists(&parent) {
                    retire.push(name.clone());
                    reasons.insert(name.clone(), "parent gone");
                    continue;
                }
                // The node's AL MAC is on a cable now.  Its STA can stay in
                // debugfs for minutes, so retire immediately instead of
                // waiting for the absent/idle timers.  A port name encodes
                // the STA MAC, which shares the middle four bytes with the AL
                // MAC, so the test below can identify the owner.
                let owner = stas.iter().copied()
                    .find(|m| crate::nl80211::port_name(&parent, m) == name);
                if owner.map(|m| wired_sta(&m)).unwrap_or(false) {
                    retire.push(name.clone());
                    reasons.insert(name.clone(), "wired");
                    continue;
                }
                // Match on the MAC alone, not on which netdev currently files
                // it.  A station's debugfs directory normally stays under the
                // parent BSS for the whole association, but it can move to the
                // VLAN port when the station re-associates and is re-bound;
                // requiring the parent name there would declare a live station
                // dead and tear the port down mid-flight.
                let online = match &live {
                    Some(v) => v.iter().any(|(_, m)| {
                        crate::nl80211::port_name(&parent, m) == name
                    }),
                    None => true,
                };
                if !online {
                    let since = *absent.entry(name.clone()).or_insert(now);
                    if now - since > 20 {
                        retire.push(name.clone());
                    }
                    continue;
                }
                absent.remove(&name);
                if live.is_some() {
                    idle.remove(&name);
                    continue;
                }
                let counter = |f: &str| -> u64 {
                    std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{f}"))
                        .ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0)
                };
                let bytes = counter("rx_bytes") + counter("tx_bytes");
                match idle.get_mut(&name) {
                    Some((last, since)) => {
                        if *last != bytes {
                            *last = bytes;
                            *since = now;
                        } else if now - *since > 300 {
                            retire.push(name.clone());
                        }
                    }
                    None => {
                        idle.insert(name.clone(), (bytes, now));
                    }
                }
            }
        }
        for name in retire {
            let mut retry = lock_m(&self.port_retry);
            if let Some((next, _)) = retry.get(&name) {
                if *next > now {
                    continue;
                }
            }
            match crate::nl80211::drop_port(&name) {
                Ok(()) => {
                    retry.remove(&name);
                    lock_m(&self.port_absent).remove(&name);
                    lock_m(&self.port_idle).remove(&name);
                    let why = reasons.get(&name).copied().unwrap_or("absent");
                    self.log(format!("bh port {name} retired ({why})"));
                    // The 4addr identity that owned this port must go now that
                    // its netdev is gone.  Its STA stays associated as a
                    // standby backhaul and keeps sending frames, so waiting
                    // for `online=false` left a phantom wireless node whose
                    // `port` named a deleted netdev for a full 60 s timeout
                    // (reproduced on-device 2026-12-14).  Match the port-name
                    // suffix but explicitly keep every MAC the FDB reports as
                    // wired, so the real AL identity is never removed.
                    if why == "wired" {
                        let suffix = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                        if suffix.len() == 6 && suffix.chars().all(|c| c.is_ascii_hexdigit()) {
                            let wired: Vec<String> = wired_agents.iter().map(mac_text).collect();
                            let mut st = lock_wr(&self.state);
                            let before = st.agents.len();
                            st.agents.retain(|a| {
                                if !a.mac.replace(':', "").to_ascii_lowercase().ends_with(&suffix) { return true; }
                                !wired.is_empty() && wired.iter().any(|w| w.eq_ignore_ascii_case(&a.mac))
                            });
                            let removed = before - st.agents.len();
                            drop(st);
                            if removed > 0 {
                                self.log(format!("bh port {name}: dropped {removed} stale wireless agent row(s)"));
                            }
                        }
                    }
                }
                Err(e) => {
                    let n = retry.get(&name).map(|(_, c)| *c).unwrap_or(0) + 1;
                    let backoff = if n >= 4 { 60 } else { 10i64 << (n - 1) };
                    retry.insert(name.clone(), (now + backoff, n));
                    if n == 1 {
                        self.log(format!(
                            "bh port {name} retire failed: {e} (retrying with backoff)"
                        ));
                    }
                }
            }
        }

        let mut errors = lock_m(&self.port_errors);
        for sta in stas.iter() {
            // Do not rebuild a port we just retired because its owner is on
            // the wire.  The FDB is re-read every tick, so the moment the
            // cable is unplugged this check stops firing and the port comes
            // back without any latch to manage.
            if wired_sta(sta) { continue; }
            let name = crate::nl80211::port_name(&ap, sta);
            match crate::nl80211::ensure_port(&ap, "br-lan", sta) {
                Ok((_, created)) => {
                    errors.retain(|p| p != &name);
                    if created {
                        self.log(format!(
                            "bh port {name} up for {} (4addr)",
                            crate::nl80211::mac_text(sta)
                        ));
                    }
                }
                Err(e) => {
                    if !errors.iter().any(|p| p == &name) {
                        errors.push(name.clone());
                        self.log(format!("bh port {name} failed: {e}"));
                    }
                }
            }
        }
    }

    /// Start receive / housekeeping threads.  Returns immediately.
    pub fn start(self: &Arc<Self>) {
        match self.open_socket() {
            Ok(note) => self.log(format!("ztemeshd native 1905 controller started ({note})")),
            Err(e) => {
                self.log(format!("ERROR cannot open 1905 socket: {e}"));
                lock_wr(&self.state).config_error = e;
            }
        }
        let path = {
            let eff = lock_rd(&self.effective);
            if custom_4addr_manager(&eff) {
                "custom nl80211 AP_VLAN manager (main.custom_4addr=1)"
            } else {
                "system hostapd wds=1 + multi_ap=1 (main.custom_4addr=0)"
            }
        };
        self.log(format!("4addr backhaul path: {path}"));
        let rx = self.clone();
        thread::spawn(move || rx.receive_loop());

        {
            let m = lock_rd(&self.effective).main.clone();
            if m.bridge.trim() != m.iface.trim() {
                self.log_once("bridge-vs-iface", format!(
                    "main.bridge='{}' / main.iface='{}' -> the 1905 socket binds to iface while \
                     terminal discovery scans '{}' (see Main::scan_bridge)", m.bridge, m.iface,
                    m.scan_bridge()));
            }
        }

        let house = self.clone();
        thread::spawn(move || {
            let mut initial = true;
            let mut tick: u32 = 0;
            loop {
                thread::sleep(Duration::from_secs(2));
                tick = tick.wrapping_add(1);
                if tick % 3 == 1 {
                    house.scan_hosts();
                    // A node that switches to a wireless backhaul starts
                    // sourcing its 1905 frames from its `apcli` STA MAC; older
                    // builds registered that as a second agent.  Sweep them.
                    house.prune_phantom_agents();
                }
                // Ask children for their Associated Clients (TLV 0x84) so the
                // UI can tell their Wi-Fi stations from wired ones.
                if tick % 8 == 0 && !house.is_agent() && !house.is_slave()
                    && house.state.read().map(|s| s.running).unwrap_or(false) {
                    house.query_children_topology();
                }
                if let Err(e) = house.reload_config_file() {
                    house.log(format!("config error: {e}"));
                    lock_wr(&house.state).config_error = e;
                }
                let changed = house.recompute_effective();
                let agent_mode = house.is_agent();
                if (changed || initial) && !agent_mode {
                    // The first pass after a restart is always "startup", even
                    // though recompute_effective() reports a change (its hash
                    // cache is empty).  Otherwise every service restart would
                    // look like an edit, send a Renew and drag both children
                    // through WSC again for nothing.
                    let first = initial;
                    initial = false;
                    lock_m(&house.ctrl).last_config_hash =
                        hash_str(&json::stringify(&lock_rd(&house.effective).to_json()));
                    if house.state.read().map(|s| s.running).unwrap_or(false) {
                        house.mark_clients();
                        house.announce();
                        let reason = if changed && !first { "configuration changed" } else { "startup" };
                        if let Err(e) = house.apply(reason) {
                            house.log(format!("apply failed: {e}"));
                            lock_wr(&house.state).config_error = e;
                        }
                    }
                }
                let now = now_secs();
                let interval = lock_rd(&house.cfg).main.announce_secs.max(5);
                let (due_announce, due_metrics) = {
                    let c = lock_m(&house.ctrl);
                    // 0x800b AP Metrics Query used to go out every 5 s per node
                    // (12 frames/minute/node).  Nothing in the protocol needs
                    // that cadence -- station counts and channel utilisation
                    // are slow-moving -- so 15 s is plenty and cuts the
                    // control-plane chatter by two thirds.
                    (now - c.last_announce >= interval, now - c.last_metrics >= 15)
                };
                if agent_mode {
                    // An agent never announces itself as a controller, never
                    // reconciles children and never owns 4-address backhaul
                    // ports.  It only decodes frames in the receive thread;
                    // keep the node table fresh and persist it here.
                    if due_metrics {
                        lock_m(&house.ctrl).last_metrics = now;
                        let mut st = lock_wr(&house.state);
                        for a in st.agents.iter_mut() {
                            if now - a.last_seen > Engine::online_timeout(a) { a.online = false; }
                        }
                        drop(st);
                        house.persist_state();
                    }
                    house.agent_tick();
                    continue;
                }
                if due_announce && !initial { house.announce(); }
                // Poll link metrics (0x0005) every 30 s.  We never sent this
                // at all before, so agents had no reason to report their uplink
                // throughput / packet errors and the per-node rate and error
                // columns stayed permanently blank.
                if tick % 15 == 0 {
                    let al = house.al_mac();
                    let peers: Vec<String> = {
                        let st = lock_rd(&house.state);
                        st.agents.iter().filter(|a| a.online)
                            .map(|a| a.mac.clone()).collect()
                    };
                    for mac in peers {
                        let Some(dst) = house.dst_for(&mac) else { continue };
                        let f = m::link_metric_query(&dst, &al, house.next_mid());
                        if let Err(e) = house.send_frame(&f) {
                            house.log(format!("WARN link metric query -> {mac}: {e}"));
                        }
                    }
                }
                if due_metrics {
                    lock_m(&house.ctrl).last_metrics = now;
                    let agents: Vec<String> = lock_rd(&house.state).agents.iter()
                        .filter(|a| a.online).map(|a| a.mac.clone()).collect();
                    for mac in agents { house.query_metrics(&mac); }
                    let mut st = lock_wr(&house.state);
                    for a in st.agents.iter_mut() {
                        if now - a.last_seen > Engine::online_timeout(a) { a.online = false; }
                    }
                    drop(st);
                    house.persist_state();
                }
                house.reconcile();
                house.link_transitions();
                // main.custom_4addr selects who owns the 4addr ports: system
                // hostapd (wds=1 + multi_ap=1) or the hand-written manager.
                // Re-read every tick so the LuCI switch applies without a
                // service restart (localwifi rebuilds the backhaul slot).
                let custom_4addr = {
                    let eff = lock_rd(&house.effective);
                    custom_4addr_manager(&eff)
                };
                if custom_4addr {
                    house.manage_backhaul_ports();
                }
            }
        });
    }
}
