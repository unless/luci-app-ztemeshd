//! Passive "which station sits behind which node" discovery.
//!
//! Every ZTE agent bridges its associated stations into the controller's LAN,
//! so the Linux bridge learns each station MAC on the port that leads to that
//! agent.  Reading `brctl showmacs` therefore yields the full tree:
//!
//!   controller (br-lan) ── lan4 ── 20:20:51:82:6b:f4 (G100S agent)
//!                       │             └─ 58:11:22:.. (phone, learned on lan4)
//!                       └─ fttr1 ── c8:98:28:bd:0e:50 (G1612 agent)
//!
//! No extra traffic, no vendor daemon: one read-only shell read per refresh.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::process::Command;

#[derive(Clone, Debug, Default)]
pub struct HostRow {
    pub mac: String,
    pub ip: String,
    pub name: String,
    /// Bridge port the MAC was learned on (`fttr1`, `lan4`, `phy0-ap0`).
    pub port: String,
    /// Owning node AL MAC, `""` when it belongs to the controller's own radio,
    /// or `"?"` when the port carries no known node (switch / unknown link).
    pub parent: String,
}

impl HostRow {
    pub fn to_json(&self) -> crate::json::Value {
        // Per-terminal access link: only the medium/SSID band is reported;
        // link bandwidth is never probed (the UI no longer displays it).
        // Wireless terminals still report association RSSI (dBm) from
        // mac80211 debugfs, which is signal strength — not bandwidth.
        let (link_type, _rate) = port_link_info(&self.port);
        let rssi = if link_type == "wireless" { station_rssi(&self.mac) } else { String::new() };
        // Report the radio band (2.4G/5G) as the access detail for local
        // Wi-Fi stations.  The UI's clientModeText keys on "2.4G"/"5G" in
        // link_detail; a bare RSSI string is not enough and used to render as
        // "-" when debugfs stats were unavailable on newer kernels.
        let detail = if link_type == "wireless" {
            match crate::nl80211::hostapd_band(&self.port) {
                Some('a') => "WiFi · 5G".to_string(),
                Some(_) => "WiFi · 2.4G".to_string(),
                None => rssi.clone(),
            }
        } else { String::new() };
        crate::obj! {
            "mac" => self.mac, "ip" => self.ip, "name" => self.name,
            "port" => self.port, "parent" => self.parent,
            "link_type" => link_type, "link_rate" => "", "rssi" => rssi,
            "link_detail" => detail
        }
    }
}

/// Association signal strength (dBm) of one station, scanned across all
/// mac80211 phys.  Returns e.g. "-52 dBm" or "" when not associated locally.
pub fn station_rssi(mac: &str) -> String {
    if mac.len() != 17 { return String::new(); }
    let target = mac.to_ascii_lowercase().replace('-', ":");
    let base = "/sys/kernel/debug/ieee80211";
    let phys = match std::fs::read_dir(base) { Ok(d) => d, Err(_) => return String::new() };
    for phy in phys.flatten() {
        // stations live under <phy>/netdev:*/stations/<mac>/statistics
        let netdev_dirs = match std::fs::read_dir(phy.path()) { Ok(d) => d, Err(_) => continue };
        for nd in netdev_dirs.flatten() {
            if !nd.file_name().to_string_lossy().starts_with("netdev:") { continue; }
            let st_path = format!("{}/stations/{}/statistics", nd.path().display(), target);
            if let Ok(txt) = std::fs::read_to_string(&st_path) {
                for line in txt.lines() {
                    let l = line.trim();
                    // mac80211 prints `signal: -52` or `signal_avg: -50`
                    if l.starts_with("signal:") || l.starts_with("signal_avg:") {
                        if let Some(v) = l.split_whitespace().nth(1) {
                            if v.parse::<i32>().is_ok() { return format!("{v} dBm"); }
                        }
                    }
                }
            }
        }
    }
    String::new()
}

/// Backhaul link *medium* for a node's bridge port, for the topology view.
/// Returns `(link_type, "")`.  Bandwidth is deliberately no longer probed:
/// neither sysfs `speed` nor mac80211 debugfs `tx_bitrate` is read.  The tuple
/// shape is kept for API compatibility; the rate slot is always empty.
///   - physical `lanN` / `fttrN` / `eth*` / `wan*` -> "wired";
///   - `phy*` / `wlan*` / `ath*`                   -> "wireless";
///   - unknown                                    -> ("unknown", "").
pub fn port_link_info(port: &str) -> (String, String) {
    if port.is_empty() { return ("unknown".into(), String::new()); }
    if port.starts_with("lan") || port.starts_with("fttr")
       || port.starts_with("eth") || port.starts_with("wan") {
        return ("wired".into(), String::new());
    }
    if port.starts_with("phy") || port.starts_with("wlan") || port.starts_with("ath") {
        return ("wireless".into(), String::new());
    }
    ("unknown".into(), String::new())
}

fn is_multicast(mac: &str) -> bool {
    let first = mac.split(':').next().unwrap_or("");
    u8::from_str_radix(first, 16).map(|b| b & 1 == 1).unwrap_or(true)
}

fn normal(mac: &str) -> String {
    let m = mac.trim().to_ascii_lowercase().replace('-', ":");
    if m.len() == 17 && m.split(':').count() == 6 { m } else { String::new() }
}

/// `brctl show br-lan` does not print port ids, but sysfs does; brctl prints
/// them as hex without a prefix, so both spellings are accepted.
fn port_map(iface: &str) -> HashMap<u32, String> {
    let mut out = HashMap::new();
    let base = format!("/sys/class/net/{iface}/brif");
    let dir = match std::fs::read_dir(&base) { Ok(d) => d, Err(_) => return out };
    for e in dir.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let raw = match std::fs::read_to_string(format!("{base}/{name}/port_no")) {
            Ok(s) => s.trim().to_ascii_lowercase(),
            Err(_) => continue,
        };
        let num = u32::from_str_radix(raw.trim_start_matches("0x"), 16).unwrap_or(0);
        if num > 0 { out.insert(num, name); }
    }
    out
}

/// (MAC, bridge port name, is_local) from `bridge fdb show`.  Newer OpenWrt
/// images no longer ship `brctl`, so iproute2's `bridge` is the primary
/// source; `brctl showmacs` + sysfs port numbers stays as a fallback for
/// older firmware.
fn fdb_entries(iface: &str) -> Vec<(String, String, bool)> {
    let mut out: Vec<(String, String, bool)> = Vec::new();
    if let Ok(o) = Command::new("bridge").args(["fdb", "show", "br", iface]).output() {
        if o.status.success() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 3 || f[1] != "dev" { continue; }
                let mac = normal(f[0]);
                if mac.is_empty() || is_multicast(&mac) { continue; }
                let local = f.iter().any(|x| *x == "permanent" || *x == "self");
                out.push((mac, f[2].to_string(), local));
            }
            // An empty table is a valid (quiet) bridge, but a missing/failed
            // command is not; fall back in that case.
            if !out.is_empty() || o.stdout.is_empty() { return out; }
        }
    }
    let text = match Command::new("brctl").args(["showmacs", iface]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return out,
    };
    let ports = port_map(iface);
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 { continue; }
        let mac = normal(f[1]);
        if mac.is_empty() || is_multicast(&mac) { continue; }
        let num = u32::from_str_radix(f[0], 16)
            .or_else(|_| f[0].parse::<u32>()).unwrap_or(0);
        if let Some(name) = ports.get(&num).or_else(|| f[0].parse::<u32>().ok().and_then(|d| ports.get(&d))) {
            out.push((mac, name.clone(), f[2].eq_ignore_ascii_case("yes")));
        }
    }
    out
}

/// MACs the bridge currently learns on a physical LAN port (`lanN` / `fttrN`).
///
/// A Multi-AP node that falls back to its cable is relearned there within one
/// FDB aging cycle, while its 4-address wireless STA may stay associated on
/// our BSS for minutes — ZTE firmware keeps the radio link as a standby
/// backhaul.  This is the only clean signal separating "on the wire, STA is a
/// leftover" from "really on the backhaul".  BSS and AP_VLAN ports are excluded
/// on purpose: a MAC seen there means the node *is* wireless.
pub fn wired_macs(iface: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for (mac, name, local) in fdb_entries(iface) {
        if local { continue; }
        let digits = if let Some(d) = name.strip_prefix("lan") { d }
                     else if let Some(d) = name.strip_prefix("fttr") { d }
                     else { continue };
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            out.insert(mac);
        }
    }
    out
}

fn leases() -> HashMap<String, (String, String)> {
    // /tmp/dhcp.leases:  <expiry> <mac> <ip> <hostname> <client-id>
    let mut out = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/tmp/dhcp.leases") {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 {
                let mac = normal(f[1]);
                if mac.is_empty() { continue; }
                let name = if f[3] == "*" { String::new() } else { f[3].to_string() };
                out.insert(mac, (f[2].to_string(), name));
            }
        }
    }
    out
}

fn arp() -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 4 {
                let mac = normal(f[3]);
                if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                    out.insert(mac, f[0].to_string());
                }
            }
        }
    }
    out
}

/// One snapshot of the LAN host table, grouped by owning node.
///
/// `nodes` are the agent AL MACs, `exclude` holds every MAC that belongs to a
/// node itself (AL MAC, radio MAC, BSSID, derived interface MACs) so they never
/// show up as stations.  `aliases` maps any other node-owned MAC back to its AL
/// MAC, so a node can still be located on a port when only one of its derived
/// interface MACs is in the FDB (e.g. the `apcli` STA of a wireless backhaul).
/// `known` remembers node -> port from earlier scans: a node that goes quiet
/// ages out of the bridge table, but its stations keep the port identifiable.
///
/// Returns the grouped stations plus the refreshed node -> port map.
pub fn scan(iface: &str, nodes: &[String], exclude: &[String],
            known: &HashMap<String, String>,
            aliases: &HashMap<String, String>) -> (Vec<HostRow>, HashMap<String, String>) {
    let excl: Vec<String> = exclude.iter().map(|m| normal(m)).filter(|m| !m.is_empty()).collect();
    let nodes_l: Vec<String> = nodes.iter().map(|m| normal(m)).filter(|m| !m.is_empty()).collect();

    // Every MAC that identifies a node -> that node's AL MAC.  An address
    // claimed by two different nodes is dropped (empty value): attributing a
    // station on the strength of an ambiguous address is worse than leaving it
    // at the controller.
    let mut owner_of: HashMap<String, String> = HashMap::new();
    for n in &nodes_l { owner_of.insert(n.clone(), n.clone()); }
    for (k, v) in aliases {
        let (k, v) = (normal(k), normal(v));
        if k.is_empty() || v.is_empty() { continue; }
        match owner_of.get(&k) {
            Some(prev) if prev != &v => { owner_of.insert(k, String::new()); }
            Some(_) => {}
            None => { owner_of.insert(k, v); }
        }
    }

    // port -> learned MACs
    let mut learnt: HashMap<String, Vec<String>> = HashMap::new();
    for (mac, port, local) in fdb_entries(iface) {
        if local { continue; }   // local / bridge's own
        learnt.entry(port).or_default().push(mac);
    }

    let current = locate_nodes(&learnt, &owner_of);
    let (owner, node_ports) = resolve_owners(&current, known, &nodes_l);

    let lease = leases();
    let neigh = arp();
    let mut hosts: Vec<HostRow> = Vec::new();
    for (port, macs) in learnt {
        // A station learned on a bridge port belongs to the node that owns
        // that port — which is exactly what the UI needs to hang a wired
        // terminal under the child it is really plugged into.  The old code
        // threw that away and pinned every FDB-derived station to the
        // controller ("hold at the controller"), so a terminal cabled into a
        // child node showed up under the main node in LuCI.
        //
        // `owner` only contains ports with exactly ONE node on them, so a
        // shared trunk (two agents behind one switch) still falls through to
        // the controller instead of guessing.  Wi-Fi stations are refined
        // further in Engine::scan_hosts via assoc_stations (STA -> BSSID ->
        // agent), which is authoritative and also resolves the shared case.
        let parent = match owner.get(&port) {
            Some(al) => al.clone(),
            None if port.starts_with("phy") || port.starts_with("wlan") || port.starts_with("ath")
                || port.starts_with("lan") || port.starts_with("eth") || port.starts_with("wan") => String::new(),
            None => "?".to_string(),
        };
        for mac in macs {
            if excl.iter().any(|e| e == &mac) { continue; }
            if nodes_l.iter().any(|n| n == &mac) { continue; }
            let ip = lease.get(&mac).map(|(ip, _)| ip.clone())
                .or_else(|| neigh.get(&mac).cloned()).unwrap_or_default();
            let name = lease.get(&mac).map(|(_, n)| n.clone()).unwrap_or_default();
            if hosts.iter().any(|h| h.mac == mac) { continue; }
            hosts.push(HostRow { mac, ip, name, port: port.clone(), parent: parent.clone() });
        }
    }
    hosts.sort_by(|a, b| (a.parent.clone(), a.mac.clone()).cmp(&(b.parent.clone(), b.mac.clone())));
    (hosts, node_ports)
}

/// Locate every node on the port it currently sits behind.
///
/// `learnt` is the FDB (`port -> MACs`) and `owner_of` maps any node-owned MAC
/// to that node's AL MAC.  A node's interfaces can legitimately be learned on
/// more than one port for a moment (an `apcli` STA still lingering on the old
/// wireless backhaul after the cable came back), so the winner is chosen
/// deterministically: the port carrying the node's **AL MAC** beats a port
/// carrying only a derived interface MAC, and ties break on the port name.
/// Never on HashMap iteration order — that was the original roaming bug.
pub fn locate_nodes(learnt: &HashMap<String, Vec<String>>,
                    owner_of: &HashMap<String, String>) -> HashMap<String, String> {
    // al -> (rank, port); rank 0 = AL MAC itself, 1 = derived interface MAC.
    let mut best: HashMap<String, (u8, String)> = HashMap::new();
    let mut ports: Vec<&String> = learnt.keys().collect();
    ports.sort();
    for port in ports {
        let Some(macs) = learnt.get(port) else { continue };
        for mac in macs {
            let Some(al) = owner_of.get(mac) else { continue };
            if al.is_empty() { continue; }   // claimed by two nodes: ambiguous
            let rank = if al == mac { 0 } else { 1 };
            let better = match best.get(al) {
                None => true,
                Some((r, p)) => (rank, port.as_str()) < (*r, p.as_str()),
            };
            if better { best.insert(al.clone(), (rank, port.clone())); }
        }
    }
    best.into_iter().map(|(al, (_, port))| (al, port)).collect()
}

/// Decide `port -> owning node` and the refreshed `node -> port` map.
///
/// A port is attributed **only when exactly one node sits on it**.  Two agents
/// behind one switch share a trunk port and the bridge cannot say which of them
/// a given station hangs off, so guessing there is what made terminals appear
/// to flip between nodes on every refresh; those stations stay at the
/// controller (empty parent) until the 0x84 associated-client data resolves
/// them.
///
/// `known` is the previous scan's binding and is reused **only for nodes that
/// are not visible right now** (their AL MAC aged out while their stations are
/// still on the port).  A node that has since moved must not keep its old port
/// claimed, or every station left on that port would be pinned to it.
pub fn resolve_owners(current: &HashMap<String, String>,
                      known: &HashMap<String, String>,
                      nodes: &[String]) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut node_ports: HashMap<String, String> = current.clone();
    for (mac, port) in known {
        let al = normal(mac);
        if al.is_empty() || node_ports.contains_key(&al) { continue; }
        if !nodes.iter().any(|n| normal(n) == al) { continue; }
        node_ports.insert(al, port.clone());
    }
    let mut by_port: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (al, port) in &node_ports {
        by_port.entry(port.clone()).or_default().insert(al.clone());
    }
    let mut owner: HashMap<String, String> = HashMap::new();
    for (port, set) in by_port {
        if set.len() == 1 {
            if let Some(al) = set.into_iter().next() { owner.insert(port, al); }
        }
    }
    (owner, node_ports)
}

/// Resolve a node's management address from the DHCP lease table / ARP cache.
pub fn lookup_ip(mac: &str) -> Option<String> {
    let m = normal(mac);
    if m.is_empty() { return None; }
    if let Some((ip, _)) = leases().get(&m) { return Some(ip.clone()); }
    arp().get(&m).cloned()
}

/// Build the row for a terminal that an agent still claims but whose bridge
/// FDB entry has aged out.
///
/// The bridge only learns a MAC while it is actually forwarding frames for it,
/// so an idle Wi-Fi terminal drops out of `scan()` after the FDB ageing time
/// even though the agent keeps reporting it in its 0x06 client list (and, for
/// wireless ones, in 0x84).  The agent's own claim is the better liveness
/// signal: it is refreshed every 8-16 s while the terminal is associated, and
/// stops as soon as the terminal disassociates.  Without this the UI would
/// make an idle phone look like it had left the network.
///
/// `port` is left empty on purpose: we know the terminal is behind `parent`,
/// but not which bridge port carried it, and `to_json()` degrades an empty
/// port to `link_type = "unknown"` rather than inventing a medium.  The caller
/// passes `wireless` when the 0x84 BSSID evidence proves the medium.
pub fn claimed_row(mac: &str, parent: &str, wireless: bool) -> Option<HostRow> {
    let m = normal(mac);
    if m.is_empty() || is_multicast(&m) { return None; }
    let lease = leases();
    let neigh = arp();
    let ip = lease.get(&m).map(|(ip, _)| ip.clone())
        .or_else(|| neigh.get(&m).cloned()).unwrap_or_default();
    let name = lease.get(&m).map(|(_, n)| n.clone()).unwrap_or_default();
    // A synthetic port name so `to_json()` reports the right medium: real
    // port names for a wireless terminal always start with phy/wlan/ath.
    let port = if wireless { "wlan-claimed".to_string() } else { String::new() };
    Some(HostRow { mac: m, ip, name, port, parent: parent.to_string() })
}
