//! UCI (/etc/config/ztemeshd) reader/writer and the complete LuCI configuration model.
//!
//! The original luci-app-zte-mesh view is a `form.Map('ztemeshd', ...)`: it reads and
//! writes this file through rpcd/uci.  Keeping the exact file format means the original
//! LuCI page keeps working unchanged while the whole backend is Rust.

use crate::json::{self, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct Section {
    pub kind: String,
    pub name: Option<String>,
    /// (key, value); repeated keys are UCI `list` items
    pub options: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default)]
pub struct UciDoc {
    pub sections: Vec<Section>,
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 {
        let b = t.as_bytes();
        if (b[0] == b'\'' && b[t.len() - 1] == b'\'')
            || (b[0] == b'"' && b[t.len() - 1] == b'"')
        {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

/// Strip a `#` comment only outside quoted values.  Wi-Fi keys may legally
/// contain `#`; an unconditional `split('#')` used to truncate them.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) => { if c == q { quote = None; } }
            None => {
                if c == '\'' || c == '"' { quote = Some(c); }
                else if c == '#' { return &line[..i]; }
            }
        }
    }
    line
}

/// UCI values are emitted inside single quotes with no escape syntax, so any
/// quote, backslash or control character must be removed before rendering.
/// Network-supplied strings (ZTE 0x0004 name TLVs, WSC M2 SSIDs) reach here;
/// without this they could inject whole `option`/`config` lines.
fn uci_quote(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && *c != '\'' && *c != '\\')
        .collect()
}

fn split_kv(rest: &str) -> Option<(String, String)> {
    let rest = rest.trim();
    let mut it = rest.splitn(2, char::is_whitespace);
    let key = it.next()?.trim();
    let value = it.next().unwrap_or("");
    if key.is_empty() {
        return None;
    }
    Some((key.to_string(), unquote(value)))
}

/// Options removed from the configuration model.  A network-triggered rewrite
/// drops them so old configs migrate instead of accumulating dead keys.
pub const DEPRECATED_MAIN_OPTIONS: &[&str] = &[
    "enabled", "al_last", "backhaul", "extra_slots", "wifi_2g", "wifi_5g",
];

impl UciDoc {
    /// Build the file to install by merging a freshly rendered document into
    /// the config already on disk.  Sections this module does not own and
    /// main-section options it does not know are kept verbatim, so a write
    /// triggered by a 1905 frame can no longer silently discard user settings.
    /// Deprecated options are intentionally dropped (see above).
    pub fn preserving_unknown(existing: &UciDoc, generated: &UciDoc) -> UciDoc {
        let mut out = generated.clone();
        for sec in &existing.sections {
            if !sec.kind.starts_with("ztemeshd") {
                out.sections.push(sec.clone());
            }
        }
        let old_main = existing.sections.iter()
            .find(|s| s.kind == "ztemeshd" && s.name.as_deref() == Some("main"));
        let new_main = out.sections.iter_mut()
            .find(|s| s.kind == "ztemeshd" && s.name.as_deref() == Some("main"));
        if let (Some(old), Some(new)) = (old_main, new_main) {
            for (k, v) in &old.options {
                if DEPRECATED_MAIN_OPTIONS.contains(&k.as_str()) { continue; }
                if !new.options.iter().any(|(x, _)| x == k) {
                    new.options.push((k.clone(), v.clone()));
                }
            }
        }
        out
    }

    pub fn parse(text: &str) -> UciDoc {
        let mut doc = UciDoc::default();
        for raw in text.lines() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let head = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("");
            match head {
                "config" => {
                    let mut it = rest.splitn(2, char::is_whitespace);
                    let kind = it.next().unwrap_or("").trim().to_string();
                    let name = it.next().map(unquote).filter(|s| !s.is_empty());
                    doc.sections.push(Section { kind, name, options: Vec::new() });
                }
                "option" | "list" => {
                    if let Some(kv) = split_kv(rest) {
                        if let Some(sec) = doc.sections.last_mut() {
                            sec.options.push(kv);
                        }
                    }
                }
                _ => {}
            }
        }
        doc
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (i, sec) in self.sections.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str("config ");
            out.push_str(&sec.kind);
            if let Some(n) = &sec.name {
                out.push_str(" '");
                out.push_str(&uci_quote(n));
                out.push('\'');
            }
            out.push('\n');
            for (k, v) in &sec.options {
                let tag = if k == "days" { "list" } else { "option" };
                out.push_str(&format!("\t{} {} '{}'\n", tag, uci_quote(k), uci_quote(v)));
            }
        }
        out
    }

    pub fn get(&self, kind: &str, name: Option<&str>, key: &str) -> Option<String> {
        for s in &self.sections {
            if s.kind != kind {
                continue;
            }
            if let Some(n) = name {
                if s.name.as_deref() != Some(n) {
                    continue;
                }
            }
            for (k, v) in s.options.iter().rev() {
                if k == key {
                    return Some(v.clone());
                }
            }
        }
        None
    }

    pub fn sections_of(&self, kind: &str) -> Vec<&Section> {
        self.sections.iter().filter(|s| s.kind == kind).collect()
    }
}

fn bool_of(v: Option<String>, default: bool) -> bool {
    match v.as_deref() {
        None => default,
        Some("") => default,
        Some("1" | "yes" | "on" | "true" | "enabled") => true,
        Some("0" | "no" | "off" | "false" | "disabled") => false,
        Some(_) => default,
    }
}

fn str_of(v: Option<String>, default: &str) -> String {
    v.filter(|s| !s.is_empty()).unwrap_or_else(|| default.to_string())
}

fn int_of(v: Option<String>, default: i64) -> i64 {
    v.and_then(|s| s.parse::<i64>().ok()).unwrap_or(default)
}

#[derive(Clone, Debug)]
pub struct Bss {
    pub band: String,   // "24g" | "5g"
    pub slot: u8,       // 1 guest, 2 spare, 3 hidden backhaul
    pub enabled: bool,
    pub ssid: String,
    pub key: String,
    pub hidden: bool,
    pub security: String,     // none|psk2|psk-mixed|sae|sae-mixed
    pub acl_policy: String,   // ""|disabled|ban|allow
    pub access_minutes: i64,  // 0 = no limit
    pub force_wifi5: bool,
    /// Backhaul slot only (slot 3).  When false the controller still sends the
    /// backhaul profile to children over M2, but does NOT create the backhaul
    /// BSS on this box itself.  Defaults to true so existing configs keep their
    /// behaviour.  Lets a master that must not run a local 4addr BSS (e.g. a
    /// firmware with a buggy WFO path) still drive downstream agents.
    pub local_bh: bool,
}

#[derive(Clone, Debug)]
pub struct AclRule {
    pub mac: String,
    pub name: String,
    pub band: String, // "" = both
    pub bss: String,  // "" = main network; 1..3 = extra network
    /// One rule applies to every non-backhaul BSS on the selected band(s).
    /// This is what the "加入黑名单" button creates: it blocks the station on
    /// main + guest + spare networks while leaving the hidden backhaul BSS
    /// alone (blocking it would tear down the mesh link).
    pub all_bss: bool,
}

#[derive(Clone, Debug)]
pub struct Timer {
    pub start: String,
    pub end: String,
    pub days: String,
    pub scope: String, // all | guest
}

#[derive(Clone, Debug)]
pub struct ClientAction {
    pub mac: String,
    pub action: String, // ban | kick
    /// BSSID the station is associated with.  ZTE agents ignore a steering /
    /// assoc-control frame whose BSSID is the broadcast address; when empty
    /// we fall back to broadcast for backwards compatibility.
    pub bssid: String,
    /// Ban duration in minutes for this rule (1 / 10 / 60 / 0).
    /// 0 means permanent: the controller sends ban_time=65535 because ZTE
    /// agents treat 0x8016 ban_time=0 as "no ban / clear ban".
    pub minutes: i64,
    /// When true, apply() bans this station on EVERY real BSSID of every
    /// online agent (one unicast 0x8016 per BSS).  ZTE ignores a frame whose
    /// BSSID is the broadcast address, so "all SSIDs" must be expanded here
    /// rather than sent as one broadcast CMDU.  When false, `bssid` (or the
    /// live station->agent mapping) selects a single BSS.
    pub all_bss: bool,
}

#[derive(Clone, Debug)]
pub struct NodeAlias {
    pub mac: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct Main {
    // --- original LuCI options -------------------------------------------------
    pub bridge: String,
    pub mesh_role: String,      // master | slave | agent (legacy main/auto accepted)
    pub apply_local: bool,
    /// 4-address backhaul implementation (experiment branch only):
    /// false = system hostapd (`wds=1` + `multi_ap=1`, hostapd builds and
    /// bridges the AP_VLAN port), true = ztemeshd's own nl80211 AP_VLAN
    /// manager (`manage_backhaul_ports`).  Exposed as the switch in the
    /// LuCI advanced settings page.
    pub custom_4addr: bool,
    pub mesh_compatible: bool,
    pub mlo_enable: bool,
    pub wifi_dual_band_sync: bool,
    pub wifi_5g_suffix: String,
    pub wifi_24g_enabled: bool,
    pub wifi_5g_enabled: bool,
    pub wifi_24g_ssid: String,
    pub wifi_24g_key: String,
    pub wifi_5g_ssid: String,
    pub wifi_5g_key: String,
    pub wifi_24g_hidden: bool,
    pub wifi_5g_hidden: bool,
    pub wifi_24g_security: String,
    pub wifi_5g_security: String,
    pub wifi_24g_beacon_interval: i64,
    pub wifi_5g_beacon_interval: i64,
    pub wifi_24g_channel: i64,
    pub wifi_5g_channel: i64,
    pub wifi_24g_tx_power: i64,
    pub wifi_5g_tx_power: i64,
    pub wifi_24g_acl_policy: String,
    pub wifi_5g_acl_policy: String,
    pub band_steer: bool,
    /// Band-steering thresholds (dBm), controller-local decision limits
    /// (`BsRssiLmt24G/5G` in the factory config).  They are NOT carried in
    /// the 0x8003 vendor TLV (the factory only puts RoamRssiLmt there).
    pub band_steer_rssi_24g: i64,
    pub band_steer_rssi_5g: i64,
    pub roam_rssi_24g: i64,
    pub roam_rssi_5g: i64,
    pub roam_force: bool,
    pub ban_minutes: i64,
    // --- Rust native 1905 controller options ----------------------------------
    /// LAN interface carrying the 1905 bridge (AF_PACKET binds to it).
    pub iface: String,
    /// AL MAC of the 1905 controller.  "auto" (default) uses the br-lan MAC,
    /// which avoids an L2 collision when the factory master is demoted to an
    /// agent but keeps advertising its original AL MAC.  Set it explicitly to
    /// the factory master's AL MAC only when that device is powered off.
    pub al_mac: String,
    pub controller_model: String,
    pub controller_serial: String,
    /// IPv4 announced in the Higher Layer Response TLV 0x17.
    pub controller_ip: String,
    pub announce_secs: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub main: Main,
    pub bss: Vec<Bss>,
    pub acl: Vec<AclRule>,
    pub timer: Vec<Timer>,
    pub client: Vec<ClientAction>,
    pub node: Vec<NodeAlias>,
}

impl Default for Main {
    fn default() -> Self {
        Main {
            bridge: "br-lan".into(),
            mesh_role: "master".into(),
            apply_local: false,
            custom_4addr: false,
            mesh_compatible: true,
            mlo_enable: false,
            wifi_dual_band_sync: false,
            wifi_5g_suffix: "-5G".into(),
            wifi_24g_enabled: true,
            wifi_5g_enabled: true,
            wifi_24g_ssid: "ZTE-MESH-2.4G".into(),
            wifi_24g_key: "zte123456".into(),
            wifi_5g_ssid: "ZTE-MESH-5G".into(),
            wifi_5g_key: "zte123456".into(),
            wifi_24g_hidden: false,
            wifi_5g_hidden: false,
            wifi_24g_security: "psk-mixed".into(),
            wifi_5g_security: "psk2".into(),
            wifi_24g_beacon_interval: 100,
            wifi_5g_beacon_interval: 100,
            wifi_24g_channel: 0,
            wifi_5g_channel: 0,
            wifi_24g_tx_power: 27,
            wifi_5g_tx_power: 27,
            wifi_24g_acl_policy: String::new(),
            wifi_5g_acl_policy: String::new(),
            band_steer: true,
            band_steer_rssi_24g: -60,
            band_steer_rssi_5g: -110,
            roam_rssi_24g: -60,
            roam_rssi_5g: -70,
            roam_force: false,
            ban_minutes: 0,
            iface: "br-lan".into(),
            al_mac: "auto".into(),
            controller_model: "G100S-G-C".into(),
            controller_serial: "ZTERUSTCTRL0001".into(),
            controller_ip: "192.168.1.1".into(),
            announce_secs: 30,
        }
    }
}

impl Config {
    pub fn from_uci(doc: &UciDoc) -> Config {
        let g = |k: &str| doc.get("ztemeshd", Some("main"), k);
        let legacy = matches!(g("mesh_role").as_deref(), Some("main" | "auto"));
        let mut m = Main {
            bridge: str_of(g("bridge"), "br-lan"),
            mesh_role: {
                let r = str_of(g("mesh_role"), "master");
                if r == "main" || r == "auto" { "master".into() } else { r }
            },
            apply_local: bool_of(g("apply_local"), legacy),
            custom_4addr: bool_of(g("custom_4addr"), false),
            mesh_compatible: bool_of(g("mesh_compatible"), true),
            mlo_enable: bool_of(g("mlo_enable"), false),
            wifi_dual_band_sync: bool_of(g("wifi_dual_band_sync"), false),
            wifi_5g_suffix: str_of(g("wifi_5g_suffix"), "-5G"),
            wifi_24g_enabled: bool_of(g("wifi_24g_enabled"), true),
            wifi_5g_enabled: bool_of(g("wifi_5g_enabled"), true),
            wifi_24g_ssid: str_of(g("wifi_24g_ssid"), "ZTE-MESH-2.4G"),
            wifi_24g_key: str_of(g("wifi_24g_key"), "zte123456"),
            wifi_5g_ssid: str_of(g("wifi_5g_ssid"), "ZTE-MESH-5G"),
            wifi_5g_key: str_of(g("wifi_5g_key"), "zte123456"),
            wifi_24g_hidden: bool_of(g("wifi_24g_hidden"), false),
            wifi_5g_hidden: bool_of(g("wifi_5g_hidden"), false),
            wifi_24g_security: str_of(g("wifi_24g_security"), "psk-mixed"),
            wifi_5g_security: str_of(g("wifi_5g_security"), "psk2"),
            wifi_24g_beacon_interval: int_of(g("wifi_24g_beacon_interval"), 100),
            wifi_5g_beacon_interval: int_of(g("wifi_5g_beacon_interval"), 100),
            wifi_24g_channel: int_of(g("wifi_24g_channel"), 0),
            wifi_5g_channel: int_of(g("wifi_5g_channel"), 0),
            // -1 = do not push power at all; 0..30 = dBm to apply.
            wifi_24g_tx_power: int_of(g("wifi_24g_tx_power"), 27).clamp(-1, 30),
            wifi_5g_tx_power: int_of(g("wifi_5g_tx_power"), 27).clamp(-1, 30),
            wifi_24g_acl_policy: str_of(g("wifi_24g_acl_policy"), ""),
            wifi_5g_acl_policy: str_of(g("wifi_5g_acl_policy"), ""),
            band_steer: bool_of(g("band_steer"), true),
            band_steer_rssi_24g: int_of(g("band_steer_rssi_24g"), -60),
            band_steer_rssi_5g: int_of(g("band_steer_rssi_5g"), -110),
            roam_rssi_24g: int_of(g("roam_rssi_24g"), -60),
            roam_rssi_5g: int_of(g("roam_rssi_5g"), -70),
            roam_force: bool_of(g("roam_force"), false),
            ban_minutes: int_of(g("ban_minutes"), 0),
            iface: str_of(g("iface"), "br-lan"),
            al_mac: str_of(g("al_mac"), "auto"),
            controller_model: str_of(g("controller_model"), "G100S-G-C"),
            controller_serial: str_of(g("controller_serial"), "ZTERUSTCTRL0001"),
            controller_ip: str_of(g("controller_ip"), "192.168.1.1"),
            announce_secs: int_of(g("announce_secs"), 30),
        };
        let mut c = Config { main: m, ..Default::default() };
        for s in doc.sections_of("ztemeshd_bss") {
            let get = |k: &str| s.options.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            c.bss.push(Bss {
                band: str_of(get("band"), "24g"),
                slot: int_of(get("slot"), 1) as u8,
                enabled: bool_of(get("enabled"), true),
                ssid: str_of(get("ssid"), ""),
                key: str_of(get("key"), ""),
                hidden: bool_of(get("hidden"), false),
                security: str_of(get("security"), "psk2"),
                acl_policy: str_of(get("acl_policy"), ""),
                access_minutes: int_of(get("access_minutes"), 0),
                force_wifi5: bool_of(get("force_wifi5"), false),
                local_bh: bool_of(get("local_bh"), true),
            });
        }
        for s in doc.sections_of("ztemeshd_acl") {
            let get = |k: &str| s.options.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            c.acl.push(AclRule {
                mac: str_of(get("mac"), ""),
                name: str_of(get("name"), ""),
                band: str_of(get("band"), ""),
                bss: str_of(get("bss"), ""),
                all_bss: bool_of(get("all_bss"), false),
            });
        }
        for s in doc.sections_of("ztemeshd_timer") {
            let get = |k: &str| s.options.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            let days = s.options.iter().filter(|(k, _)| k == "days").map(|(_, v)| v.clone()).collect::<Vec<_>>().join(" ");
            c.timer.push(Timer {
                start: str_of(get("start"), "23:00"),
                end: str_of(get("end"), "07:00"),
                days: if days.is_empty() { "mon tue wed thu fri sat sun".into() } else { days },
                scope: str_of(get("scope"), "all"),
            });
        }
        for s in doc.sections_of("ztemeshd_client") {
            let get = |k: &str| s.options.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            c.client.push(ClientAction { mac: str_of(get("mac"), ""), action: str_of(get("action"), "ban"), bssid: str_of(get("bssid"), ""), minutes: int_of(get("minutes"), 0), all_bss: bool_of(get("all_bss"), false) });
        }
        for s in doc.sections_of("ztemeshd_node") {
            let get = |k: &str| s.options.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.clone());
            c.node.push(NodeAlias { mac: str_of(get("mac"), ""), name: str_of(get("name"), "") });
        }
        c
    }

    /// Serialize back to UCI.  The `main` section keeps every option the LuCI form
    /// knows about, so a Save&Apply from the original page is lossless.
    pub fn to_uci(&self) -> UciDoc {
        let m = &self.main;
        let b = |v: bool| if v { "1" } else { "0" }.to_string();
        let kv = |k: &str, v: String| (k.to_string(), v);
        let mut main_opts = vec![
            kv("bridge", m.bridge.clone()),
            kv("mesh_role", m.mesh_role.clone()),
            kv("apply_local", b(m.apply_local)),
            kv("custom_4addr", b(m.custom_4addr)),
            kv("mesh_compatible", b(m.mesh_compatible)),
            kv("mlo_enable", b(m.mlo_enable)),
            kv("wifi_dual_band_sync", b(m.wifi_dual_band_sync)),
            kv("wifi_5g_suffix", m.wifi_5g_suffix.clone()),
            kv("wifi_24g_enabled", b(m.wifi_24g_enabled)),
            kv("wifi_5g_enabled", b(m.wifi_5g_enabled)),
            kv("wifi_24g_ssid", m.wifi_24g_ssid.clone()),
            kv("wifi_24g_key", m.wifi_24g_key.clone()),
            kv("wifi_5g_ssid", m.wifi_5g_ssid.clone()),
            kv("wifi_5g_key", m.wifi_5g_key.clone()),
            kv("wifi_24g_hidden", b(m.wifi_24g_hidden)),
            kv("wifi_5g_hidden", b(m.wifi_5g_hidden)),
            kv("wifi_24g_security", m.wifi_24g_security.clone()),
            kv("wifi_5g_security", m.wifi_5g_security.clone()),
            kv("wifi_24g_beacon_interval", m.wifi_24g_beacon_interval.to_string()),
            kv("wifi_5g_beacon_interval", m.wifi_5g_beacon_interval.to_string()),
            kv("wifi_24g_channel", m.wifi_24g_channel.to_string()),
            kv("wifi_5g_channel", m.wifi_5g_channel.to_string()),
            kv("wifi_24g_tx_power", m.wifi_24g_tx_power.to_string()),
            kv("wifi_5g_tx_power", m.wifi_5g_tx_power.to_string()),
            kv("wifi_24g_acl_policy", m.wifi_24g_acl_policy.clone()),
            kv("wifi_5g_acl_policy", m.wifi_5g_acl_policy.clone()),
            kv("band_steer", b(m.band_steer)),
            kv("band_steer_rssi_24g", m.band_steer_rssi_24g.to_string()),
            kv("band_steer_rssi_5g", m.band_steer_rssi_5g.to_string()),
            kv("roam_rssi_24g", m.roam_rssi_24g.to_string()),
            kv("roam_rssi_5g", m.roam_rssi_5g.to_string()),
            kv("roam_force", b(m.roam_force)),
            kv("ban_minutes", m.ban_minutes.to_string()),
            kv("iface", m.iface.clone()),
            kv("al_mac", m.al_mac.clone()),
            kv("controller_model", m.controller_model.clone()),
            kv("controller_serial", m.controller_serial.clone()),
            kv("controller_ip", m.controller_ip.clone()),
            kv("announce_secs", m.announce_secs.to_string()),
        ];
        main_opts.retain(|(k, v)| !v.is_empty() || k == "wifi_5g_ssid" || k == "wifi_5g_key" || k == "wifi_24g_acl_policy" || k == "wifi_5g_acl_policy");
        let mut doc = UciDoc { sections: vec![Section { kind: "ztemeshd".into(), name: Some("main".into()), options: main_opts }] };
        for x in &self.bss {
            doc.sections.push(Section {
                kind: "ztemeshd_bss".into(), name: None,
                options: vec![
                    kv("band", x.band.clone()), kv("slot", x.slot.to_string()),
                    kv("enabled", b(x.enabled)), kv("ssid", x.ssid.clone()),
                    kv("key", x.key.clone()), kv("hidden", b(x.hidden)),
                    kv("security", x.security.clone()), kv("acl_policy", x.acl_policy.clone()),
                    kv("access_minutes", x.access_minutes.to_string()),
                    kv("force_wifi5", b(x.force_wifi5)),
                    kv("local_bh", b(x.local_bh)),
                ],
            });
        }
        for x in &self.acl {
            doc.sections.push(Section {
                kind: "ztemeshd_acl".into(), name: None,
                options: vec![kv("mac", x.mac.clone()), kv("name", x.name.clone()),
                              kv("band", x.band.clone()), kv("bss", x.bss.clone()),
                              kv("all_bss", b(x.all_bss))],
            });
        }
        for x in &self.timer {
            let mut o = vec![kv("start", x.start.clone()), kv("end", x.end.clone())];
            for d in x.days.split_whitespace() { o.push(kv("days", d.to_string())); }
            o.push(kv("scope", x.scope.clone()));
            doc.sections.push(Section { kind: "ztemeshd_timer".into(), name: None, options: o });
        }
        for x in &self.client {
            doc.sections.push(Section {
                kind: "ztemeshd_client".into(), name: None,
                options: vec![kv("mac", x.mac.clone()), kv("action", x.action.clone()), kv("bssid", x.bssid.clone()), kv("minutes", x.minutes.to_string()), kv("all_bss", b(x.all_bss))],
            });
        }
        for x in &self.node {
            doc.sections.push(Section {
                kind: "ztemeshd_node".into(), name: None,
                options: vec![kv("mac", x.mac.clone()), kv("name", x.name.clone())],
            });
        }
        doc
    }

    /// Same shape as the C service's /run/ztemeshd/config validation.
    pub fn validate(&self) -> Result<(), String> {
        let m = &self.main;
        // Reject control characters before they reach UciDoc::render().  A
        // name/SSID coming from a 1905 frame must never be able to break out
        // of the quoted UCI value and inject extra options or sections.
        let mut text_fields = [&m.wifi_24g_ssid, &m.wifi_24g_key, &m.wifi_5g_ssid,
                           &m.wifi_5g_key, &m.wifi_5g_suffix, &m.bridge, &m.iface]
            .into_iter()
            .chain(self.bss.iter().map(|b| &b.ssid))
            .chain(self.acl.iter().map(|r| &r.name))
            .chain(self.node.iter().map(|n| &n.name));
        if text_fields.any(|s| s.chars().any(|c| c.is_control())) {
            return Err("configuration values must not contain control characters".into());
        }
        // Factory slot rule (confirmed 2026-12-12 from the real .4 controller):
        // extra BSS entries are positional (slot N -> Nth list in M2) but MAY
        // be spaced arbitrarily -- the factory itself runs 5G slot1 off, slot2
        // on, slot3 backhaul on.  An enabled slot needs a real SSID/key; a
        // disabled slot may be an empty placeholder (master emits role 0x10).
        // We no longer require a contiguous 1..k prefix: the master always
        // emits all four positional profiles, filling holes with disabled
        // placeholders, so a gap can never shift slot 3 into slot 2.
        for band_name in ["24g", "5g"] {
            for b in self.bss.iter().filter(|b| b.band == band_name) {
                if b.slot < 1 || b.slot > 3 {
                    return Err(format!("{} BSS slot must be 1..3", band_name));
                }
                if b.enabled && (b.ssid.is_empty() || b.key.len() < 8 || b.key.len() > 63) {
                    return Err(format!("{} BSS slot {} needs a real SSID and an 8..63 char key when enabled",
                                       band_name, b.slot));
                }
            }
        }
        if m.mesh_role != "master" && m.mesh_role != "slave" && m.mesh_role != "agent" {
            return Err("mesh_role must be master, slave or agent".into());
        }
        if m.wifi_24g_ssid.is_empty() || m.wifi_24g_ssid.len() > 31 {
            return Err("2.4 GHz SSID must be 1..31 characters".into());
        }
        if m.wifi_24g_key.len() < 8 || m.wifi_24g_key.len() > 63 {
            return Err("2.4 GHz key must be 8..63 characters".into());
        }
        if !m.wifi_5g_suffix.is_empty() && m.wifi_5g_suffix.len() > 8 {
            return Err("5 GHz suffix must be 1..8 characters".into());
        }
        // The 5 GHz pair was never validated: a 3-character key or a 40-byte
        // SSID went straight into the WSC M2 profile, where the child either
        // rejects the whole M2 or brings up a BSS nobody can join.  Skipped
        // when dual-band sync is on, because then the 5 GHz profile mirrors the
        // already-validated 2.4 GHz one.
        if !m.wifi_dual_band_sync {
            if !m.wifi_5g_ssid.is_empty() && m.wifi_5g_ssid.len() > 31 {
                return Err("5 GHz SSID must be 1..31 characters".into());
            }
            if m.wifi_5g_enabled && m.wifi_5g_security != "none"
                && (m.wifi_5g_key.len() < 8 || m.wifi_5g_key.len() > 63)
            {
                return Err("5 GHz key must be 8..63 characters".into());
            }
        }
        for s in [&m.wifi_24g_security, &m.wifi_5g_security] {
            if !["none", "psk2", "psk-mixed", "sae", "sae-mixed"].contains(&s.as_str()) {
                return Err(format!("unknown security mode {s}"));
            }
        }
        if !(20..=1000).contains(&m.wifi_24g_beacon_interval) || !(20..=1000).contains(&m.wifi_5g_beacon_interval) {
            return Err("beacon interval must be 20..1000".into());
        }
        if !(0..=13).contains(&m.wifi_24g_channel) { return Err("2.4 GHz channel must be 0..13".into()); }
        if m.wifi_5g_channel != 0 && !(36..=165).contains(&m.wifi_5g_channel) {
            return Err("5 GHz channel must be 0 or 36..165".into());
        }
        if !(-1..=30).contains(&m.wifi_24g_tx_power) || !(-1..=30).contains(&m.wifi_5g_tx_power) {
            return Err("tx power must be -1 (do not push) or 0..30 dBm".into());
        }
        for p in [&m.wifi_24g_acl_policy, &m.wifi_5g_acl_policy] {
            if !p.is_empty() && !["disabled", "ban", "allow"].contains(&p.as_str()) {
                return Err("acl_policy must be disabled|ban|allow".into());
            }
        }
        if !(0..=1440).contains(&m.ban_minutes) { return Err("ban_minutes must be 0..1440".into()); }
        if self.bss.len() > 6 { return Err("at most 6 extra networks".into()); }
        let mut used: Vec<(String, u8)> = Vec::new();
        for x in &self.bss {
            if x.band != "24g" && x.band != "5g" { return Err("bss band must be 24g or 5g".into()); }
            if !(1..=3).contains(&x.slot) { return Err("bss slot must be 1..3".into()); }
            // Only enabled slots need real SSID/key; disabled placeholders are
            // allowed (master emits them as role 0x10 to switch the slot off).
            if x.enabled {
                if x.ssid.is_empty() || x.ssid.len() > 31 { return Err("bss SSID must be 1..31 characters".into()); }
                if x.key.len() < 8 || x.key.len() > 63 { return Err("bss key must be 8..63 characters".into()); }
            }
            used.push((x.band.clone(), x.slot));
        }
        // Gaps are legal (factory runs 5G 1=off 2=on 3=on); only duplicate
        // slots on the same band are rejected.
        for band in ["24g", "5g"] {
            let mut slots: Vec<u8> = used.iter().filter(|(b, _)| b == band).map(|(_, s)| *s).collect();
            slots.sort();
            slots.dedup();
            if slots.len() != used.iter().filter(|(b, _)| b == band).count() {
                return Err(format!("{band} has duplicate slot entries"));
            }
        }
        if self.acl.len() > 16 { return Err("at most 16 ACL rules".into()); }
        // The rule name is written verbatim into ZTE vendor sub-TLV 0x15, whose
        // enclosing vendor TLV has a one-byte length.  An unbounded name could
        // push the reply past what the child accepts, so cap it here rather
        // than letting `Frame::bytes()` truncate the frame after the fact.
        for r in &self.acl {
            if r.name.len() > 32 {
                return Err(format!("ACL rule name must be at most 32 characters (got {})", r.name.len()));
            }
        }
        if self.client.len() > 8 { return Err("at most 8 client actions".into()); }
        if self.timer.len() > 8 { return Err("at most 8 timers".into()); }
        Ok(())
    }
}

// ------------------------------------------------------------ JSON (Web UI / API)

impl Bss {
    pub fn to_json(&self) -> Value {
        crate::obj! {
            "band" => self.band, "slot" => self.slot, "enabled" => self.enabled,
            "ssid" => self.ssid, "key" => self.key, "hidden" => self.hidden,
            "security" => self.security, "acl_policy" => self.acl_policy,
            "access_minutes" => self.access_minutes, "force_wifi5" => self.force_wifi5,
            "local_bh" => self.local_bh
        }
    }
    fn from_json(v: &Value) -> Bss {
        Bss {
            band: json::gs(v, "band", "24g"),
            slot: json::gi(v, "slot", 1) as u8,
            enabled: json::gb(v, "enabled", true),
            ssid: json::gs(v, "ssid", ""),
            key: json::gs(v, "key", ""),
            hidden: json::gb(v, "hidden", false),
            security: json::gs(v, "security", "psk2"),
            acl_policy: json::gs(v, "acl_policy", ""),
            access_minutes: json::gi(v, "access_minutes", 0),
            force_wifi5: json::gb(v, "force_wifi5", false),
            local_bh: json::gb(v, "local_bh", true),
        }
    }
}
impl AclRule {
    pub fn to_json(&self) -> Value {
        crate::obj! { "mac" => self.mac, "name" => self.name, "band" => self.band,
                      "bss" => self.bss, "all_bss" => self.all_bss }
    }
    fn from_json(v: &Value) -> AclRule {
        AclRule {
            mac: json::gs(v, "mac", ""), name: json::gs(v, "name", ""),
            band: json::gs(v, "band", ""), bss: json::gs(v, "bss", ""),
            all_bss: json::gb(v, "all_bss", false),
        }
    }
}
impl Timer {
    pub fn to_json(&self) -> Value {
        crate::obj! { "start" => self.start, "end" => self.end, "days" => self.days, "scope" => self.scope }
    }
    fn from_json(v: &Value) -> Timer {
        Timer {
            start: json::gs(v, "start", "23:00"), end: json::gs(v, "end", "07:00"),
            days: json::gs(v, "days", "mon tue wed thu fri sat sun"),
            scope: json::gs(v, "scope", "all"),
        }
    }
}
impl ClientAction {
    pub fn to_json(&self) -> Value {
        crate::obj! { "mac" => self.mac, "action" => self.action, "bssid" => self.bssid, "minutes" => self.minutes, "all_bss" => self.all_bss }
    }
    fn from_json(v: &Value) -> ClientAction {
        ClientAction { mac: json::gs(v, "mac", ""), action: json::gs(v, "action", "ban"), bssid: json::gs(v, "bssid", ""), minutes: json::gi(v, "minutes", 0), all_bss: json::gb(v, "all_bss", false) }
    }
}
impl NodeAlias {
    pub fn to_json(&self) -> Value {
        crate::obj! { "mac" => self.mac, "name" => self.name }
    }
    fn from_json(v: &Value) -> NodeAlias {
        NodeAlias { mac: json::gs(v, "mac", ""), name: json::gs(v, "name", "") }
    }
}

impl Main {
    /// The bridge whose forwarding table is scanned for terminals.
    ///
    /// `bridge` and `iface` are two options for what is normally the same
    /// device: `iface` is where AF_PACKET binds, `bridge` is whose FDB
    /// `hosts::scan()` reads.  LuCI only ever exposed `iface`, so every config
    /// on the box still carries the built-in `bridge = br-lan` even when the
    /// user repointed `iface` — and terminal discovery silently kept scanning
    /// `br-lan`, which is why terminals showed up under the wrong node.
    ///
    /// An **untouched** `bridge` (empty, or still the built-in default while
    /// `iface` points somewhere else) therefore follows `iface`.  Any other
    /// value is an explicit choice and wins.
    pub fn scan_bridge(&self) -> String {
        const DEFAULT: &str = "br-lan";
        let b = self.bridge.trim();
        let i = self.iface.trim();
        let untouched = b.is_empty() || (b == DEFAULT && !i.is_empty() && i != DEFAULT);
        if !untouched { return b.to_string(); }
        if !i.is_empty() { return i.to_string(); }
        if !b.is_empty() { return b.to_string(); }
        DEFAULT.to_string()
    }

    pub fn to_json(&self) -> Value {
        crate::obj! {
            "bridge" => self.bridge,
            "mesh_role" => self.mesh_role, "apply_local" => self.apply_local,
            "custom_4addr" => self.custom_4addr,
            "mesh_compatible" => self.mesh_compatible, "mlo_enable" => self.mlo_enable,
            "wifi_dual_band_sync" => self.wifi_dual_band_sync,
            "wifi_5g_suffix" => self.wifi_5g_suffix,
            "wifi_24g_enabled" => self.wifi_24g_enabled, "wifi_5g_enabled" => self.wifi_5g_enabled,
            "wifi_24g_ssid" => self.wifi_24g_ssid, "wifi_24g_key" => self.wifi_24g_key,
            "wifi_5g_ssid" => self.wifi_5g_ssid, "wifi_5g_key" => self.wifi_5g_key,
            "wifi_24g_hidden" => self.wifi_24g_hidden, "wifi_5g_hidden" => self.wifi_5g_hidden,
            "wifi_24g_security" => self.wifi_24g_security, "wifi_5g_security" => self.wifi_5g_security,
            "wifi_24g_beacon_interval" => self.wifi_24g_beacon_interval,
            "wifi_5g_beacon_interval" => self.wifi_5g_beacon_interval,
            "wifi_24g_channel" => self.wifi_24g_channel, "wifi_5g_channel" => self.wifi_5g_channel,
            "wifi_24g_tx_power" => self.wifi_24g_tx_power, "wifi_5g_tx_power" => self.wifi_5g_tx_power,
            "wifi_24g_acl_policy" => self.wifi_24g_acl_policy,
            "wifi_5g_acl_policy" => self.wifi_5g_acl_policy,
            "band_steer" => self.band_steer,
            "band_steer_rssi_24g" => self.band_steer_rssi_24g,
            "band_steer_rssi_5g" => self.band_steer_rssi_5g,
            "roam_rssi_24g" => self.roam_rssi_24g, "roam_rssi_5g" => self.roam_rssi_5g,
            "roam_force" => self.roam_force, "ban_minutes" => self.ban_minutes,
            "iface" => self.iface, "al_mac" => self.al_mac,
            "controller_model" => self.controller_model,
            "controller_serial" => self.controller_serial,
            "controller_ip" => self.controller_ip,
            "announce_secs" => self.announce_secs
        }
    }
}

impl Config {
    pub fn to_json(&self) -> Value {
        crate::obj! {
            "main" => self.main.to_json(),
            "bss" => self.bss.iter().map(Bss::to_json).collect::<Vec<_>>(),
            "acl" => self.acl.iter().map(AclRule::to_json).collect::<Vec<_>>(),
            "timer" => self.timer.iter().map(Timer::to_json).collect::<Vec<_>>(),
            "client" => self.client.iter().map(ClientAction::to_json).collect::<Vec<_>>(),
            "node" => self.node.iter().map(NodeAlias::to_json).collect::<Vec<_>>()
        }
    }

    pub fn from_json(v: &Value) -> Config {
        let d = Main::default();
        let m = v.get("main").cloned().unwrap_or(Value::Null);
        let main = Main {
            bridge: json::gs(&m, "bridge", &d.bridge),
            mesh_role: json::gs(&m, "mesh_role", "master"),
            apply_local: json::gb(&m, "apply_local", false),
            custom_4addr: json::gb(&m, "custom_4addr", false),
            mesh_compatible: json::gb(&m, "mesh_compatible", true),
            mlo_enable: json::gb(&m, "mlo_enable", false),
            wifi_dual_band_sync: json::gb(&m, "wifi_dual_band_sync", false),
            wifi_5g_suffix: json::gs(&m, "wifi_5g_suffix", "-5G"),
            wifi_24g_enabled: json::gb(&m, "wifi_24g_enabled", true),
            wifi_5g_enabled: json::gb(&m, "wifi_5g_enabled", true),
            wifi_24g_ssid: json::gs(&m, "wifi_24g_ssid", "ZTE-MESH-2.4G"),
            wifi_24g_key: json::gs(&m, "wifi_24g_key", "zte123456"),
            wifi_5g_ssid: json::gs(&m, "wifi_5g_ssid", "ZTE-MESH-5G"),
            wifi_5g_key: json::gs(&m, "wifi_5g_key", "zte123456"),
            wifi_24g_hidden: json::gb(&m, "wifi_24g_hidden", false),
            wifi_5g_hidden: json::gb(&m, "wifi_5g_hidden", false),
            wifi_24g_security: json::gs(&m, "wifi_24g_security", "psk-mixed"),
            wifi_5g_security: json::gs(&m, "wifi_5g_security", "psk2"),
            wifi_24g_beacon_interval: json::gi(&m, "wifi_24g_beacon_interval", 100),
            wifi_5g_beacon_interval: json::gi(&m, "wifi_5g_beacon_interval", 100),
            wifi_24g_channel: json::gi(&m, "wifi_24g_channel", 0),
            wifi_5g_channel: json::gi(&m, "wifi_5g_channel", 0),
            wifi_24g_tx_power: json::gi(&m, "wifi_24g_tx_power", 27).clamp(-1, 30),
            wifi_5g_tx_power: json::gi(&m, "wifi_5g_tx_power", 27).clamp(-1, 30),
            wifi_24g_acl_policy: json::gs(&m, "wifi_24g_acl_policy", ""),
            wifi_5g_acl_policy: json::gs(&m, "wifi_5g_acl_policy", ""),
            band_steer: json::gb(&m, "band_steer", true),
            band_steer_rssi_24g: json::gi(&m, "band_steer_rssi_24g", -60),
            band_steer_rssi_5g: json::gi(&m, "band_steer_rssi_5g", -110),
            roam_rssi_24g: json::gi(&m, "roam_rssi_24g", -60),
            roam_rssi_5g: json::gi(&m, "roam_rssi_5g", -70),
            roam_force: json::gb(&m, "roam_force", false),
            ban_minutes: json::gi(&m, "ban_minutes", 0),
            iface: json::gs(&m, "iface", "br-lan"),
            al_mac: json::gs(&m, "al_mac", "auto"),
            controller_model: json::gs(&m, "controller_model", "G100S-G-C"),
            controller_serial: json::gs(&m, "controller_serial", "ZTERUSTCTRL0001"),
            controller_ip: json::gs(&m, "controller_ip", "192.168.1.1"),
            announce_secs: json::gi(&m, "announce_secs", 30),
        };
        Config {
            main,
            bss: json::ga(v, "bss").iter().map(Bss::from_json).collect(),
            acl: json::ga(v, "acl").iter().map(AclRule::from_json).collect(),
            timer: json::ga(v, "timer").iter().map(Timer::from_json).collect(),
            client: json::ga(v, "client").iter().map(ClientAction::from_json).collect(),
            node: json::ga(v, "node").iter().map(NodeAlias::from_json).collect(),
        }
    }
}
