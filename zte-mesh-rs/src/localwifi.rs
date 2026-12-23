//! Local Wi-Fi ("broadcast the mesh SSID on this box as well" / `apply_local`).
//!
//! Layout is fixed: every radio always has FOUR slots, in this order
//!
//! | slot | role     | 2.4G default name | 5G default name |
//! |------|----------|-------------------|-----------------|
//! | 0    | main     | `SSID24-0`        | `SSID5-0`       |
//! | 1    | spare    | `SSID24-1`        | `SSID5-1`       |
//! | 2    | guest    | `SSID24-2`        | `SSID5-2`       |
//! | 3    | backhaul | `SSID24-3`        | `SSID5-3`       |
//!
//! A slot that has a profile is written exactly as configured.  A slot with no
//! profile (or a disabled one) keeps the default name above, open encryption
//! (`none`) and `disabled=1`, so the position is reserved but never broadcast.
//!
//! On every apply we first detect what the radios currently expose: the BSS we
//! own (`ztelocal_<band>_<slot>`) are reconciled against this fixed layout.
//!
//! **Mesh has priority over the box's own APs.**  A radio only allows a few AP
//! interfaces (`#{ AP } <= N` in `iw list`), and the four mesh positions must
//! win that budget.  So the first time we take over, the box's own AP sections
//! (`default_radio0`, `wifinet2`, ...) are copied to
//! `/etc/zte-mesh/local-ap-backup.json` and then removed, freeing every AP slot
//! for the mesh layout.  `apply_local=0` restores them verbatim and drops our
//! slots again, so turning the feature off really puts the box back the way it
//! was.
//!
//! **Rebuild, don't patch.**  As soon as the profile differs from what UCI
//! holds (typically the user edited the mesh SSID), every slot we own is
//! dropped and the whole fixed layout is re-created from scratch in one go.
//! Editing options in place looked cheaper but repeatedly left UCI deltas and
//! stale `hostapd-phyN.conf` behind (renamed SSID still on air, half the BSS
//! missing).  A clean delete + rebuild makes the on-air result a pure function
//! of the profile.
//!
//! Note: these four positions are the *local* ordering.  The ZTE vendor slot
//! numbering pushed to the agents stays as the firmware defines it
//! (1 = guest, 2 = spare, 3 = hidden backhaul).
//!
//! **Multi-AP marking (AP side).**  hostapd's `multi_ap` is a bitmap:
//! `1 = backhaul BSS`, `2 = fronthaul BSS`, `3 = both` (`BACKHAUL_BSS` /
//! `FRONTHAUL_BSS` in `src/ap/ap_config.h`).  OpenWrt's `ap.uc` passes the UCI
//! value straight through.  Only the hidden backhaul slot is tagged (`1`):
//! the Multi-AP Backhaul BSS flag in its beacon is what tells a ZTE child that
//! this BSS is its wireless backhaul target, so the child associates with the
//! Multi-AP IE and uses 4-address (WDS) frames.  Without the tag the G1612
//! falls back to a plain 3-address client association and hostapd never builds
//! the `phyN-apN.staN` AP_VLAN port (measured 2026-12-23 on the updated wifi
//! stack).  Fronthaul slots stay untagged; `multi_ap=2` is not needed for the
//! backhaul data path.

use crate::uci::Config;
use std::time::Duration;

const PREFIX: &str = "ztelocal_";
const BANDS: [&str; 2] = ["24g", "5g"];
/// Sections a previous single-AP build injected and that break hostapd.
const LEGACY: [&str; 2] = ["zte_mesh_local", "zte_mesh_local5"];
const BACKUP: &str = "/run/ztemeshd/local-wifi.bak";
/// Where the box's own AP sections are parked while mesh owns the radios.
const AP_BACKUP: &str = "/etc/zte-mesh/local-ap-backup.json";

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{cmd}: exit {:?}: {}", out.status.code(),
                           String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Parse `uci show wireless` into (section, type, options).
fn parse_uci_show(text: &str) -> Vec<(String, String, Vec<(String, String)>)> {
    let mut out: Vec<(String, String, Vec<(String, String)>)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("wireless.") {
            continue;
        }
        let (key, val) = match line.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let val = val.trim().trim_matches('\'');
        let path = &key["wireless.".len()..];
        match path.split_once('.') {
            None => out.push((path.to_string(), val.to_string(), Vec::new())),
            Some((name, opt)) => {
                if let Some(sec) = out.iter_mut().find(|s| s.0 == name) {
                    sec.2.push((opt.to_string(), val.to_string()));
                }
            }
        }
    }
    out
}

fn opt_of(sec: &(String, String, Vec<(String, String)>), key: &str) -> String {
    sec.2.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap_or_default()
}

fn is_5g(sec: &(String, String, Vec<(String, String)>)) -> bool {
    let band = opt_of(sec, "band");
    let hw = opt_of(sec, "hwmode");
    band == "5g" || hw.contains("11a")
}

fn norm_sec(s: &str) -> String {
    match s {
        "none" => "none".into(),
        "psk2" => "psk2".into(),
        "psk-mixed" => "psk-mixed".into(),
        "sae" => "sae".into(),
        "sae-mixed" => "sae-mixed".into(),
        _ => "psk2".into(),
    }
}

/// How many AP interfaces does this box allow per radio?  Parsed from
/// `iw list` (`#{ AP } <= N`); falls back to 1 when the line is missing.
fn ap_limit() -> usize {
    let text = run("iw", &["list"]).unwrap_or_default();
    let mut best = 0usize;
    for line in text.lines() {
        let l = line.trim();
        if !l.starts_with('*') {
            continue;
        }
        let Some(idx) = l.find("#{ AP }") else { continue };
        let rest = &l[idx + "#{ AP }".len()..];
        let Some(pos) = rest.find("<=") else { continue };
        let num: String = rest[pos + 2..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(n) = num.parse::<usize>() {
            best = best.max(n);
        }
    }
    if best == 0 {
        1
    } else {
        best
    }
}

fn radio_of(sections: &[(String, String, Vec<(String, String)>)], band: &str) -> Option<String> {
    sections
        .iter()
        .find(|s| s.1 == "wifi-device" && ((band == "5g") == is_5g(s)))
        .map(|s| s.0.clone())
}

/// AP interfaces on a radio that this module does not own.
fn ap_count(sections: &[(String, String, Vec<(String, String)>)], radio: &str) -> usize {
    sections
        .iter()
        .filter(|s| {
            s.1 == "wifi-iface"
                && opt_of(s, "mode") == "ap"
                && opt_of(s, "device") == radio
                && !s.0.starts_with(PREFIX)
        })
        .count()
}

fn reload_wifi() -> Result<(), String> {
    run("uci", &["commit", "wireless"]).map_err(|e| format!("uci commit wireless: {e}"))?;
    run("/sbin/wifi", &["reload"]).map_err(|e| format!("wifi reload: {e}"))?;
    Ok(())
}

/// Commit once, then reload + poll until every enabled SSID is really on air.
/// `wifi reload` returns before hostapd rebuilds its per-phy config, so a single
/// call can leave a half-written `hostapd-phyN.conf`; retry a couple of times.
fn bring_up(enabled: &[String], notes: &mut Vec<String>) -> Result<(), String> {
    run("uci", &["commit", "wireless"]).map_err(|e| format!("uci commit wireless: {e}"))?;
    for attempt in 0..3 {
        run("/sbin/wifi", &["reload"]).map_err(|e| format!("wifi reload: {e}"))?;
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(500));
        }
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(300));
            let now = on_air_ssids();
            if enabled.iter().all(|s| now.iter().any(|x| x == s)) {
                notes.push(format!("wifi reload (attempt {})", attempt + 1));
                return Ok(());
            }
        }
    }
    notes.push("wifi reload: slots still missing after 3 attempts".into());
    Ok(())
}

/// SSIDs of every AP interface the driver currently has up.
fn on_air_ssids() -> Vec<String> {
    let text = run("iw", &["dev"]).unwrap_or_default();
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("ssid ").map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .collect()
}

/// Remove leftover takeover backup from the single-AP era.
fn restore_backup(notes: &mut Vec<String>) -> bool {
    if let Ok(text) = std::fs::read_to_string(BACKUP) {
        if let Ok(crate::json::Value::Obj(map)) = crate::json::parse(text.trim()) {
            for (sec, v) in map.iter() {
                let items = match v {
                    crate::json::Value::Obj(o) => o,
                    _ => continue,
                };
                for (k, val) in items.iter() {
                    let val = match val {
                        crate::json::Value::Str(s) => s.clone(),
                        other => crate::json::stringify(other),
                    };
                    let _ = run("uci", &["set", &format!("wireless.{sec}.{k}={val}")]);
                }
                notes.push(format!("{sec}: restored"));
            }
            let _ = std::fs::remove_file(BACKUP);
            return true;
        }
    }
    false
}

/// The box's own AP interfaces on the radios we manage: every `mode=ap`
/// section that is not one of our slots.
fn own_aps(sections: &[(String, String, Vec<(String, String)>)] ) -> Vec<String> {
    let radios: Vec<String> = BANDS.iter().filter_map(|b| radio_of(sections, b)).collect();
    sections
        .iter()
        .filter(|s| {
            s.1 == "wifi-iface"
                && opt_of(s, "mode") == "ap"
                && !s.0.starts_with(PREFIX)
                && radios.iter().any(|r| r == &opt_of(s, "device"))
        })
        .map(|s| s.0.clone())
        .collect()
}

/// Park the box's own AP sections in `AP_BACKUP` (once), so they can be put
/// back when `apply_local` is turned off.  Returns how many were saved.
fn backup_own_aps(sections: &[(String, String, Vec<(String, String)>)] ) -> usize {
    use std::collections::BTreeMap;
    if std::path::Path::new(AP_BACKUP).exists() {
        return 0;
    }
    let own = own_aps(sections);
    if own.is_empty() {
        return 0;
    }
    let mut out: BTreeMap<String, crate::json::Value> = BTreeMap::new();
    for sec in &own {
        let Some(src) = sections.iter().find(|s| &s.0 == sec) else { continue };
        let mut opts: BTreeMap<String, crate::json::Value> = BTreeMap::new();
        for (k, v) in &src.2 {
            opts.insert(k.clone(), crate::json::Value::Str(v.clone()));
        }
        out.insert(sec.clone(), crate::json::Value::Obj(opts));
    }
    if let Some(dir) = std::path::Path::new(AP_BACKUP).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(AP_BACKUP, crate::json::stringify(&crate::json::Value::Obj(out)));
    own.len()
}

/// Write the parked own-AP sections back.  Returns how many were restored.
fn restore_own_aps(notes: &mut Vec<String>) -> usize {
    let Ok(text) = std::fs::read_to_string(AP_BACKUP) else {
        return 0;
    };
    let Ok(crate::json::Value::Obj(map)) = crate::json::parse(text.trim()) else {
        return 0;
    };
    let mut n = 0;
    for (sec, v) in map.iter() {
        let crate::json::Value::Obj(opts) = v else { continue };
        let _ = run("uci", &["set", &format!("wireless.{sec}=wifi-iface")]);
        for (k, val) in opts.iter() {
            let val = match val {
                crate::json::Value::Str(s) => s.clone(),
                other => crate::json::stringify(other),
            };
            let _ = run("uci", &["set", &format!("wireless.{sec}.{k}={val}")]);
        }
        n += 1;
    }
    if n > 0 {
        notes.push(format!("{n} own AP restored from {AP_BACKUP}"));
    }
    n
}

#[derive(Clone)]
struct SlotCfg {
    ssid: String,
    key: String,
    security: String,
    hidden: bool,
}

struct SlotPlan {
    band: &'static str,
    idx: u8,
    role: &'static str,
    default_name: String,
    cfg: Option<SlotCfg>,
    /// (macfilter, maclist) derived from the config's ACL policy/rules.
    acl: (String, Vec<String>),
}

impl SlotPlan {
    fn section(&self) -> String {
        format!("{PREFIX}{}_{}", self.band, self.idx)
    }
}

/// 802.11k/v options written to every locally-managed AP (wifi-iface) when
/// this controller takes over the box's own Wi-Fi.
///
/// OpenWrt's `/lib/netifd/hostapd.sh` maps these UCI keys into hostapd:
///   * `ieee80211k=1`      -> 802.11k Radio Resource Measurement; hostapd.sh
///                            then defaults `rrm_neighbor_report=1` and
///                            `rrm_beacon_report=1` (neighbor/beacon reports).
///   * `bss_transition=1`  -> 802.11v BSS Transition Management (BTM).
///   * `wnm_sleep_mode=1`  -> 802.11v Wireless Network Management.
/// This firmware's hostapd.sh has no standalone `ieee80211v` switch; 802.11v
/// is expressed through bss_transition + wnm_sleep_mode.  802.11r (FT) is
/// intentionally NOT set here: it changes key management / association and
/// is outside the requested k/v scope.
pub fn kv_opts() -> [(&'static str, &'static str); 3] {
    [("ieee80211k", "1"), ("bss_transition", "1"), ("wnm_sleep_mode", "1")]
}

/// What one slot must look like in UCI.
struct Target {
    sec: String,
    band: &'static str,
    idx: u8,
    role: &'static str,
    ssid: String,
    on: bool,
    opts: Vec<(&'static str, String)>,
    /// (macfilter, maclist) to apply to this slot.  Both are written via
    /// dedicated `uci add_list` calls, not through `opts`.
    acl: (String, Vec<String>),
}

impl Target {
    fn label(&self) -> String {
        format!("{} slot{} ({})", self.band, self.idx, self.role)
    }
}

/// Local slot index (0 main / 1 spare / 2 guest / 3 backhaul) -> ZTE slot
/// number used by Bss.slot and by `zte_mesh_acl.bss`.  This mirrors the engine's
/// ACD class-1/class-2 encoding so the ACL we enforce on our own APs matches
/// exactly what we tell ZTE child agents over 0x0004.
/// hostapd per-BSS Multi-AP flag.  Only the hidden backhaul slot carries it
/// (`1 = backhaul BSS`): the beacon's Multi-AP Backhaul BSS flag makes a ZTE
/// child associate as a 4-address backhaul STA, which makes hostapd create
/// and bridge the `.staN` AP_VLAN port.  Fronthaul roles stay untagged.
pub(crate) fn multi_ap_value(role: &str) -> Option<&'static str> {
    if role == "backhaul" { Some("1") } else { None }
}

pub(crate) fn zte_slot_of(local_idx: u8) -> u8 {
    match local_idx {
        0 => 0, // main
        1 => 2, // spare  = ZTE slot 2
        2 => 1, // guest  = ZTE slot 1
        3 => 3, // hidden backhaul
        _ => 3,
    }
}

/// ACL policy for one local slot, using the same precedence as the engine's
/// ACD class-1 reply: the band's main SSID uses `wifi_<band>_acl_policy`, every
/// other slot uses the matching Bss.acl_policy.  Returns "ban", "allow", or ""
/// (off).  "" and "disabled" both mean no filtering.
fn acl_policy_of(cfg: &Config, band: &str, local_idx: u8) -> String {
    let slot = zte_slot_of(local_idx);
    let raw = if slot == 0 {
        if band == "5g" { cfg.main.wifi_5g_acl_policy.clone() }
        else { cfg.main.wifi_24g_acl_policy.clone() }
    } else {
        cfg.bss.iter().find(|b| b.band == band && b.slot == slot)
            .map(|b| b.acl_policy.clone()).unwrap_or_default()
    };
    match raw.as_str() {
        "ban" | "allow" => raw,
        _ => String::new(),
    }
}

/// UCI values for a slot's MAC filter.  `ban` denies the listed MACs, `allow`
/// permits only the listed MACs, anything else disables filtering entirely.
/// Returns (macfilter, maclist).  The backhaul slot is never filtered: blocking
/// the 4-address backhaul BSS would tear the mesh link down.
pub(crate) fn acl_for_slot(cfg: &Config, band: &str, local_idx: u8) -> (String, Vec<String>) {
    if local_idx == 3 {
        return (String::new(), Vec::new());
    }
    let policy = acl_policy_of(cfg, band, local_idx);
    if policy.is_empty() {
        return (String::new(), Vec::new());
    }
    let slot = zte_slot_of(local_idx);
    let mut macs: Vec<String> = Vec::new();
    for rule in &cfg.acl {
        if !rule.band.is_empty() && rule.band != band { continue; }
        // Same slot expansion as engine.rs ACD class-2: all_bss covers slots
        // 0..=2 (fronthaul only), otherwise the rule names one ZTE slot.
        let applies = if rule.all_bss {
            slot <= 2
        } else {
            rule.bss.parse::<u8>().unwrap_or(0).min(3) == slot
        };
        if !applies { continue; }
        let mac = rule.mac.trim().to_lowercase();
        let octets: Vec<&str> = mac.split(':').collect();
        if octets.len() != 6 || octets.iter().any(|o| o.len() != 2 || !o.chars().all(|c| c.is_ascii_hexdigit())) {
            continue;
        }
        if !macs.contains(&mac) { macs.push(mac); }
    }
    // An empty list must disable filtering completely: an "allow" filter with
    // no MACs would lock every station out, and a "deny" filter with no MACs
    // would leave a stale macaddr_acl in hostapd.  Clearing both is the safe
    // and clean representation of "no ACL on this slot".
    if macs.is_empty() {
        return (String::new(), Vec::new());
    }
    let filter = if policy == "allow" { "allow" } else { "deny" };
    (filter.to_string(), macs)
}

/// Fixed four slots per band.  `bss` entries are matched by ZTE slot number:
/// 2 = spare (local position 1), 1 = guest (local position 2), 3 = hidden
/// backhaul (local position 3).
fn slot_plans(cfg: &Config) -> Vec<SlotPlan> {
    let m = &cfg.main;
    let ssid5 = if m.wifi_dual_band_sync {
        m.wifi_24g_ssid.clone()
    } else if !m.wifi_5g_ssid.is_empty() {
        m.wifi_5g_ssid.clone()
    } else {
        format!("{}{}", m.wifi_24g_ssid, m.wifi_5g_suffix)
    };
    let key5 = if m.wifi_dual_band_sync || m.wifi_5g_key.is_empty() {
        m.wifi_24g_key.clone()
    } else {
        m.wifi_5g_key.clone()
    };
    let sec5 = if m.wifi_dual_band_sync {
        m.wifi_24g_security.clone()
    } else {
        m.wifi_5g_security.clone()
    };
    let hid5 = if m.wifi_dual_band_sync { m.wifi_24g_hidden } else { m.wifi_5g_hidden };

    let by_slot = |band: &str, slot: u8| -> Option<SlotCfg> {
        cfg.bss
            .iter()
            .find(|b| {
                b.band == band && b.slot == slot && b.enabled && !b.ssid.is_empty()
                    // The backhaul slot is still announced to children over
                    // M2, but is only created on THIS box when local_bh is on.
                    // Turning it off avoids running a local 4addr BSS on
                    // firmware whose WFO path faults on association.
                    && (slot != 3 || b.local_bh)
            })
            .map(|b| SlotCfg {
                ssid: b.ssid.clone(),
                key: b.key.clone(),
                security: norm_sec(&b.security),
                hidden: b.hidden,
            })
    };

    let acl_cfg = cfg;
    let mut out = Vec::new();
    for band in BANDS {
        let main = if band == "24g" {
            if m.wifi_24g_enabled && !m.wifi_24g_ssid.is_empty() {
                Some(SlotCfg {
                    ssid: m.wifi_24g_ssid.clone(),
                    key: m.wifi_24g_key.clone(),
                    security: norm_sec(&m.wifi_24g_security),
                    hidden: m.wifi_24g_hidden,
                })
            } else {
                None
            }
        } else if m.wifi_5g_enabled && !ssid5.is_empty() {
            Some(SlotCfg {
                ssid: ssid5.clone(),
                key: key5.clone(),
                security: norm_sec(&sec5),
                hidden: hid5,
            })
        } else {
            None
        };
        let roles = [
            ("main", 0u8, main),
            ("spare", 1u8, by_slot(band, 2)),
            ("guest", 2u8, by_slot(band, 1)),
            ("backhaul", 3u8, by_slot(band, 3)),
        ];
        for (role, idx, cfg) in roles {
            let acl = acl_for_slot(acl_cfg, band, idx);
            out.push(SlotPlan {
                band,
                idx,
                role,
                default_name: format!("SSID{}-{}", if band == "5g" { "5" } else { "24" }, idx),
                cfg,
                acl,
            });
        }
    }
    out
}

/// Read a UCI list option, e.g. `wireless.X.maclist='aa:bb' 'cc:dd'`.  The
/// generic `parse_uci_show` keeps the whole quoted tail as one value, so split
/// it into individual entries here.  Returned MACs are lower-cased.
fn maclist_of(sec: &(String, String, Vec<(String, String)>), key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in &sec.2 {
        if k != key { continue; }
        for tok in v.split(|c: char| c == '\'' || c.is_whitespace()) {
            let m = tok.trim().to_lowercase();
            if m.contains(':') && !m.is_empty() { out.push(m); }
        }
    }
    out
}

/// Does UCI already describe this slot exactly as we want it?
fn slot_matches(sections: &[(String, String, Vec<(String, String)>)], t: &Target) -> bool {
    let Some(sec) = sections.iter().find(|s| s.0 == t.sec) else {
        return false;
    };
    if sec.1 != "wifi-iface" {
        return false;
    }
    for (k, v) in &t.opts {
        if opt_of(sec, k) != *v {
            return false;
        }
    }
    // A leftover key on an open/disabled slot is also a mismatch.
    let want_key = t.opts.iter().any(|(k, _)| *k == "key");
    if !want_key && !opt_of(sec, "key").is_empty() {
        return false;
    }
    // Keys this module owns outright must match in both directions.  Subset
    // comparison alone would let a stale `wds=1` survive on a front slot, and
    // hostapd would keep trying to build a 4-address port there.  Only the
    // backhaul slot carries `wds=1` and `multi_ap=1` (system-managed 4addr
    // backhaul BSS); front slots must have both cleared.
    for k in ["wds", "multi_ap"] {
        let want = t.opts.iter().find(|(kk, _)| *kk == k)
            .map(|(_, v)| v.clone()).unwrap_or_default();
        if opt_of(sec, k) != want {
            return false;
        }
    }
    // MAC ACL: both the filter mode and the exact MAC set must match.  An
    // empty filter means no filtering at all, and any leftover macfilter /
    // maclist options are a mismatch so they get cleared on rebuild.
    let want_filter = t.acl.0.clone();
    if opt_of(sec, "macfilter") != want_filter {
        return false;
    }
    let want_macs = t.acl.1.clone();
    let have_macs = maclist_of(sec, "maclist");
    if have_macs.len() != want_macs.len()
        || !want_macs.iter().all(|m| have_macs.contains(m)) {
        return false;
    }
    true
}

pub fn apply(cfg: &Config) -> Result<String, String> {
    let m = &cfg.main;
    let show = run("uci", &["show", "wireless"]).map_err(|e| format!("uci show wireless: {e}"))?;
    if show.trim().is_empty() {
        return Err("uci show wireless returned no data; refusing to touch local APs".into());
    }
    let sections = parse_uci_show(&show);
    let mut notes: Vec<String> = Vec::new();
    let mut touched = restore_backup(&mut notes);
    for legacy in LEGACY {
        if sections.iter().any(|s| s.0 == legacy) {
            let _ = run("uci", &["-q", "delete", &format!("wireless.{legacy}")]);
            notes.push(format!("{legacy}: removed (breaks hostapd)"));
            touched = true;
        }
    }

    if !m.apply_local {
        // Reconcile down to zero: every slot we own goes away, and the box's
        // own APs come back from the backup parked when mesh took over.
        let mut removed = 0;
        for s in sections.iter().filter(|s| s.0.starts_with(PREFIX)) {
            let _ = run("uci", &["-q", "delete", &format!("wireless.{}", s.0)]);
            removed += 1;
        }
        if removed > 0 {
            notes.push(format!("{removed} local slots removed"));
            touched = true;
        }
        if restore_own_aps(&mut notes) > 0 {
            touched = true;
        }
        if touched {
            reload_wifi()?;
            notes.push("wifi reload".into());
        }
        return Ok(format!(
            "local Wi-Fi: {}",
            if notes.is_empty() { "already up to date".to_string() } else { notes.join(", ") }
        ));
    }

    // ---- 1. mesh wins the radios: park and remove the box's own APs --------
    let saved = backup_own_aps(&sections);
    let own = own_aps(&sections);
    // Never delete the box's own AP sections if we could not park a backup:
    // otherwise a transient write failure loses the original Wi-Fi config.
    if !own.is_empty() && saved == 0 && !std::path::Path::new(AP_BACKUP).exists() {
        return Err(format!("cannot back up own AP sections to {AP_BACKUP}; refusing to remove them"));
    }
    for sec in &own {
        let _ = run("uci", &["-q", "delete", &format!("wireless.{sec}")]);
    }
    if !own.is_empty() {
        notes.push(format!(
            "own AP {} dropped for mesh priority ({AP_BACKUP}{})",
            own.join("/"),
            if saved > 0 { format!(", {saved} saved") } else { String::new() }
        ));
        touched = true;
    }
    // From here on "the config" means: radios + our slots only.
    let sections: Vec<(String, String, Vec<(String, String)>)> =
        sections.into_iter().filter(|s| !own.contains(&s.0)).collect();

    // ---- 2. detect radios + build the target layout -------------------------
    let limit = ap_limit();
    let plans = slot_plans(cfg);
    let before = on_air_ssids();
    let mut target: Vec<Target> = Vec::new();
    let mut budget_off: Vec<String> = Vec::new();
    let mut bh_open: Vec<String> = Vec::new();
    let mut report: Vec<String> = Vec::new();

    for band in BANDS {
        let radio = match radio_of(&sections, band) {
            Some(r) => r,
            None => {
                notes.push(format!("{band}: no radio"));
                continue;
            }
        };
        let others = ap_count(&sections, &radio);
        let capacity = limit.saturating_sub(others);
        let mut used = 0usize;
        let mut line: Vec<String> = Vec::new();

        for plan in plans.iter().filter(|p| p.band == band) {
            // A slot is broadcast only when the profile gives it content AND
            // the radio still has a free AP slot.
            let mut on = plan.cfg.is_some();
            if on && used >= capacity {
                on = false;
                budget_off.push(if others > 0 {
                    format!("{} slot{}(+{} own AP)", band, plan.idx, others)
                } else {
                    format!("{} slot{}", band, plan.idx)
                });
            }
            let (ssid, security, key, hidden) = match &plan.cfg {
                Some(c) => (c.ssid.clone(), c.security.clone(), c.key.clone(), c.hidden),
                None => (plan.default_name.clone(), "none".to_string(), String::new(), false),
            };
            let mut opts: Vec<(&'static str, String)> = vec![
                ("device", radio.clone()),
                ("mode", "ap".to_string()),
                ("network", "lan".to_string()),
                ("ssid", ssid.clone()),
                ("encryption", security.clone()),
            ];
            if security != "none" && !key.is_empty() {
                opts.push(("key", key));
            }
            opts.push(("hidden", if hidden && on { "1" } else { "0" }.to_string()));
            opts.push(("disabled", if on { "0" } else { "1" }.to_string()));
            // System 4-address backhaul (new branch experiment): `wds=1` asks
            // hostapd/mac80211 to create the AP_VLAN port for each 4-address
            // station and bridge it itself, instead of the hand-written
            // nl80211 manager in nl80211.rs.  Only the backhaul slot carries
            // 4-address frames; front slots keep `wds` unset (slot_matches
            // clears any stale value on rebuild).
            if plan.role == "backhaul" {
                opts.push(("wds", "1".to_string()));
                if let Some(v) = multi_ap_value(plan.role) {
                    opts.push(("multi_ap", v.to_string()));
                }
            }
            // 802.11k/v: enable RRM (neighbor reports) + BSS transition +
            // WNM on every locally-managed BSS.  Constant across on/off so
            // slot_matches stays stable (no rebuild churn on slot toggle).
            for (k, v) in kv_opts() {
                opts.push((k, v.to_string()));
            }
            // Multi-AP BSS flag: only the hidden backhaul slot is tagged
            // (multi_ap=1 = backhaul BSS, added above).  Measured 2026-12-23
            // with the current wifi stack: a G1612 connecting to an untagged
            // backhaul BSS associated as a plain 3-address client; hostapd
            // waited for an UNEXPECTED_4ADDR_FRAME event that never came and
            // never created the AP_VLAN port.  With the tag in the beacon the
            // child associates with the Multi-AP IE, hostapd creates
            // `phy1-ap1.sta1` (WDS-STA-INTERFACE-ADDED) and bridges it into
            // br-lan, and ztemeshd sees `bh_reason=wireless-4addr`.  The old
            // rtw89_8852ce firmware SER on multi_ap did not reproduce on the
            // updated driver/firmware.  Fronthaul slots stay untagged.
            // A backhaul slot still needs WPA2 for WSC/4-addr pairing, so an
            // open one is reported here.
            if on && plan.role == "backhaul" && security == "none" {
                bh_open.push(format!("{band} slot{}", plan.idx));
            }

            if on {
                used += 1;
                line.push(format!("{}={}", plan.idx, ssid));
            } else if plan.cfg.is_some() {
                line.push(format!("{}=off(budget)", plan.idx));
            } else {
                line.push(format!("{}={}(off)", plan.idx, ssid));
            }
            target.push(Target {
                sec: plan.section(),
                band,
                idx: plan.idx,
                role: plan.role,
                ssid,
                on,
                opts,
                acl: plan.acl.clone(),
            });
        }
        report.push(format!("{band}: {}", line.join(" ")));
    }
    if !bh_open.is_empty() {
        notes.push(format!(
            "{} left untagged: a backhaul BSS needs WPA2",
            bh_open.join(", ")
        ));
    }

    // ---- 2. compare with what UCI holds -------------------------------------
    let stale: Vec<&Target> = target.iter().filter(|t| !slot_matches(&sections, t)).collect();
    let orphans: Vec<String> = sections
        .iter()
        .filter(|s| s.0.starts_with(PREFIX) && !target.iter().any(|t| t.sec == s.0))
        .map(|s| s.0.clone())
        .collect();
    let enabled: Vec<String> = target.iter().filter(|t| t.on).map(|t| t.ssid.clone()).collect();

    // ---- 3. rebuild the whole set when anything drifted ---------------------
    // The user's rule: after a mesh-SSID edit, delete every SSID we own and
    // re-create the slots from the profile — never patch options in place.
    let rebuild = !stale.is_empty() || !orphans.is_empty();
    if rebuild {
        let owned: Vec<String> = sections
            .iter()
            .filter(|s| s.0.starts_with(PREFIX))
            .map(|s| s.0.clone())
            .collect();
        for sec in &owned {
            let _ = run("uci", &["-q", "delete", &format!("wireless.{sec}")]);
        }
        for t in &target {
            run("uci", &["set", &format!("wireless.{}=wifi-iface", t.sec)])
                .map_err(|e| format!("uci set wireless.{}: {e}", t.sec))?;
            for (k, v) in &t.opts {
                run("uci", &["set", &format!("wireless.{}.{k}={v}", t.sec)])
                    .map_err(|e| format!("uci set wireless.{}.{k}: {e}", t.sec))?;
            }
            // MAC ACL: `deny`/`allow` selects the mode, maclist holds the MACs.
            // Section was just recreated, so there is nothing stale to clear.
            if !t.acl.0.is_empty() {
                run("uci", &["set", &format!("wireless.{}.macfilter={}", t.sec, t.acl.0)])
                    .map_err(|e| format!("uci set {}.macfilter: {e}", t.sec))?;
                for mac in &t.acl.1 {
                    run("uci", &["add_list", &format!("wireless.{}.maclist={mac}", t.sec)])
                        .map_err(|e| format!("uci add_list {}.maclist: {e}", t.sec))?;
                }
            }
        }
        let mut why: Vec<String> = stale.iter().map(|t| t.label()).collect();
        if !orphans.is_empty() {
            why.push(format!("{} orphan", orphans.len()));
        }
        notes.push(format!(
            "rebuilt {} slots ({} dropped; changed: {})",
            target.len(),
            owned.len(),
            if why.is_empty() { "none".to_string() } else { why.join(", ") }
        ));
    }

    // UCI can already hold the new value while the radio still runs the old one
    // (an earlier write that never got committed/reloaded).  Compare the air
    // against the plan as well, so a drift always triggers a reload.
    let drifted = enabled.iter().any(|ssid| !before.iter().any(|x| x == ssid));
    if rebuild || touched || drifted {
        bring_up(&enabled, &mut notes)?;
    }

    // ---- 4. report ----------------------------------------------------------
    let after = on_air_ssids();
    let missing: Vec<&str> = enabled
        .iter()
        .filter(|ssid| !after.iter().any(|x| x == *ssid))
        .map(|ssid| ssid.as_str())
        .collect();
    let head = format!(
        "local Wi-Fi: {}/{} slots enabled, {}/{} on air [{}]",
        enabled.len(),
        plans.len(),
        enabled.len() - missing.len(),
        enabled.len(),
        report.join(" | ")
    );
    let mut tail: Vec<String> = Vec::new();
    tail.push(format!("detected {} AP before", before.len()));
    if !budget_off.is_empty() {
        tail.push(format!("disabled {} [AP limit {limit}/radio]", budget_off.join(", ")));
    }
    if !missing.is_empty() {
        tail.push(format!("missing SSID {}", missing.join(", ")));
    }
    tail.extend(notes);
    Ok(format!("{head}; {}", tail.join(", ")))
}
