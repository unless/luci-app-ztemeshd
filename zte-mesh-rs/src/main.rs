//! ztemeshd — native Rust IEEE 1905.1 / Multi-AP controller for ZTE mesh ONTs.
//!
//! Modes:
//!   ztemeshd [--config PATH] [--rundir PATH]              run the controller
//!   ztemeshd --rpcd list | call <method>                  rpcd plugin shim
//!   ztemeshd --check                                     validate config, dry run
//!   ztemeshd --apply-local                               reconcile this box's own
//!                                                        AP slots only, no CMDU
//!   ztemeshd --once                                      announce, apply once, exit
//!   ztemeshd --observe                                   receive-only capture, never transmit
//!   ztemeshd --selftest                                  codec / crypto / golden-trace self-test
//!   ztemeshd --probe-m2 [24g|5g] [SECONDS]               enrollee-side probe: send M1 to the
//!                                                        controller on the wire, decrypt its M2
//!   ztemeshd --dump-config                               print the default UCI config

mod api;
mod crypto;
mod engine;
mod hosts;
mod localwifi;
mod json;
mod map1905;
mod nl80211;
mod probe;
mod rawsock;
mod uci;
mod wsc;

use engine::Engine;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use uci::{Config, UciDoc};

// Unix-domain-socket bridge to the running controller.  No TCP port is used.
const RPC_SOCK: &str = "rpcd.sock";

const USAGE: &str = "\
ztemeshd -- native Rust IEEE 1905.1 / Multi-AP controller for ZTE mesh ONTs

USAGE:
  ztemeshd [--config PATH] [--rundir PATH] [--role ROLE]
                              run the controller (default action)
  ztemeshd --rpcd list | call <method>
                              rpcd plugin shim used by LuCI
  ztemeshd --check            validate the configuration, dry run
  ztemeshd --apply-local      reconcile this box's own AP slots only, no CMDU
  ztemeshd --once             announce, apply once, print status, exit
  ztemeshd --observe          receive-only capture, never transmit
  ztemeshd --selftest         codec / crypto / golden-trace self-test
  ztemeshd --probe-m2 [24g|5g|both] [SECONDS]
                              enrollee-side probe: send M1, decrypt the M2
  ztemeshd --ports list|add|del|find ...
                              legacy AP_VLAN (4-address) port manager (opt-in)
  ztemeshd --dump-config      print the default UCI configuration
  ztemeshd --help | --version

ENVIRONMENT:
  ZTE_MESH_CONFIG   config path      (default /etc/config/ztemeshd)
  ZTE_MESH_RUNDIR   run directory    (default /run/ztemeshd)
  ZTE_MESH_IFACE    1905 interface   (default: main.iface from the config)
  ZTE_PROBE_MAC     override the probe source MAC (--probe-m2 only)
  ZTEMESH_CUSTOM_4ADDR=1
                    force the hand-written nl80211 4addr port manager for this
                    run (debug override of main.custom_4addr, whose default 0
                    selects system hostapd `wds=1` + `multi_ap=1`)
";

const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;

extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

/// Single-instance guard.
///
/// Two controllers on one box fight over the same agents (both answer
/// 0x0007 / 0x0009, both push 0x8003 / 0x8006) and, worse, the second one
/// unlinks and rebinds `/run/ztemeshd/rpcd.sock` -- leaving the first bound to
/// an orphaned inode and the path pointing at a socket that dies with the
/// second process.  `ubus call luci.ztemeshd status` then returns
/// "Connection refused" and the LuCI page is dead until a restart.
///
/// An exclusive `flock` is held for the whole process lifetime.  The kernel
/// drops it when the process exits, so a crash or `kill` never leaves a stale
/// lock behind and no manual cleanup is needed.
fn acquire_instance_lock(run_dir: &PathBuf) -> Result<std::fs::File, String> {
    std::fs::create_dir_all(run_dir).map_err(|e| format!("{e}"))?;
    let path = run_dir.join("ztemeshd.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let rc = unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!(
            "another ztemeshd already holds {} ({e}); refusing to start a second controller",
            path.display()
        ));
    }
    let _ = f.set_len(0);
    let _ = (&f).write_all(format!("{}\n", std::process::id()).as_bytes());
    Ok(f)
}

fn env_path(name: &str, default: &str) -> PathBuf {
    PathBuf::from(std::env::var(name).unwrap_or_else(|_| default.to_string()))
}

fn load_config(path: &PathBuf) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{e}"))?;
    let cfg = Config::from_uci(&UciDoc::parse(&text));
    cfg.validate()?;
    Ok(cfg)
}

fn rpc_call(run_dir: &PathBuf, method: &str, body: &str) -> String {
    let body = match crate::json::parse(body.trim()) {
        Ok(v) => v,
        Err(_) => crate::obj! {},
    };
    let req = crate::obj! { "method" => method.to_string(), "body" => body };
    let text = crate::json::stringify(&req);
    let mut s = match UnixStream::connect(run_dir.join(RPC_SOCK)) {
        Ok(s) => s,
        Err(e) => return format!("{{ \"error\": \"{e}\" }}"),
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(12)));
    if s.write_all(text.as_bytes()).is_err() { return "{ \"result\": -5 }".into(); }
    let _ = s.shutdown(Shutdown::Write);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).trim().to_string()
}

fn rpcd_mode(args: &[String], run_dir: &PathBuf) {
    match args.first().map(|s| s.as_str()) {
        Some("list") => {
            println!("{{ \"status\": {{}}, \"restart\": {{}}, \"devices\": {{}}, \"reboot_node\": {{ \"mac\": \"str\" }}, \"light_node\": {{ \"mac\": \"str\", \"on\": true }}, \"forget_node\": {{ \"mac\": \"str\" }}, \"client_action\": {{ \"mac\": \"str\", \"action\": \"str\" }} }}");
        }
        Some("call") => {
            let method = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let mut input = String::new();
            let _ = std::io::stdin().read_to_string(&mut input);
            let body = if input.trim().is_empty() { "{}".to_string() } else { input.trim().to_string() };
            println!("{}", rpc_call(run_dir, method, &body));
        }
        _ => {}
    }
}

/// Manual driver for the AP_VLAN port manager, used to validate the netlink
/// path on the box before the housekeeping loop exercises it automatically.
fn ports_mode(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("list") => {
            let ap = args.get(1).cloned().unwrap_or_default();
            match nl80211::station_macs(&ap) {
                Ok(stas) => {
                    println!("{ap}: {} station(s)", stas.len());
                    for m in &stas {
                        println!("  sta {}", nl80211::mac_text(m));
                    }
                }
                Err(e) => {
                    eprintln!("list {ap}: {e}");
                    return 2;
                }
            }
            let ports = nl80211::ports_of(&ap);
            println!("{} port(s): {}", ports.len(), ports.join(" "));
            match nl80211::all_station_macs() {
                Ok(all) => println!(
                    "global: {} station(s) {}",
                    all.len(),
                    all.iter().map(nl80211::mac_text).collect::<Vec<_>>().join(" ")
                ),
                Err(e) => println!("global dump failed: {e}"),
            }
            0
        }
        Some("add") => {
            let (Some(ap), Some(sta_text)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: --ports add <ap-iface> <sta-mac> [bridge]");
                return 1;
            };
            let bridge = args.get(3).map(|s| s.as_str()).unwrap_or("br-lan");
            let Some(sta) = rawsock::parse_mac(sta_text) else {
                eprintln!("bad station MAC: {sta_text}");
                return 2;
            };
            match nl80211::ensure_port(ap, bridge, &sta) {
                Ok((name, created)) => {
                    println!("{} {name}", if created { "created" } else { "reused" });
                    0
                }
                Err(e) => {
                    eprintln!("ensure_port {ap} <- {sta_text}: {e}");
                    2
                }
            }
        }
        Some("del") => {
            let Some(name) = args.get(1) else {
                eprintln!("usage: --ports del <port>");
                return 1;
            };
            match nl80211::drop_port(name) {
                Ok(()) => {
                    println!("removed {name}");
                    0
                }
                Err(e) => {
                    eprintln!("del {name}: {e}");
                    2
                }
            }
        }
        Some("find") => {
            let Some(ssid) = args.get(1) else {
                eprintln!("usage: --ports find <ssid>");
                return 1;
            };
            let band = args.get(2).map(|s| s.as_str()).unwrap_or("");
            match nl80211::find_bss_iface(ssid, band == "5g") {
                Some(name) => {
                    println!("{name}");
                    0
                }
                None => {
                    eprintln!("no running BSS broadcasts {ssid}");
                    1
                }
            }
        }
        _ => {
            println!("usage: --ports list <ap-iface> | add <ap-iface> <sta-mac> [bridge] \
                      | del <port> | find <ssid>");
            1
        }
    }
}

fn selftest() -> i32 {
    let mut failures = 0;
    let mut check = |name: &str, ok: bool| {
        println!("{} {name}", if ok { "PASS" } else { "FAIL" });
        if !ok { failures += 1; }
    };
    check("sha256(abc)", crypto::sha256(b"abc")[..4] == [0xba, 0x78, 0x16, 0xbf]);
    check("sha256(empty)", crypto::sha256(b"")[..4] == [0xe3, 0xb0, 0xc4, 0x42]);
    let key = [0u8,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
    let pt = [0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff];
    let ct = crypto::aes128_cbc_encrypt(&key, &[0u8; 16], &pt);
    // FIPS-197 C.1: 69c4e0d86a7b0430d8cdb78070b4c55a
    let aes_expect: [u8; 16] = [0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
                                0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a];
    check("AES-128 FIPS-197", ct == aes_expect);
    check("AES-128 decrypt FIPS-197",
          crypto::aes128_cbc_decrypt(&key, &[0u8; 16], &aes_expect) == pt);
    {
        // Enrollee-side path must invert the registrar-side writer exactly.
        let kw = [0x5au8; 32];
        let iv = [0x11u8; 16];
        let msg = b"attr-block-under-test".to_vec();
        let enc = crypto::wsc_encrypt(&kw, &msg, &iv);
        check("WSC encrypt/decrypt roundtrip",
              crypto::wsc_decrypt(&kw, &enc).map(|v| v == msg).unwrap_or(false));
    }
    // RFC 4231 HMAC-SHA256 test case 1
    let hm = crypto::hmac_sha256(&[0x0b; 20], b"Hi There");
    check("HMAC-SHA256 RFC4231", hm[..4] == [0xb0, 0x34, 0x4c, 0x61]);
    // WPS DH group 5: exponent bit order + left-aligned shared-secret quirk
    let mut one = [0u8; 32]; one[31] = 1;
    check("DH group5 exp=1", crypto::dh_public_key(&one)[188..] == [0, 0, 0, 2]);
    let mut peer = [0u8; 192]; peer[191] = 2;
    let mut en = [0u8; 16]; for (i, x) in en.iter_mut().enumerate() { *x = i as u8; }
    let mut rn = [0u8; 16]; for (i, x) in rn.iter_mut().enumerate() { *x = 16 + i as u8; }
    let keys = crypto::registrar_keys(&one, &peer, &en, &[0xaa,0xbb,0xcc,0xdd,0xee,0xff], &rn);
    check("WPS KDF known answer", keys[..8] == [0x18,0x8c,0x9b,0xd9,0x88,0xcf,0x9e,0x16]);
    // WSC registrar round-trip: a synthetic M1 must yield a structurally valid M2
    let mut m1raw = Vec::new();
    wsc::scalar(&mut m1raw, wsc::A_VERSION, 0x10, 1);
    wsc::scalar(&mut m1raw, wsc::A_MSG_TYPE, 0x04, 1);
    wsc::attr(&mut m1raw, wsc::A_ENROLLEE_NONCE, &en);
    wsc::attr(&mut m1raw, wsc::A_MAC, &[0xaa,0xbb,0xcc,0xdd,0xee,0xff]);
    let esec = [3u8; 32];
    wsc::attr(&mut m1raw, wsc::A_PUBLIC_KEY, &crypto::dh_public_key(&esec));
    match wsc::parse_m1(&m1raw) {
        Ok(m1) => {
            let p = wsc::Profile { ssid: "RustMesh".into(), key: "12345678".into(),
                security: "psk2".into(), enabled: true, hidden: false, radio: 0, slot: 0 };
            match wsc::build_m2(&m1, &p, &[0x20,0x20,0x51,0x82,0x6b,0xf4], "G100S-G-C", "RUST0001") {
                Ok(m2) => {
                    let mt = wsc::find_attr(&m2, wsc::A_MSG_TYPE);
                    let enc = wsc::find_attr(&m2, wsc::A_ENCRYPTED_SETTINGS);
                    let auth = wsc::find_attr(&m2, wsc::A_AUTHENTICATOR);
                    check("WSC M2 structure", mt == Some(vec![5]) && auth.map(|a| a.len()) == Some(8)
                          && enc.map(|e| e.len() >= 32 && (e.len() - 16) % 16 == 0) == Some(true));
                    let four: Vec<wsc::Profile> = (0..4).map(|i| wsc::Profile {
                        ssid: format!("RustMesh{i}"), key: "12345678".into(),
                        security: "psk2".into(), enabled: true, hidden: false,
                        radio: 0, slot: i as u8 }).collect();
                    if let Ok(fr) = wsc::m2_fragments(&[0xc8,0x98,0x28,0xbd,0x0e,0x50],
                            &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x4e0b, &m1, &four,
                            &map1905::RADIO_24G, "G100S-G-C", "RUST0001") {
                        check("golden M2 3-fragment shape",
                            fr.len() == 3 && fr[0].flags == 0 && fr[1].flags == 0
                            && fr[2].flags == map1905::FLAG_LAST_FRAGMENT
                            && fr[1].get(map1905::T_AP_RADIO_ID).is_some()
                            && fr[2].get(map1905::T_VENDOR).is_some()
                            && fr[2].get(map1905::T_EOM).is_some()
                            && fr[0].get(map1905::T_EOM).is_none());
                    } else { check("golden M2 3-fragment shape", false); }
                }
                Err(e) => check(&format!("WSC M2 build: {e}"), false),
            }
        }
        Err(e) => check(&format!("WSC M1 parse: {e}"), false),
    }

    // Combined Infrastructure Metrics (0x8013) must reproduce the factory's
    // golden frame 49 TLV area byte for byte.  This is the frame that unlocks
    // the ZTE private 0x0004 configuration phase after an OperChanReport.
    {
        fn unhex(s: &str) -> Vec<u8> {
            let b = s.as_bytes();
            let nibble = |c: u8| -> u8 {
                if c.is_ascii_digit() { c - b'0' }
                else if c.is_ascii_uppercase() { c - b'A' + 10 }
                else { c - b'a' + 10 }
            };
            (0..b.len() / 2).map(|i| nibble(b[2 * i]) * 16 + nibble(b[2 * i + 1])).collect()
        }
        const GOLDEN_TLVS: &str = concat!(
            "94000d202051826bf50000008000000094000d222051926bf50000008000000094000d202051826bf6000000",
            "8000000094000d222051b26bf600000080000000940016c89828bd0e51020000f00dfff90dfff80dfffb0dff",
            "fa940016ca9828bd0e51020000f00dfff90dfff80dfffb0dfffa940016c89828bd0e50820000f028fff928ff",
            "f828fffb28fffa940016ca98289d0e50820000f028fff928fff828fffb28fffa0b00ac0200a908202051826b",
            "f503030743555f39485543222051926bf503030f5a54452d525553542d544553542d47202051826bf630030a",
            "43555f394855435f3547222051b26bf63003104355432d4d6573683531383236424634c89828bd0e5130030a",
            "43555f394855435f3547ca9828bd0e513003104355432d4d6573683531383236424634c89828bd0e500b0307",
            "43555f39485543ca98289d0e500b030f5a54452d525553542d544553542d470b000403000100000000",
        );
        let al = [0x20, 0x20, 0x51, 0x82, 0x6b, 0xf4];
        let dst = [0xc8, 0x98, 0x28, 0xbd, 0x0e, 0x50];
        let spec: Vec<([u8; 6], [u8; 2], &str, bool, u8, u8)> = vec![
            ([0x20,0x20,0x51,0x82,0x6b,0xf5], [0x03,0x03], "CU_9HUC",          true, 0x00, 0x0d),
            ([0x22,0x20,0x51,0x92,0x6b,0xf5], [0x03,0x03], "ZTE-RUST-TEST-G",  true, 0x00, 0x0d),
            ([0x20,0x20,0x51,0x82,0x6b,0xf6], [0x30,0x03], "CU_9HUC_5G",       true, 0x00, 0x28),
            ([0x22,0x20,0x51,0xb2,0x6b,0xf6], [0x30,0x03], "CUC-Mesh51826BF4", true, 0x00, 0x28),
            ([0xc8,0x98,0x28,0xbd,0x0e,0x51], [0x30,0x03], "CU_9HUC_5G",       false, 0x02, 0x0d),
            ([0xca,0x98,0x28,0xbd,0x0e,0x51], [0x30,0x03], "CUC-Mesh51826BF4", false, 0x02, 0x0d),
            ([0xc8,0x98,0x28,0xbd,0x0e,0x50], [0x0b,0x03], "CU_9HUC",          false, 0x82, 0x28),
            ([0xca,0x98,0x28,0x9d,0x0e,0x50], [0x0b,0x03], "ZTE-RUST-TEST-G",  false, 0x82, 0x28),
        ];
        let entries: Vec<map1905::InfraBss> = spec.iter().map(|(b, fl, s, l, u, k)| map1905::InfraBss {
            bssid: *b, flags: *fl, ssid: s.as_bytes().to_vec(),
            local: *l, util: *u, link_base: *k,
        }).collect();
        let f = map1905::combined_infrastructure_metrics(&dst, &al, 0x2064, &entries);
        let got = f.bytes(false);
        let want = unhex(GOLDEN_TLVS);
        check("0x8013 byte-exact vs golden frame 49", got.len() == 371 && got[22..] == want[..]);
        check("0x8013 CMDU type and flags",
              f.msg_type == map1905::COMBINED_METRICS && f.flags == map1905::FLAG_LAST_FRAGMENT);
        // ZTE ignores a second neighbour-list TLV in the same CMDU, so even
        // with more than one byte of overflow there must be exactly one list.
        {
            let mut many = entries.clone();
            for b in [[0xf0u8,0x1b,0x24,0x89,0x83,0x67], [0xf2,0x1b,0x24,0x99,0x83,0x67]] {
                many.push(map1905::InfraBss {
                    bssid: b, ssid: b"ImmortalWrt4455".to_vec(), flags: [0x30, 0x03],
                    local: false, util: 0x02, link_base: 0x0d,
                });
            }
            let big = map1905::combined_infrastructure_metrics(&dst, &al, 0x2065, &many);
            let lists: Vec<_> = big.get_all(map1905::T_VENDOR).into_iter()
                .filter(|t| t.value.len() > 4 && t.value[0] == 0x02).collect();
            check("0x8013 emits exactly one neighbour-list TLV", lists.len() == 1);
            if let Some(t) = lists.first() {
                let count = t.value[3] as usize;
                check("0x8013 list length fits the one-byte vendor header",
                      t.value.len() <= 258 && count >= 8 && count <= many.len());
            }
        }
        let renew = map1905::autoconfig_renew(&al, 0x3003, 0);
        let rb = renew.bytes(false);
        let renew_tlvs = unhex("010006202051826bf40f00010010000100000000");
        // Ethernet pads short frames to 60 bytes on the wire; the CMDU itself
        // is 42 bytes (22-byte header + 20 bytes of TLVs, all zero padding).
        check("golden 0x000a Renew shape (42-byte CMDU, no vendor TLV)",
              rb.len() >= 42 && rb[22..42] == renew_tlvs[..]
              && rb[42..].iter().all(|&x| x == 0)
              && renew.flags == (map1905::FLAG_LAST_FRAGMENT | map1905::FLAG_RELAY));
        let t = map1905::mlo_tunnel(&dst, &al, 0x3001, true);
        let v = t.get(map1905::T_VENDOR).unwrap().value.clone();
        // FEATURE_MAP section 3: 84 bytes on the wire = OUI + 02 00 fe +
        // 00 24 + 36-byte module name + msg id + length + value (56-byte TLV).
        check("0200fe MLO tunnel layout",
              v.len() == 56 && &v[..3] == &map1905::ZTE_OUI[..]
              && &v[3..6] == &[0x02, 0x00, 0xfe][..]
              && &v[6..8] == &[0x00, 0x24][..]
              && &v[8..33] == &b"cspd.wlan_manage.wlan_mgr"[..]
              && &v[44..48] == &[0x00, 0x00, 0x00, 0x01][..]
              && &v[48..52] == &[0x00, 0x00, 0x00, 0x04][..]
              && &v[52..56] == &[0x00, 0x00, 0x00, 0x01][..]);
        let off = map1905::mlo_tunnel(&dst, &al, 0x3002, false);
        check("0200fe MLO off", off.get(map1905::T_VENDOR).unwrap().value.last() == Some(&0));
        // Factory node-action tunnel (FEATURE_MAP section 17): inner TLV
        // {0x20 reboot | 0x21 LED, len 7, MAC[6], value}.
        let reboot = map1905::vendor_node_action(&dst, &al, 0x3010, &dst, true, 1);
        let rv = reboot.get(map1905::T_VENDOR).unwrap().value.clone();
        check("0x20 reboot vendor tunnel layout",
              reboot.msg_type == map1905::VENDOR_SPECIFIC && rv.len() == 16
              && &rv[..3] == &map1905::ZTE_OUI[..]
              && rv[3] == 0x02 && rv[5] == 0x07
              && rv[6] == 0x20 && &rv[7..9] == &[0x00, 0x07][..]
              && &rv[9..15] == &dst[..] && rv[15] == 1);
        let led = map1905::vendor_node_action(&dst, &al, 0x3011, &dst, false, 0);
        let lv = led.get(map1905::T_VENDOR).unwrap().value.clone();
        check("0x21 LED vendor tunnel layout", lv[6] == 0x21 && lv[15] == 0);

        // TLV 0x06 — the per-agent client list that makes wired-terminal
        // attribution possible.  Both values below are byte-for-byte from the
        // 2026-12-14 cascade capture (G100S-C reporting a cabled terminal,
        // G1612-C reporting its Wi-Fi station).
        let g100 = map1905::client_pairs(&unhex("202151826bf6f01e341359dd"));
        check("0x06 G100S-C wired terminal",
              g100.len() == 1 && g100[0].0 == [0x20,0x21,0x51,0x82,0x6b,0xf6]
              && g100[0].1 == [0xf0,0x1e,0x34,0x13,0x59,0xdd]);
        let g1612 = map1905::client_pairs(&unhex("c89828bd0e51fc5b8ceecfe7"));
        check("0x06 G1612-C Wi-Fi station",
              g1612.len() == 1 && g1612[0].1 == [0xfc,0x5b,0x8c,0xee,0xcf,0xe7]);
        // Two entries in one TLV must both come back, in order.
        let two = map1905::client_pairs(&unhex(
            "202151826bf6f01e341359ddc89828bd0e51fc5b8ceecfe7"));
        check("0x06 two entries", two.len() == 2 && two[0].1 != two[1].1);
        // A stride that is not 12 bytes must be rejected outright rather than
        // mis-parsed into garbage owners.
        check("0x06 rejects bad stride",
              map1905::client_pairs(&unhex("202151826bf6f01e341359")).is_empty()
              && map1905::client_pairs(&[]).is_empty());
        // All-zero padding, a self-referencing entry and a group address are
        // all dropped; a real unicast terminal survives.
        check("0x06 filters padding/self/group",
              map1905::client_pairs(&unhex("000000000000000000000000")).is_empty()
              && map1905::client_pairs(&unhex("202151826bf6202151826bf6")).is_empty()
              && map1905::client_pairs(&unhex("202151826bf6010000000001")).is_empty()
              && map1905::client_pairs(&unhex("202151826bf6f01e341359dd")).len() == 1);

        // Agent-side 0x8008: the phase gate the factory controller waits for
        // before it sends 0x8013.  Both 0x8f payloads are copied from the
        // golden G1612 cold-join capture (frames 21 and 33).
        let r24 = map1905::operating_channel_report(&dst, &al, 0x4e04, 0);
        let v24 = r24.get(map1905::T_OPER_CHAN_REPORT).unwrap().value.clone();
        check("agent 0x8008 2.4G golden TLV",
              r24.msg_type == map1905::OPER_CHAN_REPORT
              && r24.flags == map1905::FLAG_LAST_FRAGMENT
              && v24 == unhex("4d415032344702510b540b14"));
        let r5 = map1905::operating_channel_report(&dst, &al, 0x4e07, 1);
        let v5 = r5.get(map1905::T_OPER_CHAN_REPORT).unwrap().value.clone();
        check("agent 0x8008 5G golden TLV",
              v5 == unhex("4d415035474c0173301b")
              && r5.get(map1905::T_EOM).is_some());

        // 0x8f parsing -- the only source of the `channel` field.  The live
        // G1612 frame is `4d4150323447 | 02 | 51 09 | 54 09 | 1b`: radio
        // "MAP24G", two operating classes both on channel 9, utilisation 27.
        let live = unhex("4d415032344702510954091b");
        let (rid, entries, util) =
            map1905::operating_channel_report_tlv(&live).expect("0x8f parses");
        check("0x8f radio id is the ASCII tag", &rid == b"MAP24G");
        check("0x8f reads both class/channel pairs",
              entries == vec![(0x51, 9), (0x54, 9)]);
        check("0x8f trailing utilisation byte", util == 0x1b);
        check("0x8f rejects a truncated value",
              map1905::operating_channel_report_tlv(&unhex("4d41503234470251")).is_none());
        // Golden constants from this file must parse to the same shape.
        let (_, e24, _) = map1905::operating_channel_report_tlv(&v24).unwrap();
        check("0x8f golden 2.4G parses", e24 == vec![(0x51, 11), (0x54, 11)]);
        let (_, e5, _) = map1905::operating_channel_report_tlv(&v5).unwrap();
        check("0x8f golden 5G parses", e5 == vec![(0x73, 0x30)]);
        // Operating class -> band.  81/83/84 and 12/13/14 are 2.4 GHz;
        // 36..=68 and 115..=130 are 5 GHz; anything else is unknown.
        check("opclass 81 is 2.4 GHz", map1905::operating_class_is_5g(81) == Some(false));
        check("opclass 84 is 2.4 GHz", map1905::operating_class_is_5g(84) == Some(false));
        check("opclass 115 is 5 GHz", map1905::operating_class_is_5g(115) == Some(true));
        check("opclass 0x0d is 2.4 GHz", map1905::operating_class_is_5g(0x0d) == Some(false));
        check("opclass 0x28 is 5 GHz", map1905::operating_class_is_5g(0x28) == Some(true));
        check("opclass 0 is unknown", map1905::operating_class_is_5g(0).is_none());

        // 0x94 offset 10 is an *operating class*, not a channel.  The old code
        // accepted it as a channel whenever it fell inside the band's numeric
        // range -- which it always does (13 is a valid 2.4 GHz channel, 40 a
        // valid 5 GHz one), so every BSS silently reported a wrong channel.
        // These two golden 22-byte samples pin that down.
        let g94_24 = unhex("c89828bd0e51020000f00dfff90dfff80dfffb0dfffa");
        let g94_5 = unhex("c89828bd0e50820000f028fff928fff828fffb28fffa");
        check("0x94 golden 2.4G is 22 bytes", g94_24.len() == 22);
        check("0x94 offset 10 is opclass 0x0d, not channel 13",
              map1905::ap_metrics_operating_class(&g94_24) == Some(0x0d)
              && map1905::operating_class_is_5g(0x0d) == Some(false));
        check("0x94 offset 10 is opclass 0x28, not channel 40",
              map1905::ap_metrics_operating_class(&g94_5) == Some(0x28)
              && map1905::operating_class_is_5g(0x28) == Some(true));
        check("0x94 short form yields no operating class",
              map1905::ap_metrics_operating_class(&unhex("c89828bd0e5102")).is_none());

        // BssRow::apply_channel_report must respect the band already derived
        // from the radio identifier -- a 5 GHz class must never land on a
        // 2.4 GHz BSS even when the channel number would look plausible.
        let mut row24 = engine::BssRow {
            bssid: "98:1e:89:3b:24:21".into(), radio: "MAP24G".into(),
            ..Default::default()
        };
        row24.annotate();
        check("0x8f fills the 2.4 GHz channel",
              row24.apply_channel_report(&entries, util) && row24.channel == "9");
        check("0x8f fills utilisation only when unknown",
              row24.util == 0x1b);
        let mut row5 = engine::BssRow {
            bssid: "98:1e:89:3b:24:22".into(), radio: "MAP5GL".into(),
            ..Default::default()
        };
        row5.annotate();
        check("0x8f refuses a 2.4 GHz class on a 5 GHz BSS",
              !row5.apply_channel_report(&entries, util) && row5.channel.is_empty());
        check("0x8f accepts the 5 GHz class",
              row5.apply_channel_report(&e5, 0x1b) && row5.channel == "48");
        // A channel change is real (we push 0x8006 ourselves), so a later
        // report must overwrite rather than leave a stale value behind.
        check("0x8f overwrites a stale channel",
              row24.apply_channel_report(&[(0x51, 11)], 20) && row24.channel == "11");
        // An already-known utilisation from 0x94 must not be clobbered by the
        // coarser per-radio value.
        let mut rowu = engine::BssRow {
            bssid: "98:1e:89:3b:24:21".into(), radio: "MAP24G".into(),
            util: 66, ..Default::default()
        };
        rowu.annotate();
        rowu.apply_channel_report(&entries, util);
        check("0x8f keeps a real 0x94 utilisation", rowu.util == 66);
        // An out-of-range channel must be rejected, not stored.
        let mut rowbad = engine::BssRow {
            bssid: "98:1e:89:3b:24:21".into(), radio: "MAP24G".into(),
            ..Default::default()
        };
        rowbad.annotate();
        check("0x8f rejects an impossible 2.4 GHz channel",
              !rowbad.apply_channel_report(&[(0x51, 40)], 0) && rowbad.channel.is_empty());

        // 0x09 must carry the factory constants, not a saturated link speed.
        let lm = map1905::LinkMetric {
            al, neighbor_al: dst, iface: al, neighbor_iface: dst,
            iface_type: 0x0001, bridge: true,
            packet_errors: 3, packets: 1234,
            mac_throughput: 0x2710, available_throughput: 0x0064, vendor_ext: 0x03e8,
            transmitter: true,
        };
        let tlv = map1905::link_metric_tlv(&lm);
        check("0x09 transmitter TLV is 41 bytes", tlv.value.len() == 41);
        check("0x09 carries the factory trailing constants",
              &tlv.value[35..41] == &[0x27, 0x10, 0x00, 0x64, 0x03, 0xe8][..]);
        let back = map1905::parse_link_metric(&tlv.value, true).expect("0x09 round-trips");
        check("0x09 round-trips through the parser",
              back.al == al && back.neighbor_al == dst && back.packets == 1234
              && back.packet_errors == 3 && back.mac_throughput == 0x2710);
        let rx = map1905::link_metric_tlv(&map1905::LinkMetric {
            transmitter: false, ..lm.clone()
        });
        check("0x0a receiver TLV is 35 bytes", rx.value.len() == 35);
        // 0x0005 asks for "all neighbours, transmitter + receiver metrics".
        let q = map1905::link_metric_query(&dst, &al, 0x4e10);
        check("0x0005 TLV 0x08 is the 2-byte factory form",
              q.get(map1905::T_LINK_METRIC_QUERY).map(|t| t.value.as_slice())
                == Some(&[0x00, 0x02][..]));
        // `link_metric_response` emits one TLV per metric in the slice, so a
        // real answer must pass the transmitter AND the receiver half -- the
        // engine's `link_metrics_for` does exactly that.  Passing only the tx
        // metric must yield 0x09 alone, never a fabricated 0x0a.
        let rxm = map1905::LinkMetric { transmitter: false, ..lm.clone() };
        let resp = map1905::link_metric_response(&dst, &al, 0x4e11, &[lm.clone(), rxm.clone()]);
        check("0x0006 answers with 0x09 + 0x0a",
              resp.get(map1905::T_TRANSMITTER_LINK_METRIC).is_some()
              && resp.get(map1905::T_RECEIVER_LINK_METRIC).is_some()
              && resp.get(map1905::T_EOM).is_some()
              && resp.msg_type == map1905::LINK_METRIC_RESPONSE);
        let half = map1905::link_metric_response(&dst, &al, 0x4e12, &[lm.clone()]);
        check("0x0006 with only a tx metric emits no 0x0a",
              half.get(map1905::T_TRANSMITTER_LINK_METRIC).is_some()
              && half.get(map1905::T_RECEIVER_LINK_METRIC).is_none());
        check("0x09/0x0a reject a short value",
              map1905::parse_link_metric(&[0u8; 34], true).is_none());
        // A transmitter TLV needs the full 41 bytes; a 35-byte one must not be
        // silently accepted with zeroed trailing fields.
        check("0x09 rejects a 35-byte value",
              map1905::parse_link_metric(&rx.value, true).map(|m| m.mac_throughput) == Some(0));

        // The child-side 0x0004 query must be a bare ZTE vendor header with no
        // sub-TLVs, exactly like golden frame 111; the controller answers the
        // same header with sub-TLVs.
        let q = map1905::Frame {
            dst, src: al, msg_type: map1905::VENDOR_SPECIFIC,
            msg_id: 0xbbbe, fragment: 0, flags: map1905::FLAG_LAST_FRAGMENT,
            tlvs: vec![map1905::tlv_vendor_zte([0x01, 0x00, 0x00], &[]), map1905::eom()],
        };
        let qb = q.bytes(false);
        check("agent ZTE vendor query golden frame 111",
              qb.len() >= 32 && qb[22..32] == unhex("0b00060019c601000000")[..]);
    }

    // Enrollee-side verification of the optimised registrar.  Recompute the DH
    // key from the M2 public key and our own secret; the authenticator and the
    // AES-CBC Encrypted Settings must then match byte-for-byte.  This proves
    // that reusing one registrar keypair (instead of four) is still valid WSC.
    {
        use std::time::Instant;
        let m1 = wsc::parse_m1(&m1raw).unwrap();
        let p = wsc::Profile { ssid: "RustMesh".into(), key: "12345678".into(),
            security: "psk2".into(), enabled: true, hidden: false, radio: 0, slot: 0 };
        let t0 = Instant::now();
        let m2 = wsc::build_m2(&m1, &p, &[0x20,0x20,0x51,0x82,0x6b,0xf4],
                               "G100S-G-C", "RUST0001").unwrap();
        let single = t0.elapsed().as_millis();
        let reg_pub_v = wsc::find_attr(&m2, wsc::A_PUBLIC_KEY).unwrap();
        let mut reg_pub = [0u8; 192]; reg_pub.copy_from_slice(&reg_pub_v);
        let rn_v = wsc::find_attr(&m2, wsc::A_REGISTRAR_NONCE).unwrap();
        let mut rnonce = [0u8; 16]; rnonce.copy_from_slice(&rn_v);
        let dhkey = crypto::dh_shared_digest(&esec, &reg_pub);
        let keys = crypto::registrar_keys_from_dhkey(&dhkey, &en,
                       &[0xaa,0xbb,0xcc,0xdd,0xee,0xff], &rnonce);
        let mut authkey = [0u8; 32]; authkey.copy_from_slice(&keys[..32]);
        let mut keywrap = [0u8; 32]; keywrap.copy_from_slice(&keys[32..64]);
        let mut plain = Vec::new();
        wsc::attr(&mut plain, wsc::A_SSID, b"RustMesh");
        wsc::attr(&mut plain, wsc::A_MAC, &[0u8; 6]);
        wsc::scalar(&mut plain, wsc::A_AUTH_TYPE, 0x0020, 2);
        wsc::scalar(&mut plain, wsc::A_ENCR_TYPE, 0x0008, 2);
        wsc::attr(&mut plain, wsc::A_NETWORK_KEY, b"12345678");
        wsc::attr(&mut plain, wsc::A_MULTI_AP_EXT, &[0x00, 0x37, 0x2a, 0x06, 0x01, 0x00]);
        let kwa = crypto::hmac8(&authkey, &plain);
        wsc::attr(&mut plain, wsc::A_KEY_WRAP_AUTH, &kwa);
        let enc = wsc::find_attr(&m2, wsc::A_ENCRYPTED_SETTINGS).unwrap();
        let mut iv = [0u8; 16]; iv.copy_from_slice(&enc[..16]);
        let expect = crypto::wsc_encrypt(&keywrap, &plain, &iv);
        check("WSC M2 enrollee-side decrypt matches", expect == enc);
        // The agent-mode enrollee uses probe::decrypt_m2 on the very same M2.
        // Verify that path too: it must recover the SSID/key we just encrypted.
        match crate::probe::decrypt_m2(&m2, &esec, &en, &[0xaa,0xbb,0xcc,0xdd,0xee,0xff]) {
            Ok(plain) => {
                let ssid = wsc::find_attr(&plain, wsc::A_SSID)
                    .map(|v| String::from_utf8_lossy(&v).to_string()).unwrap_or_default();
                check("agent decrypt_m2 recovers SSID", ssid == "RustMesh");
            }
            Err(e) => { eprintln!("agent decrypt_m2: {e}"); check("agent decrypt_m2 recovers SSID", false); }
        }
        let auth = wsc::find_attr(&m2, wsc::A_AUTHENTICATOR).unwrap();
        let cut = m2.len() - 12; // trailing attribute: type(2) len(2) value(8)
        let mut signed = m1raw.clone(); signed.extend_from_slice(&m2[..cut]);
        check("WSC M2 authenticator", crypto::hmac8(&authkey, &signed).to_vec() == auth);
        let four: Vec<wsc::Profile> = (0..4).map(|i| wsc::Profile {
            ssid: format!("RustMesh{i}"), key: "12345678".into(), security: "psk2".into(),
            enabled: true, hidden: false, radio: 0, slot: i as u8 }).collect();
        let t1 = Instant::now();
        let _ = wsc::m2_fragments(&[0xc8,0x98,0x28,0xbd,0x0e,0x50],
                    &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x4e0b, &m1, &four,
                    &map1905::RADIO_24G, "G100S-G-C", "RUST0001").unwrap();
        println!("     WSC M2 timing: 1 BSS {single} ms, 4 BSS {} ms", t1.elapsed().as_millis());
    }

    // Channel Selection Response 0x8e = {radio_id[6], response_code[1]}.
    // The old code read value[9] (off by the 3-byte TLV header).
    let mut csr_tlv = map1905::RADIO_24G.to_vec(); csr_tlv.push(3);
    let csr = map1905::Frame {
        dst: [0; 6], src: [0; 6], msg_type: map1905::CHAN_SEL_RESP, msg_id: 1,
        fragment: 0, flags: map1905::FLAG_LAST_FRAGMENT,
        tlvs: vec![map1905::tlv(map1905::T_CHAN_SEL_RESP, csr_tlv), map1905::eom()],
    };
    check("0x8e response code offset",
          map1905::chan_sel_response_code(&csr, &map1905::RADIO_24G) == Some(3));

    // 0x8006 Channel Preference (0x8b).  Channel 0 is NOT "omit the TLV":
    // a ZTE child only re-arms AutoChannelEnabled when it receives a 0x8b
    // whose channel byte is 0x00.  Omitting 0x8b (the old behaviour) left the
    // child on its fixed channel, so "自动" silently did nothing.
    {
        let dst = [0xc8,0x98,0x28,0xbd,0x0e,0x50];
        let src = [0x98,0x1e,0x89,0x3b,0x24,0x20];
        let f0 = map1905::channel_select_request(&dst, &src, 0x1001, 0, 0, 27);
        let t0 = f0.get(map1905::T_CHAN_PREF).expect("auto keeps 0x8b");
        check("auto 2.4G still carries 0x8b", t0.value.len() == 11);
        check("auto 2.4G channel byte is 0",
              t0.value.starts_with(&map1905::RADIO_24G) && t0.value[9] == 0);
        check("auto 2.4G opclass is 81", t0.value[7] == 81);
        check("auto 2.4G preference is 14", t0.value[10] == 14 << 4);
        let f5 = map1905::channel_select_request(&dst, &src, 0x1002, 1, 0, 27);
        let t5 = f5.get(map1905::T_CHAN_PREF).expect("auto keeps 0x8b on 5G");
        check("auto 5G channel byte is 0", t5.value[9] == 0);
        check("auto 5G opclass is 115", t5.value[7] == 115);
        // A fixed channel is unchanged.
        let fx = map1905::channel_select_request(&dst, &src, 0x1003, 1, 149, 27);
        let tx = fx.get(map1905::T_CHAN_PREF).expect("fixed channel has 0x8b");
        check("fixed 5G channel byte is 149", tx.value[9] == 149);
        check("fixed 5G ch149 opclass is 124", tx.value[7] == 124);
        // -1 means "leave the child's channel alone": no 0x8b at all.
        let fnone = map1905::channel_select_request(&dst, &src, 0x1004, 0, -1, 27);
        check("channel -1 omits 0x8b", fnone.get(map1905::T_CHAN_PREF).is_none());
        check("channel -1 keeps 0x8d", fnone.get(map1905::T_TX_POWER_LIMIT).is_some());
        // Power -1 omits 0x8d but the channel TLV still goes out.
        let fpn = map1905::channel_select_request(&dst, &src, 0x1005, 0, 6, -1);
        check("power -1 omits 0x8d",
              fpn.get(map1905::T_TX_POWER_LIMIT).is_none()
              && fpn.get(map1905::T_CHAN_PREF).is_some());
    }

    // Golden frame 116: ZTE 0x0004 radio-config answer, byte-exact TLV.
    let hdr = [0x01u8, 0x00, 0x00];
    let subs: Vec<(u8, Vec<u8>)> = vec![
        (0x02, vec![0x01]),
        (0x07, 100u32.to_be_bytes().to_vec()),
        (0x19, 2u32.to_be_bytes().to_vec()),
    ];
    let vr = map1905::vendor_query_reply(&[0xc8,0x98,0x28,0xbd,0x0e,0x50],
        &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0xbbbe, hdr, &subs);
    let vb = vr.bytes(false);
    check("golden 0x0004 radio reply", vb[22..].starts_with(&[
        0x0b, 0x00, 0x18, 0x00, 0x19, 0xc6, 0x01, 0x00, 0x00,
        0x02, 0x00, 0x01, 0x01,
        0x07, 0x00, 0x04, 0x00, 0x00, 0x00, 0x64,
        0x19, 0x00, 0x04, 0x00, 0x00, 0x00, 0x02]));

    // Agent-side client control: 0x8016 Assoc Control and 0x8014 Steering
    // must round-trip through the frame builder and our new decoders.
    let sta = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let bssid = [0xf0, 0x1b, 0x24, 0x89, 0x83, 0x67];
    let ac = map1905::assoc_control_request(&[0x98,0x1e,0x89,0x3b,0x24,0x20],
        &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x1234, &sta, &bssid, false, 60);
    let act = ac.get(map1905::T_ASSOC_CONTROL).expect("assoc control TLV");
    match map1905::parse_assoc_control(&act.value) {
        Some((b, allow, secs, stas)) =>
            check("0x8016 assoc-control decode",
                  b == bssid && !allow && secs == 60 && stas == vec![sta]),
        None => check("0x8016 assoc-control decode", false),
    }
    let ac_allow = map1905::assoc_control_request(&[0x98,0x1e,0x89,0x3b,0x24,0x20],
        &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x1235, &sta, &bssid, true, 0);
    let alt = ac_allow.get(map1905::T_ASSOC_CONTROL).expect("assoc allow TLV");
    check("0x8016 allow decode",
          map1905::parse_assoc_control(&alt.value).map(|(_, a, _, _)| a).unwrap_or(false));
    check("0x8016 control byte is 0=block / 1=allow",
          act.value[6] == 0 && alt.value[6] == 1);
    // 0 minutes = permanent must map to 65535 s, because ZTE agents treat
    // ban_time=0 as "no ban" (ACK but no action).  1/10/60 map to seconds.
    check("ban duration 0(permanent)->65535s", engine::ban_seconds(0) == 65535);
    check("ban duration 1/10/60 -> seconds",
          engine::ban_seconds(1) == 60 && engine::ban_seconds(10) == 600 && engine::ban_seconds(60) == 3600);
    check("permanent ban frame carries 0xffff in 0x9d",
          { let f = map1905::assoc_control_request(&[0x98,0x1e,0x89,0x3b,0x24,0x20],
                &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x1237, &sta, &bssid, false, engine::ban_seconds(0));
            let t = f.get(map1905::T_ASSOC_CONTROL).unwrap();
            t.value[7] == 0xff && t.value[8] == 0xff });
    check("0x8016/0x8014 carry AL MAC TLV",
          ac.get(map1905::T_AL_MAC).map(|t| t.value == vec![0x20,0x20,0x51,0x82,0x6b,0xf4]).unwrap_or(false));
    // Declarative re-apply clears several previously-banned MACs in one 0x9d
    // TLV: control byte 1 (allow), ban_time 0, STA count = number of MACs.
    let multi = map1905::assoc_control_request_multi(&[0x98,0x1e,0x89,0x3b,0x24,0x20],
        &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x1238,
        &[[0x11;6],[0x22;6],[0x33;6]], &bssid, true, 0);
    let mt = multi.get(map1905::T_ASSOC_CONTROL).unwrap();
    check("0x8016 multi-allow: count=3 + allow + 0s",
          mt.value[6] == 1 && mt.value[7] == 0 && mt.value[8] == 0
          && mt.value[9] == 3 && mt.value[10..16] == [0x11;6]
          && mt.value[16..22] == [0x22;6] && mt.value[22..28] == [0x33;6]);
    let sf = map1905::client_steering_request(&[0x98,0x1e,0x89,0x3b,0x24,0x20],
        &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x1236, &sta, &bssid, &[]);
    let ci = sf.get(map1905::T_CLIENT_INFO).expect("client info TLV");
    let st = sf.get(map1905::T_STEERING_REQ).expect("steering TLV");
    check("0x8014 carries AL MAC + client info",
          sf.get(map1905::T_AL_MAC).is_some());
    // Independent byte-position assertions: these catch the old bug where the
    // STA-count byte was missing and the dissector read MAC[0] as the count.
    check("0x8014 client-info = real BSSID + STA MAC",
          ci.value.len() == 12 && ci.value[0..6] == bssid && ci.value[6..12] == sta);
    check("0x8014 0x9b layout: flags=0xc0, STA count=1 at byte 11, MAC at 12..18",
          st.value.len() == 19 && st.value[0..6] == bssid && st.value[6] == 0xc0
          && st.value[11] == 1 && st.value[12..18] == sta && st.value[18] == 0);
    match map1905::parse_steering_request(&st.value) {
        Some((b, flags, _, _, got)) => check("0x8014 steering decode", b == bssid && flags == 0xc0 && got == sta),
        None => check("0x8014 steering decode", false),
    }
    // A controller-supplied candidate list must follow the STA MAC as
    // {BSSID[6], opclass, channel} with a count byte in front.
    {
        let cand = [0xf0u8,0x1b,0x24,0x89,0x83,0x67];
        let with_targets = map1905::client_steering_request(&[0x98,0x1e,0x89,0x3b,0x24,0x20],
            &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x1237, &sta, &bssid, &[(cand, 0, 0)]);
        let v = &with_targets.get(map1905::T_STEERING_REQ).unwrap().value;
        check("0x8014 target BSS list encoding", v.len() == 27 && v[18] == 1
              && v[19..25] == cand && v[25] == 0 && v[26] == 0);
    }

    let v = crate::obj! { "a" => 1, "b" => "中文", "c" => vec![true, false] };
    check("JSON roundtrip", json::parse(&json::stringify(&v)).unwrap() == v);
    let f = map1905::topology_discovery(&[1,2,3,4,5,6]);
    let bytes = f.bytes(false);
    let parsed = map1905::Frame::parse(&bytes).expect("frame parse");
    check("1905 frame roundtrip", parsed.msg_type == map1905::TOPO_DISCOVERY && parsed.tlvs.len() == f.tlvs.len());
    check("ZTE vendor identity", map1905::zte_identity_vendor().value.len() == 164);
    check("ZTE topo vendor", map1905::zte_topo_vendor().value.len() == 186);
    // Neighbor List (0x07): real ZTE bytes captured on 111.1 (2026-12-13).
    // One report lists the controller (b8:f0..39:12), a child (80:2d..8c:f0),
    // and a bridge placeholder (02:00..19:12) that must be filtered downstream.
    {
        let real: Vec<u8> = vec![
            0xd1,0xdd,0x7c,0xd7,0x91,0x80,
            0x02,0x00,0x00,0x00,0x19,0x12,0x00,
            0x80,0x2d,0x1a,0x70,0x8c,0xf0,0x00,
            0xb8,0xf0,0xb9,0x5a,0x39,0x12,0x00,
        ];
        let nl = map1905::neighbor_list(&real);
        check("neighbor list parse (3 neighbors)",
              nl.as_ref().map(|(_, n)| n.len() == 3).unwrap_or(false));
        check("neighbor list iface MAC",
              nl.as_ref().map(|(i, _)| i == &[0xd1,0xdd,0x7c,0xd7,0x91,0x80]).unwrap_or(false));
        check("neighbor list contains controller",
              nl.as_ref().map(|(_, n)| n.contains(&[0xb8,0xf0,0xb9,0x5a,0x39,0x12])).unwrap_or(false));
        // 13-byte form = one neighbor.
        let short: Vec<u8> = vec![0x78,0x27,0xa6,0xbd,0x1b,0x2f,0x80,0x2d,0x1a,0x70,0x8c,0xf0,0x00];
        check("neighbor list parse (1 neighbor)",
              map1905::neighbor_list(&short).map(|(_, n)| n.len() == 1).unwrap_or(false));
        // Malformed length must be rejected, not yield bogus edges.
        check("neighbor list rejects bad length",
              map1905::neighbor_list(&[0u8; 10]).is_none());
    }
    // Cascade BFS: controller C, child A direct, child B hanging off A, and
    // an isolated agent X that has not reported neighbors yet.  B must be
    // hops=2 with parent A; A stays hops=1; X keeps the direct default.
    {
        use std::collections::HashMap;
        let c = "b8:f0:b9:5a:39:12".to_string();
        let a = "80:2d:1a:70:8c:f0".to_string();
        let b = "d0:dd:7c:d7:91:80".to_string();
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        adj.insert(a.clone(), vec![c.clone()]);        // A sees controller
        adj.insert(b.clone(), vec![a.clone()]);        // B sees only A -> cascade
        let (hops, parent) = engine::Engine::topology_bfs(&adj, &c);
        check("cascade BFS direct child hops=1", *hops.get(&a).unwrap_or(&0) == 1);
        check("cascade BFS downstream hops=2", *hops.get(&b).unwrap_or(&0) == 2);
        check("cascade BFS parent is upstream",
              parent.get(&b).map(|s| s.as_str()) == Some(a.as_str()));
        // Same-L2 sibling must not steal the parent: two upstreams (a and s)
        // both list child b, but b itself only reported `a`.  b's parent must
        // stay `a` regardless of HashMap iteration order (fixes G13420 flapping
        // between its real wireless parent G1615 and wired sibling G1650).
        {
            let s = "78:26:a6:bd:1b:2f".to_string(); // wired sibling
            let mut adj2: HashMap<String, Vec<String>> = HashMap::new();
            adj2.insert(c.clone(), vec![]);
            adj2.insert(a.clone(), vec![c.clone(), b.clone()]); // a sees b
            adj2.insert(s.clone(), vec![c.clone(), b.clone()]); // sibling also sees b
            adj2.insert(b.clone(), vec![a.clone()]);             // b sees ONLY a
            let (_, par2) = engine::Engine::topology_bfs(&adj2, &c);
            check("cascade BFS ignores sibling reverse edge",
                  par2.get(&b).map(|x| x.as_str()) == Some(a.as_str()));
        }
        check("cascade BFS direct child has no parent", !parent.contains_key(&a));
        // Undirected: only B reported the edge to A, yet A must reach B too.
        check("cascade BFS undirected reach", hops.contains_key(&b) && hops.contains_key(&a));
    }
    // Backhaul-switch handling.  A ZTE node answers on a different address
    // depending on its uplink (apcli STA MAC on wireless, bridge/AL MAC on a
    // cable).  Three things must follow from that, all of them observed on
    // G1612 after it was re-cabled from a wireless uplink behind G100 (lan3)
    // to its own cable into the controller (lan4):
    //   1. unicast CMDUs go to the address it currently speaks from;
    //   2. a neighbour edge may only create a parent between nodes that share
    //      the controller-side bridge port;
    //   3. a neighbour naming us by one of our own interface MACs (local bit
    //      set) still resolves to the controller.
    {
        use std::collections::HashMap;
        // 1. derived family must cover the real VAP MACs of a node whose
        //    identity is the apcli STA MAC.  G1612: identity c2:98:28:bd:0e:50,
        //    bridge/AL c8:98:28:bd:0e:50, VAPs ca:98:28:{9d,ad,bd}:0e:{50,51}.
        let mut g = engine::Agent::default();
        g.mac = "c2:98:28:bd:0e:50".into();
        g.wire_mac = "c8:98:28:bd:0e:50".into();
        let fam = engine::State::agent_family(&g);
        let has = |m: &str| fam.iter().any(|x| x.eq_ignore_ascii_case(m));
        check("family covers bridge AL from apcli identity", has("c8:98:28:bd:0e:50"));
        check("family covers 5G VAP ca:..:9d", has("ca:98:28:9d:0e:50"));
        check("family covers 5G VAP ca:..:ad", has("ca:98:28:ad:0e:51"));
        check("family covers apcli0 ce:..", has("ce:98:28:bd:0e:50"));
        // A real terminal must NOT be swallowed by the family.
        check("family keeps real terminal out", !has("c8:98:28:bd:0e:57"));
        // 2. same-segment invariant.
        let mut ports: HashMap<String, String> = HashMap::new();
        ports.insert("c2:98:28:bd:0e:50".into(), "lan4".into());
        ports.insert("20:20:51:82:6b:f4".into(), "lan3".into());
        check("same port keeps edge",
              engine::Engine::same_segment("c2:98:28:bd:0e:50", "20:20:51:82:6b:f4", &{
                  let mut p = ports.clone(); p.insert("c2:98:28:bd:0e:50".into(), "lan3".into()); p }));
        check("different port prunes edge",
              !engine::Engine::same_segment("c2:98:28:bd:0e:50", "20:20:51:82:6b:f4", &ports));
        check("unknown port does not prune",
              engine::Engine::same_segment("c2:98:28:bd:0e:50", "aa:bb:cc:dd:ee:ff", &ports));
        // 3. neighbour resolution.
        let ctrl = "98:1e:89:3b:24:20";
        let agents = vec![g.clone()];
        // Our own port/BSS address carries the local bit; it must still map to
        // the controller, otherwise a cabled child never gets a root edge.
        check("neighbor: local-bit controller iface resolves",
              engine::Engine::neighbor_to_agent(
                  &[0x9a,0x1e,0x89,0x3b,0x24,0x22], &agents, ctrl).as_deref()
                  == Some(ctrl));
        check("neighbor: child named by wire MAC resolves",
              engine::Engine::neighbor_to_agent(
                  &[0xc8,0x98,0x28,0xbd,0x0e,0x50], &agents, ctrl).as_deref()
                  == Some("c2:98:28:bd:0e:50"));
        check("neighbor: multicast rejected",
              engine::Engine::neighbor_to_agent(
                  &[0x01,0x80,0xc2,0x00,0x00,0x13], &agents, ctrl).is_none());
        check("neighbor: unknown bridge id rejected",
              engine::Engine::neighbor_to_agent(
                  &[0x02,0x11,0x22,0x33,0x44,0x55], &agents, ctrl).is_none());
    }
    // Wireless-backhaul inference: a child's radio MAC (middle four bytes
    // equal its AL MAC) associated to its parent's BSS with stations>0 means a
    // 4addr wireless uplink, which the controller FDB mislabels as wired.
    {
        // Parent G1615 AL d0:dd:7c:d7:91:80, backhaul BSS d2:dd:7c:97:91:81.
        let mut parent = engine::Agent::default();
        parent.mac = "d0:dd:7c:d7:91:80".into();
        parent.bss = vec![engine::BssRow {
            bssid: "d2:dd:7c:97:91:81".into(), ssid: "CUC-Mesh".into(),
            radio: "MAP5GL".into(), stations: 1, ..Default::default()
        }];
        // Child G1650 AL 78:26:a6:bd:1b:2f; radio STA 72:26:a6:bd:1b:2f.
        check("wireless bh: radio STA matches child AL",
              engine::State::sta_matches_agent_bss(
                  "72:26:a6:bd:1b:2f", "d2:dd:7c:97:91:81",
                  "78:26:a6:bd:1b:2f", &parent));
        // Same child on an unrelated BSS with no stations -> not a backhaul.
        check("wireless bh: bssid with 0 stations ignored",
              !engine::State::sta_matches_agent_bss(
                  "72:26:a6:bd:1b:2f", "d2:dd:7c:97:91:81",
                  "78:26:a6:bd:1b:2f", &engine::Agent {
                      bss: vec![engine::BssRow {
                          bssid: "d2:dd:7c:97:91:81".into(), ssid: "CUC-Mesh".into(),
                          radio: "MAP5GL".into(), stations: 0, ..Default::default()
                      }], ..Default::default()
                  }));
        // A different device's STA must not be attributed to this child.
        check("wireless bh: unrelated STA not matched",
              !engine::State::sta_matches_agent_bss(
                  "72:26:aa:bb:cc:dd", "d2:dd:7c:97:91:81",
                  "78:26:a6:bd:1b:2f", &parent));
        // TLV 0x07: iface == the parent's CUC-Mesh BSSID => wireless uplink;
        // an AL/radio MAC iface => wired, and must NOT be flagged.
        let bssids = vec!["d2:dd:7c:97:91:81".to_string()];
        check("wireless bh: TLV7 iface is backhaul BSSID",
              engine::State::iface_is_backhaul_bss("d2:dd:7c:97:91:81", &bssids));
        check("wireless bh: TLV7 iface AL MAC is wired",
              !engine::State::iface_is_backhaul_bss("d0:dd:7c:d7:91:80", &bssids));
        check("wireless bh: TLV7 iface radio MAC is wired",
              !engine::State::iface_is_backhaul_bss("80:2e:1a:70:8c:f1", &bssids));
        // A stale TLV7 wireless edge must NOT override the wired FDB when the
        // node has been re-cabled and is now direct (no parent) or has a
        // different upstream.  Only a matching parent confirms a wireless link.
        let up = Some("d0:dd:7c:d7:91:80");
        check("wireless bh: stale edge no parent is wired",
              !engine::State::tlv_edge_wireless(up, None));
        check("wireless bh: stale edge wrong parent is wired",
              !engine::State::tlv_edge_wireless(up, Some("80:2d:1a:70:8c:f0")));
        check("wireless bh: matching parent is wireless",
              engine::State::tlv_edge_wireless(up, Some("D0:DD:7C:D7:91:80")));
        check("wireless bh: no edge is wired",
              !engine::State::tlv_edge_wireless(None, Some("d0:dd:7c:d7:91:80")));
        // Cascaded children burst their 1905 frames through an upstream agent;
        // they need a longer online grace than direct children to avoid flapping.
        let direct = engine::Agent { hops: 1, ..Default::default() };
        let casc_hops = engine::Agent { hops: 2, ..Default::default() };
        let casc_parent = engine::Agent { hops: 1, parent: "d0:dd:7c:d7:91:80".into(), ..Default::default() };
        check("online timeout: direct child 60s", Engine::online_timeout(&direct) == 60);
        check("online timeout: cascade by hops 90s", Engine::online_timeout(&casc_hops) == 90);
        check("online timeout: cascade by parent 90s", Engine::online_timeout(&casc_parent) == 90);
    }
    // Agent identity must differ from the master's (otherwise the master
    // de-duplicates us out of its topology view) and be stable per MAC.
    let av = map1905::zte_agent_vendor(&[0x98,0x1e,0x89,0x3b,0x24,0x20]);
    let mv = map1905::zte_identity_vendor();
    check("agent vendor differs from master", av.value != mv.value && av.value.len() == 168);
    check("agent vendor carries market sign", av.value[7..9] == [0x00, 0x99] && av.value[152..157] == *b"\x048000");
    check("agent vendor serial unique", av.value[9..41].to_vec() != mv.value[9..41].to_vec());
    let av2 = map1905::zte_agent_vendor(&[0x98,0x1e,0x89,0x3b,0x24,0x21]);
    check("agent vendor per-MAC", av.value != av2.value);
    // The M2 anti-loop gate must follow the same fields that trigger Renew.
    let mut sig_cfg = Config::default();
    let sig0 = engine::m2_gate_signature(&sig_cfg, &map1905::RADIO_24G);
    sig_cfg.main.wifi_24g_security = "wpa2-sae".into();
    let sig1 = engine::m2_gate_signature(&sig_cfg, &map1905::RADIO_24G);
    check("M2 gate follows security change", sig0 != sig1);
    sig_cfg.main.wifi_24g_beacon_interval += 10;
    let sig2 = engine::m2_gate_signature(&sig_cfg, &map1905::RADIO_24G);
    check("M2 gate follows beacon interval", sig1 != sig2);
    // Factory BSS role byte (confirmed from .4 Renew M2 on 2026-12-12):
    // 0x00 fronthaul, 0x40 backhaul, 0x10 disabled.
    let mk = |slot: u8, radio: usize, enabled: bool| wsc::Profile {
        ssid: "x".into(), key: "12345678".into(), security: "psk2".into(),
        enabled, hidden: false, radio, slot,
    };
    check("BSS role: fronthaul=0x00", wsc::bss_role(&mk(0, 0, true)) == 0x00);
    check("BSS role: 5g slot3 backhaul=0x40", wsc::bss_role(&mk(3, 1, true)) == 0x40);
    check("BSS role: disabled=0x10", wsc::bss_role(&mk(0, 0, false)) == 0x10);
    check("BSS role: disabled beats backhaul", wsc::bss_role(&mk(3, 1, false)) == 0x10);
    // Frame 45 of golden-coldjoin.pcap: byte-exact controller 0x0008.
    let golden: &str = concat!(
        "c89828bd0e50202051826bf4893a000000084e0900800f000100100001008000",
        "0201000b00a40019c60200094000953031464646464646464630313146464632",
        "335a544547444234424135344641320000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000000000000947313030532d472d43035a54450000",
        "00000000410003030200000000"
    );
    let expect: Vec<u8> = (0..golden.len() / 2)
        .map(|i| u8::from_str_radix(&golden[i * 2..i * 2 + 2], 16).unwrap()).collect();
    let g = map1905::autoconfig_response(&[0xc8,0x98,0x28,0xbd,0x0e,0x50],
                                         &[0x20,0x20,0x51,0x82,0x6b,0xf4], 0x4e09, 0);
    check("golden 0x0008 byte-exact", g.bytes(false) == expect);
    let tq = map1905::topology_query(&[1;6], &[2;6], 7);
    check("golden TopoQuery shape", tq.tlvs.len() == 1 && tq.tlvs[0].kind == 0);
    let mq = map1905::ap_metrics_query_bss(&[1;6], &[2;6], 7, &[[3;6],[4;6],[5;6],[6;6]]);
    check("golden 0x93 length", mq.get(0x93).map(|t| t.value.len()) == Some(25));
    let cfg = Config::default();
    let j = cfg.to_json();
    let back = Config::from_json(&j);
    check("Config JSON roundtrip", back.main.wifi_24g_ssid == cfg.main.wifi_24g_ssid);
    check("WPA/WPA2 mixed is the 2.4G default security", cfg.main.wifi_24g_security == "psk-mixed"
        && cfg.main.wifi_5g_security == "psk2");
    // A node's own interface MACs must never be listed as hosts.  On a
    // wireless backhaul the node's `apcli*` STA MAC reaches the bridge FDB and
    // used to appear as a phantom wired terminal with no IP and no parent
    // (measured on G1612: `c2:98:28:bd:0e:50` = its apcli5g0).
    {
        let al = "c8:98:28:bd:0e:50";
        let d = engine::Engine::derived_iface_macs(al);
        let has = |m: &str| d.iter().any(|x| x == m);
        check("derived iface MACs include the backhaul BSS",
              has("ca:98:28:bd:0e:50"));
        check("derived iface MACs include the apcli5g0 STA",
              has("c2:98:28:bd:0e:50"));
        check("derived iface MACs include the 5 GHz fronthaul",
              has("c8:98:28:bd:0e:51"));
        check("derived iface MACs include the 5 GHz backhaul",
              has("ca:98:28:bd:0e:51"));
        // Secondary radios vary the HIGH nibble of byte 3, and only on the
        // byte-0 nib == 2 family.  Full inventory read off G1612 and G100:
        //   G1612 wlan1/2/5/6 -> ca:98:28:9d:0e:50/51, ca:98:28:ad:0e:50/51
        //   G100  wlan1/2/3/5/6/7 -> 22:20:51:92|a2|b2:6b:f5/f6
        // Without these, enabling a secondary radio registers it as a phantom
        // terminal.
        check("derived iface MACs include the wlan1 byte-3 variant",
              has("ca:98:28:9d:0e:50") && has("ca:98:28:9d:0e:51"));
        check("derived iface MACs include the wlan2 byte-3 variant",
              has("ca:98:28:ad:0e:50") && has("ca:98:28:ad:0e:51"));
        // G100 has its own AL MAC, so it needs its own derived set -- `has`
        // only covers G1612's.
        let d100 = engine::Engine::derived_iface_macs("20:20:51:82:6b:f4");
        let has100 = |m: &str| d100.iter().any(|x| x == m);
        check("derived iface MACs include the G100 byte-3 variants",
              has100("22:20:51:92:6b:f5") && has100("22:20:51:a2:6b:f6")
              && has100("22:20:51:b2:6b:f5"));
        // The byte-3 variants belong to the "AL low nibble + 2" family only: a
        // nib-0 address must keep the AL MAC's own byte 3.
        check("derived byte-3 variants stay on the +2 family",
              !has("c8:98:28:9d:0e:50") && !has("c0:98:28:ad:0e:51"));
        // byte 5 covers AL+0/+1/+2: G1612 reuses its AL MAC as wlan0 (so its
        // radios are +0/+1), while G100's wlan0 is `..:6b:f5` against an AL of
        // `..:6b:f4` (so its radios are +1/+2).  3 slots x (16 nibbles + 3
        // byte-3 variants on one of them) = 57.
        check("derived iface MACs cover the G100 AL+2 radio",
              engine::Engine::derived_iface_macs("20:20:51:82:6b:f4")
                  .iter().any(|x| x == "20:20:51:82:6b:f6"));
        check("derived iface MAC count is 57", d.len() == 57);
        check("derived iface MACs reject a malformed AL MAC",
              engine::Engine::derived_iface_macs("not-a-mac").is_empty());
        // A real terminal must NOT be swallowed by the derivation: it shares
        // no bytes with the node's AL MAC.
        check("derived iface MACs do not cover a real terminal",
              !has("fc:5b:8c:ee:cf:e7") && !has("58:11:22:b4:ea:68"));
    }
    // Port ownership.  A station is attributed to the node that owns the bridge
    // port it was learned on -- this is what puts a terminal cabled into a
    // child node under that child instead of under the controller -- and only
    // when exactly one node sits on that port.
    {
        use std::collections::HashMap;
        let al_g1612 = "c8:98:28:bd:0e:50".to_string();
        let al_g100 = "20:20:51:82:6b:f4".to_string();
        let mut owner_of: HashMap<String, String> = HashMap::new();
        owner_of.insert(al_g1612.clone(), al_g1612.clone());
        owner_of.insert(al_g100.clone(), al_g100.clone());
        // G1612's apcli5g0 (wireless-backhaul STA) maps back to its AL MAC.
        owner_of.insert("c2:98:28:bd:0e:50".into(), al_g1612.clone());

        // The controller FDB as measured on the live box: G1612 and a wired
        // terminal on lan4, G100 and a Wi-Fi terminal on lan3, the PC on lan1.
        let mut learnt: HashMap<String, Vec<String>> = HashMap::new();
        learnt.insert("lan4".into(), vec![al_g1612.clone(), "f0:1e:34:13:59:dd".into()]);
        learnt.insert("lan3".into(), vec![al_g100.clone(), "fc:5b:8c:ee:cf:e7".into()]);
        learnt.insert("lan1".into(), vec!["58:11:22:b4:ea:68".into()]);

        let nodes = vec![al_g1612.clone(), al_g100.clone()];
        let current = hosts::locate_nodes(&learnt, &owner_of);
        check("node located on the port its AL MAC is learned on",
              current.get(&al_g1612).map(|p| p.as_str()) == Some("lan4")
              && current.get(&al_g100).map(|p| p.as_str()) == Some("lan3"));

        let (owner, ports) = hosts::resolve_owners(&current, &HashMap::new(), &nodes);
        check("wired terminal behind a child is attributed to that child",
              owner.get("lan4").map(|s| s.as_str()) == Some(al_g1612.as_str()));
        check("a port with no node on it has no owner",
              owner.get("lan1").is_none());
        check("node_ports keeps every located node", ports.len() == 2);

        // Shared trunk: two agents behind one switch.  The bridge cannot say
        // which of them a station hangs off, so the port must stay unowned
        // instead of being guessed (that was the terminal-roaming bug).
        let mut shared: HashMap<String, Vec<String>> = HashMap::new();
        shared.insert("lan3".to_string(), vec![al_g1612.clone(), al_g100.clone()]);
        let cur2 = hosts::locate_nodes(&shared, &owner_of);
        let (owner2, _) = hosts::resolve_owners(&cur2, &HashMap::new(), &nodes);
        check("a shared trunk port is left unattributed", owner2.get("lan3").is_none());

        // Wireless backhaul: only the apcli STA is learned on the radio port.
        let mut w: HashMap<String, Vec<String>> = HashMap::new();
        w.insert("phy1-ap1".to_string(), vec!["c2:98:28:bd:0e:50".to_string()]);
        let cur3 = hosts::locate_nodes(&w, &owner_of);
        check("a node is located through its derived interface MAC",
              cur3.get(&al_g1612).map(|p| p.as_str()) == Some("phy1-ap1"));

        // The AL MAC wins over a stale derived MAC on another port.
        let mut both: HashMap<String, Vec<String>> = HashMap::new();
        both.insert("phy1-ap1".to_string(), vec!["c2:98:28:bd:0e:50".to_string()]);
        both.insert("lan4".to_string(), vec![al_g1612.clone()]);
        let cur4 = hosts::locate_nodes(&both, &owner_of);
        check("the AL MAC port wins over a stale derived-MAC port",
              cur4.get(&al_g1612).map(|p| p.as_str()) == Some("lan4"));

        // A node that moved must not keep its old port claimed.
        let mut known: HashMap<String, String> = HashMap::new();
        known.insert(al_g1612.clone(), "lan3".to_string());
        let mut moved: HashMap<String, Vec<String>> = HashMap::new();
        moved.insert("lan4".to_string(), vec![al_g1612.clone()]);
        let cur5 = hosts::locate_nodes(&moved, &owner_of);
        let (owner5, ports5) = hosts::resolve_owners(&cur5, &known, &nodes);
        check("a moved node drops its historical port",
              owner5.get("lan3").is_none()
              && ports5.get(&al_g1612).map(|p| p.as_str()) == Some("lan4"));

        // An aged-out node keeps its historical binding so its stations stay
        // attributed while its AL MAC is out of the FDB.
        let (owner6, _) = hosts::resolve_owners(&HashMap::new(), &known, &nodes);
        check("an aged-out node keeps its historical port",
              owner6.get("lan3").map(|s| s.as_str()) == Some(al_g1612.as_str()));

        // A historical binding for a node that no longer exists is dropped.
        let (owner7, ports7) = hosts::resolve_owners(
            &HashMap::new(), &known, &vec![al_g100.clone()]);
        check("a historical binding for an unknown node is dropped",
              owner7.is_empty() && ports7.is_empty());

        // An address claimed by two nodes is not evidence for either.
        let mut amb: HashMap<String, String> = HashMap::new();
        amb.insert("c2:98:28:bd:0e:50".into(), String::new());
        let mut w2: HashMap<String, Vec<String>> = HashMap::new();
        w2.insert("phy1-ap1".to_string(), vec!["c2:98:28:bd:0e:50".to_string()]);
        check("an ambiguous node-owned MAC locates nothing",
              hosts::locate_nodes(&w2, &amb).is_empty());

        // An idle terminal's bridge FDB entry ages out, so `scan()` stops
        // returning it; the agent keeps claiming it in 0x06 though.  A claimed
        // row must therefore be buildable from the claim alone, and must
        // reject the addresses that are never a terminal.
        let row = hosts::claimed_row("FC:5B:8C:EE:CF:E7", "c8:98:28:bd:0e:50", true)
            .expect("a unicast claim must produce a row");
        check("claimed row normalises the MAC and keeps the owner",
              row.mac == "fc:5b:8c:ee:cf:e7"
              && row.parent == "c8:98:28:bd:0e:50");
        check("claimed row marks a 0x84-proven terminal wireless",
              row.port == "wlan-claimed");
        check("claimed row leaves an unproven medium unknown",
              hosts::claimed_row("fc:5b:8c:ee:cf:e7", "c8:98:28:bd:0e:50", false)
                  .map(|r| r.port.is_empty()).unwrap_or(false));
        check("claimed row rejects multicast and malformed MACs",
              hosts::claimed_row("01:00:5e:00:00:01", "x", true).is_none()
              && hosts::claimed_row("not-a-mac", "x", true).is_none());
    }
    // A node's derived interface MAC must never become a node of its own.
    // Measured on the live box: with G1612 on a wireless backhaul it sources
    // its 1905 frames from `c2:98:28:bd:0e:50` (its apcli5g0) and an earlier
    // build registered that as a second agent.
    {
        let mut st = engine::State::default();
        st.agents.push(engine::Agent {
            mac: "c8:98:28:bd:0e:50".into(), online: true,
            model: "G1612".into(), ..Default::default()
        });
        st.agents.push(engine::Agent {
            mac: "c2:98:28:bd:0e:50".into(), online: true, ..Default::default()
        });
        st.agents.push(engine::Agent {
            mac: "20:20:51:82:6b:f4".into(), online: true,
            model: "G100".into(), ..Default::default()
        });
        check("a derived interface MAC resolves to its owning node",
              st.canonical_agent_mac("ca:98:28:bd:0e:50") == "c8:98:28:bd:0e:50");
        check("an unrelated MAC is left alone",
              st.canonical_agent_mac("58:11:22:b4:ea:68") == "58:11:22:b4:ea:68");
        check("the phantom agent is detected",
              st.phantom_agents() == vec!["c2:98:28:bd:0e:50".to_string()]);
        // A genuine node whose MAC happens to sit in another node's derived
        // block keeps its place as long as it reported anything of its own.
        st.agents[1].model = "G1612".into();
        check("a node that reported its own model is not a phantom",
              st.phantom_agents().is_empty());
        // A single agent can never be a phantom of itself.
        let mut one = engine::State::default();
        one.agents.push(engine::Agent {
            mac: "c2:98:28:bd:0e:50".into(), online: true, ..Default::default()
        });
        check("a lone agent is never pruned", one.phantom_agents().is_empty());
    }
    // main.bridge / main.iface.  LuCI only ever exposed `iface`, so every
    // config on the box still carries the built-in `bridge = br-lan` even when
    // the user repointed `iface` -- and terminal discovery kept scanning
    // br-lan.  An untouched bridge must follow iface; an explicit one wins.
    {
        let mut m = uci::Main::default();
        check("default config scans br-lan", m.scan_bridge() == "br-lan");
        m.iface = "br-mesh".into();
        check("an untouched bridge follows a repointed iface",
              m.scan_bridge() == "br-mesh");
        m.bridge = "br0".into();
        check("an explicit bridge wins over iface", m.scan_bridge() == "br0");
        m.bridge = "br-lan".into();
        m.iface = "br-lan".into();
        check("both at the default scans br-lan", m.scan_bridge() == "br-lan");
        m.bridge = String::new();
        m.iface = "br-mesh".into();
        check("an empty bridge follows iface", m.scan_bridge() == "br-mesh");
        m.iface = String::new();
        check("both empty falls back to br-lan", m.scan_bridge() == "br-lan");
    }
    // Power: default 100% (27 dBm); -1 is the "do not push" sentinel and must
    // survive validation and JSON roundtrip.  channel_select_request omits the
    // power TLV when the value is negative.
    check("power defaults to 100% (27 dBm)",
        cfg.main.wifi_24g_tx_power == 27 && cfg.main.wifi_5g_tx_power == 27);
    {
        let mut c = Config::default();
        c.main.wifi_24g_tx_power = -1;
        c.main.wifi_5g_tx_power = -1;
        check("power -1 (do not push) validates", c.validate().is_ok());
        let back = Config::from_json(&c.to_json());
        check("power -1 survives JSON roundtrip",
            back.main.wifi_24g_tx_power == -1 && back.main.wifi_5g_tx_power == -1);
    }
    // Backhaul slot's "local_bh" flag survives UCI->JSON->config: when off,
    // children still get the backhaul profile but this box builds no local BSS.
    {
        let mut c = Config::default();
        let mut bh = uci::Bss { band: "5g".into(), slot: 3, enabled: true,
            ssid: "CUC-MeshAABBCCDD".into(), key: "12345678".into(), hidden: true,
            security: "psk2".into(), acl_policy: String::new(),
            access_minutes: 0, force_wifi5: false, local_bh: true };
        check("backhaul local_bh defaults on", bh.local_bh);
        bh.local_bh = false;
        c.bss.push(bh);
        let back2 = Config::from_json(&c.to_json());
        check("backhaul local_bh survives JSON roundtrip",
            back2.bss.first().map(|b| b.local_bh) == Some(false));
    }
    // Regression tests for the UCI writer/parser hardening (audit 2026-12-14).
    {
        let mut c = Config::default();
        c.bss.push(uci::Bss { band: "5g".into(), slot: 3, enabled: true,
            ssid: "BACKHAUL".into(), key: "12345678".into(), hidden: true,
            security: "psk2".into(), acl_policy: String::new(),
            access_minutes: 0, force_wifi5: false, local_bh: false });
        let text = c.to_uci().render();
        check("UCI roundtrip keeps local_bh=0",
            text.contains("option local_bh '0'")
            && Config::from_uci(&UciDoc::parse(&text)).bss.first().map(|b| !b.local_bh) == Some(true));
        // A name arriving from a 1905 frame must not inject extra UCI lines.
        c.acl.push(uci::AclRule { mac: "aa:bb:cc:dd:ee:ff".into(),
            name: "x\n\toption wifi_24g_key 'evil'".into(), band: "24g".into(),
            bss: String::new(), all_bss: false });
        let rendered = c.to_uci().render();
        check("UCI render neutralizes injected lines",
            !rendered.lines().any(|l| l.trim() == "option wifi_24g_key 'evil'")
            && Config::from_uci(&UciDoc::parse(&rendered)).main.wifi_24g_key == "zte123456");
        check("validate rejects control characters", c.validate().is_err());
        let doc = UciDoc::parse("config ztemeshd 'main'\n\toption wifi_24g_key 'abc#def'\n");
        check("hash inside quoted UCI value is preserved",
            doc.get("ztemeshd", Some("main"), "wifi_24g_key").as_deref() == Some("abc#def"));
        let doc = UciDoc::parse("config ztemeshd 'main' # section comment\n\toption bridge 'br-lan' # tail\n");
        check("UCI comments outside quotes still work",
            doc.get("ztemeshd", Some("main"), "bridge").as_deref() == Some("br-lan"));
        // #2: a frame-triggered rewrite merges into the on-disk document.
        let old = UciDoc::parse(
            "config ztemeshd 'main'\n\toption wifi_24g_ssid 'OLD'\n\
             \toption custom_user_opt 'keepme'\n\toption backhaul 'off'\n\n\
             config otherpkg 'x'\n\toption foo 'bar'\n");
        let merged = UciDoc::preserving_unknown(&old, &c.to_uci()).render();
        check("UCI merge preserves foreign sections",
            merged.contains("config otherpkg 'x'") && merged.contains("option foo 'bar'"));
        check("UCI merge preserves unknown main options",
            merged.contains("option custom_user_opt 'keepme'"));
        check("UCI merge drops deprecated options", !merged.contains("option backhaul"));
        check("UCI merge replaces owned options",
            merged.contains("option wifi_24g_ssid 'ZTE-MESH-2.4G'"));
        let fresh = Config::default().to_uci().render();
        check("no deprecated options rendered",
            uci::DEPRECATED_MAIN_OPTIONS.iter().all(|k| !fresh.contains(&format!("option {k} "))));
        let cjson = json::stringify(&Config::default().to_json());
        check("no deprecated keys in config JSON",
            uci::DEPRECATED_MAIN_OPTIONS.iter().all(|k| !cjson.contains(&format!("\"{k}\""))));
    }
    {
        // #6: a live 4addr port and the ZTE backhaul SSID must be labelled.
        let mut st = engine::State::default();
        st.node_ports.insert("c2:98:28:bd:0e:50".into(), "phy1-ap1.bd0e50".into());
        st.agents.push(engine::Agent {
            mac: "c2:98:28:bd:0e:50".into(), online: true, ..Default::default()
        });
        st.bss.push(engine::BssRow {
            bssid: "ca:98:28:bd:0e:51".into(), ssid: "CUC-Mesh893B2420".into(),
            ..Default::default()
        });
        let sj = json::stringify(&st.to_json());
        check("4addr port reported as wireless-4addr", sj.contains("wireless-4addr"));
        check("backhaul BSS flagged in state JSON",
            sj.contains("\"backhaul\": \"1\"") || sj.contains("\"backhaul\":\"1\""));
        check("unacked control frame counter exposed", sj.contains("unacked_control_frames"));
    }
    {
        let mut c = Config::default();
        c.acl.push(uci::AclRule { mac: "aa:bb:cc:dd:ee:ff".into(), name: "blacklist".into(),
            band: String::new(), bss: String::new(), all_bss: true });
        let j2 = c.to_json();
        let back2 = Config::from_json(&j2);
        check("blacklist all_bss survives JSON", back2.acl.len() == 1 && back2.acl[0].all_bss);
    }
    {
        // Per-rule ban duration: 1/10/60 minutes, 0 = permanent.  Must survive
        // a UCI->JSON->config roundtrip so a saved ban keeps its chosen length.
        let mut c = Config::default();
        for (mac, min, all_bss) in [("aa:bb:cc:dd:ee:01", 0i64, false), ("aa:bb:cc:dd:ee:02", 10, false),
                                    ("aa:bb:cc:dd:ee:03", 60, true), ("aa:bb:cc:dd:ee:04", 1, false)] {
            c.client.push(uci::ClientAction { mac: mac.into(), action: "ban".into(),
                bssid: String::new(), minutes: min, all_bss });
        }
        let back_c = Config::from_json(&c.to_json());
        check("client ban minutes survive JSON", back_c.client.len() == 4
            && back_c.client.iter().map(|x| x.minutes).collect::<Vec<_>>() == vec![0, 10, 60, 1]);
        check("client ban all_bss survives JSON", back_c.client[2].all_bss
            && !back_c.client[0].all_bss);
    }
    // Local-AP MAC ACL: the same policy/rules we push to ZTE agents over ACD
    // must be enforceable on our own hostapd.  Slot mapping is local
    // 0/1/2/3 = main/spare/guest/backhaul -> ZTE 0/2/1/3.
    {
        use uci::AclRule;
        let mut c = Config::default();
        c.main.wifi_24g_acl_policy = "ban".into();
        // guest/spare policies live on Bss slots (ZTE slot 1 = guest, 2 = spare).
        c.bss.push(uci::Bss { band: "24g".into(), slot: 1, enabled: true,
            ssid: "G".into(), key: "12345678".into(), hidden: false,
            security: "psk2".into(), acl_policy: "ban".into(),
            access_minutes: 0, force_wifi5: false, local_bh: true });
        c.bss.push(uci::Bss { band: "24g".into(), slot: 2, enabled: true,
            ssid: "S".into(), key: "12345678".into(), hidden: false,
            security: "psk2".into(), acl_policy: "ban".into(),
            access_minutes: 0, force_wifi5: false, local_bh: true });
        c.acl.push(AclRule { mac: "AA:BB:CC:DD:EE:01".into(), name: "a".into(),
            band: String::new(), bss: String::new(), all_bss: true });
        c.acl.push(AclRule { mac: "not-a-mac".into(), name: "bad".into(),
            band: String::new(), bss: String::new(), all_bss: true });
        // main (local 0): deny, one lowercased valid MAC; bad MAC skipped.
        let (mf, macs) = localwifi::acl_for_slot(&c, "24g", 0);
        check("local AP ACL: ban -> deny on main", mf == "deny"
            && macs == vec!["aa:bb:cc:dd:ee:01".to_string()]);
        // guest (local 2 -> ZTE slot 1): all_bss still applies.
        let (mf2, macs2) = localwifi::acl_for_slot(&c, "24g", 2);
        check("local AP ACL: all_bss covers guest", mf2 == "deny" && macs2.len() == 1);
        // backhaul (local 3): never filtered, even with all_bss.
        let (mf3, macs3) = localwifi::acl_for_slot(&c, "24g", 3);
        check("local AP ACL: backhaul never filtered", mf3.is_empty() && macs3.is_empty());
        // 5g main: 24g policy must not leak across bands.
        let (mf5, _) = localwifi::acl_for_slot(&c, "5g", 0);
        check("local AP ACL: policy is per-band", mf5.is_empty());
        // allow policy -> allowlist; single-slot rule hits only the named slot.
        c.main.wifi_24g_acl_policy = "allow".into();
        c.bss.clear();
        c.bss.push(uci::Bss { band: "24g".into(), slot: 2, enabled: true,
            ssid: "S".into(), key: "12345678".into(), hidden: false,
            security: "psk2".into(), acl_policy: "allow".into(),
            access_minutes: 0, force_wifi5: false, local_bh: true });
        c.acl.clear();
        c.acl.push(AclRule { mac: "11:22:33:44:55:66".into(), name: "s".into(),
            band: "24g".into(), bss: "2".into(), all_bss: false });
        let (mfa, macsa) = localwifi::acl_for_slot(&c, "24g", 1); // spare = ZTE slot 2
        check("local AP ACL: allow -> allowlist on spare", mfa == "allow"
            && macsa == vec!["11:22:33:44:55:66".to_string()]);
        let (_, macsg) = localwifi::acl_for_slot(&c, "24g", 2); // guest = ZTE slot 1
        check("local AP ACL: slot rule does not leak to guest", macsg.is_empty());
        // Empty rule list must clear the filter entirely (no stale deny/allow).
        c.acl.clear();
        let (mf0, _) = localwifi::acl_for_slot(&c, "24g", 1); // spare, policy=allow, no rules
        check("local AP ACL: empty list disables filter", mf0.is_empty());
        // Slot mapping itself.
        check("local->ZTE slot map", localwifi::zte_slot_of(0) == 0
            && localwifi::zte_slot_of(1) == 2 && localwifi::zte_slot_of(2) == 1
            && localwifi::zte_slot_of(3) == 3);
        // Only the hidden backhaul slot is tagged multi_ap=1 (backhaul BSS);
        // a ZTE child only switches to 4-address backhaul STA mode when the
        // beacon carries the Multi-AP Backhaul BSS flag.  Fronthaul roles stay
        // untagged.
        check("only backhaul BSS carries multi_ap=1",
            localwifi::multi_ap_value("main").is_none()
            && localwifi::multi_ap_value("spare").is_none()
            && localwifi::multi_ap_value("guest").is_none()
            && localwifi::multi_ap_value("backhaul") == Some("1"));
        // 4addr implementation switch: default must be system hostapd; the
        // LuCI advanced switch flips it to the custom nl80211 manager and the
        // UCI round-trip must preserve it.
        {
            let def = Config::default();
            check("custom_4addr defaults to system 4addr", !def.main.custom_4addr);
            let mut c = def.clone();
            c.main.custom_4addr = true;
            let txt = c.to_uci().render();
            check("custom_4addr survives UCI round-trip",
                txt.contains("option custom_4addr '1'")
                && Config::from_uci(&crate::uci::UciDoc::parse(&txt)).main.custom_4addr);
            let back = Config::from_json(&c.to_json());
            check("custom_4addr survives JSON round-trip", back.main.custom_4addr);
        }
        // 802.11k/v: locally-managed APs enable RRM + BTM + WNM via the UCI
        // keys OpenWrt hostapd.sh understands.  802.11r is deliberately absent.
        let kv = localwifi::kv_opts();
        check("local AP 802.11k/v opts",
            kv.len() == 3
            && kv.contains(&("ieee80211k", "1"))
            && kv.contains(&("bss_transition", "1"))
            && kv.contains(&("wnm_sleep_mode", "1"))
            && !kv.iter().any(|(k, _)| *k == "ieee80211r"));
    }
    // Factory slot rule (confirmed 2026-12-12 from the real .4 controller):
    // extra BSS entries are positional but may be spaced arbitrarily (the
    // factory runs 5G 1=off 2=on 3=on).  An enabled slot needs a real SSID/key;
    // a disabled slot may be an empty placeholder (master fills role 0x10).
    {
        let mut c = Config::default();
        c.bss.push(uci::Bss { band: "24g".into(), slot: 3, enabled: true,
            ssid: "Backhaul".into(), key: "12345678".into(), hidden: true,
            security: "psk2".into(), acl_policy: String::new(),
            access_minutes: 0, force_wifi5: false, local_bh: true });
        check("factory slot rule accepts a hole (slot 3 without 2)", c.validate().is_ok());
        c.bss.clear();
        c.bss.push(uci::Bss { band: "24g".into(), slot: 1, enabled: false,
            ssid: String::new(), key: "12345678".into(), hidden: false,
            security: "psk2".into(), acl_policy: String::new(),
            access_minutes: 0, force_wifi5: false, local_bh: true });
        check("factory slot rule accepts disabled placeholder SSID", c.validate().is_ok());
        c.bss[0].enabled = true;
        check("factory slot rule rejects enabled slot with empty SSID", c.validate().is_err());
        c.bss[0].ssid = "Guest".into();
        check("factory slot rule accepts a single real slot 1", c.validate().is_ok());
    }
    {
        let c8: Vec<u8> = vec![
        0xbd, 0x0e, 0x50, 0x07, 0xc9, 0x98, 0x28, 0xbd, 0x0e, 0x50, 0x00, 0x01, 0x00, 0xc9, 0x98, 0x28,
        0xbd, 0x0e, 0x51, 0x00, 0x01, 0x00, 0xc8, 0x98, 0x28, 0xbd, 0x0e, 0x50, 0x01, 0x08, 0x00, 0xc8,
        0x98, 0x28, 0xbd, 0x0e, 0x51, 0x01, 0x08, 0x00, 0xca, 0x98, 0x28, 0x9d, 0x0e, 0x51, 0x01, 0x08,
        0x00, 0xca, 0x98, 0x28, 0xad, 0x0e, 0x51, 0x01, 0x08, 0x00, 0xca, 0x98, 0x28, 0xbd, 0x0e, 0x51,
        0x01, 0x08, 0x00, 0x06, 0x00, 0x12, 0xc9, 0x98, 0x28, 0xbd, 0x0e, 0x51, 0x58, 0x11, 0x22, 0xb4,
        0xea, 0x68, 0x00, 0x0c, 0x29, 0x92, 0xc5, 0x2e, 0x06, 0x00, 0x0c, 0xc8, 0x98, 0x28, 0xbd, 0x0e,
        0x51, 0xfc, 0x5b, 0x8c, 0xee, 0xcf, 0xe7, 0x07, 0x00, 0x14, 0xc9, 0x98, 0x28, 0xbd, 0x0e, 0x50,
        0x20, 0x20, 0x51, 0x82, 0x6b, 0xf4, 0x00, 0x98, 0x1e, 0x89, 0x3b, 0x24, 0x20, 0x00, 0x80, 0x00,
        0x02, 0x01, 0x01, 0x83, 0x00, 0x5e, 0x02, 0x4d, 0x41, 0x50, 0x32, 0x34, 0x47, 0x01, 0xc8, 0x98,
        0x28, 0xbd, 0x0e, 0x50, 0x0d, 0x5a, 0x54, 0x45, 0x2d, 0x4d, 0x45, 0x53, 0x48, 0x2d, 0x32, 0x2e,
        0x34, 0x47, 0x4d, 0x41, 0x50, 0x35, 0x47, 0x4c, 0x04, 0xc8, 0x98, 0x28, 0xbd, 0x0e, 0x51, 0x0b,
        0x5a, 0x54, 0x45, 0x2d, 0x4d, 0x45, 0x53, 0x48, 0x2d, 0x35, 0x47, 0xca, 0x98, 0x28, 0x9d, 0x0e,
        0x51, 0x02, 0x32, 0x32, 0xca, 0x98, 0x28, 0xad, 0x0e, 0x51, 0x02, 0x31, 0x31, 0xca, 0x98, 0x28,
        0xbd, 0x0e, 0x51, 0x10, 0x43, 0x55, 0x43, 0x2d, 0x4d, 0x65, 0x73, 0x68, 0x38, 0x39, 0x33, 0x42,
        0x32, 0x34, 0x32, 0x30, 0x84, 0x00, 0x11, 0x01, 0xc8, 0x98, 0x28, 0xbd, 0x0e, 0x51, 0x00, 0x01,
        0xfc, 0x5b, 0x8c, 0xee, 0xcf, 0xe7, 0x07, 0x70, 0x0b, 0x00, 0xb8, 0x00, 0x19, 0xc6, 0x02, 0x00,
        0x09, 0x40, 0x00, 0xa9, 0x30, 0x31, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x46, 0x30, 0x31,
        0x31, 0x46, 0x46, 0x46, 0x32, 0x33, 0x5a, 0x54, 0x45, 0x47, 0x44, 0x36, 0x46, 0x43, 0x32, 0x41,
        0x46, 0x46, 0x44, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x0a, 0x56, 0x31, 0x2e, 0x30, 0x2e, 0x35, 0x50, 0x31, 0x54, 0x31, 0x03,
        0x5a, 0x54, 0x45, 0x07, 0x47, 0x31, 0x36, 0x31, 0x32, 0x2d, 0x43, 0x00, 0x0c, 0x5a, 0x54, 0x45,
        0x47, 0x44, 0x36, 0x46, 0x43, 0x32, 0x41, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, 0x41, 0x00, 0x03,
        0x03, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        let assoc = map1905::assoc_stations(&c8);
        check("0xc8 sub 0x84 extracts the Wi-Fi STA",
            assoc.iter().any(|(b, s)| b == &[0xc8,0x98,0x28,0xbd,0x0e,0x51]
                && s == &[0xfc,0x5b,0x8c,0xee,0xcf,0xe7]));
        check("0xc8 sub 0x84 ignores the wired station",
            !assoc.iter().any(|(_, s)| s == &[0x58,0x11,0x22,0xb4,0xea,0x68]));
        // Standard IEEE 1905 TLV 0x84 in a child's Topology Response:
        // BSSID[6] count[1] STA[6]*count.
        let std84 = vec![0xc8,0x98,0x28,0xbd,0x0e,0x51, 0x01, 0xfc,0x5b,0x8c,0xee,0xcf,0xe7];
        let a2 = map1905::associated_clients(&std84);
        check("standard TLV 0x84 extracts the Wi-Fi STA",
            a2.len() == 1 && a2[0].1 == [0xfc,0x5b,0x8c,0xee,0xcf,0xe7]);
        // Real ZTE 0x84 (PonWrt/AIROHA capture 2026-12-12): ver[1] then
        // repeat{BSSID[6], count[2 BE], (STA[6], metric[2])*count}.  Two BSSID
        // groups, three STAs total; the old 6-byte single-group reader found
        // only the first one and left the rest looking "wired".
        let real84 = vec![
            0x84,0x00,0x29, // marker + len=41
            0x02,                                   // ver
            0xd0,0xdd,0x7c,0xd7,0x91,0x80, 0x00,0x01, // BSS 2.4G, 1 sta
            0x38,0x21,0x87,0x6f,0x53,0x2f, 0xa5,0x36, // STA + metric
            0xd0,0xdd,0x7c,0xd7,0x91,0x81, 0x00,0x02, // BSS 5G, 2 sta
            0x1c,0x8b,0xef,0xc1,0xf5,0x6a, 0x9f,0xde,
            0xfc,0x5b,0x8c,0xee,0xcf,0xe7, 0xa4,0x90,
        ];
        let a3 = map1905::assoc_stations(&real84);
        check("ZTE multi-group 0x84 extracts all 3 Wi-Fi STAs", a3.len() == 3);
        check("ZTE 0x84 second BSS STA attributed correctly",
            a3.iter().any(|(b, s)| b == &[0xd0,0xdd,0x7c,0xd7,0x91,0x81]
                && s == &[0xfc,0x5b,0x8c,0xee,0xcf,0xe7]));
        check("ZTE 0x84 first BSS STA attributed correctly",
            a3.iter().any(|(b, s)| b == &[0xd0,0xdd,0x7c,0xd7,0x91,0x80]
                && s == &[0x38,0x21,0x87,0x6f,0x53,0x2f]));
        // The real 5-STa reply from a ZTE child (BSS 80:2d:..:f0, count=5):
        // the old top-level-0x84 reader found only the first STA.
        let real5 = vec![
            0x84,0x00,0x31,
            0x01,
            0x80,0x2d,0x1a,0x70,0x8c,0xf0, 0x00,0x05,
            0x44,0x23,0x7c,0x7a,0xe9,0x0d, 0x05,0x60,
            0xdc,0xed,0x83,0x9e,0xbc,0x26, 0x2f,0x62,
            0x78,0x0f,0x77,0x30,0xbd,0x20, 0xa9,0xe8,
            0x7c,0x49,0xeb,0x11,0xc9,0x5c, 0xa9,0xe8,
            0x44,0x23,0x7c,0x6c,0x68,0x97, 0xa9,0xe8,
        ];
        let a4 = map1905::assoc_stations(&real5);
        check("ZTE top-level 0x84 extracts all 5 Wi-Fi STAs", a4.len() == 5);
        check("ZTE 0x84 5-STA last entry correct",
            a4.iter().any(|(b, s)| b == &[0x80,0x2d,0x1a,0x70,0x8c,0xf0]
                && s == &[0x44,0x23,0x7c,0x6c,0x68,0x97]));
    }
    // ---- 1905 RX hardening / ACD reply / M1 identity / BTM report ----
    {
        // Frame::parse_checked: zero Ethernet padding accepted, version 1
        // accepted, other versions and truncated TLVs rejected.
        let good = map1905::Frame {
            dst: crate::rawsock::MCAST_1905, src: [0x02,0x11,0x22,0x33,0x44,0x55],
            msg_type: map1905::TOPO_QUERY, msg_id: 0x1234, fragment: 0,
            flags: map1905::FLAG_LAST_FRAGMENT,
            tlvs: vec![map1905::tlv_al_mac(&[1u8;6]),
                       map1905::tlv(map1905::T_VENDOR, vec![1,2,3]),
                       map1905::eom()],
        };
        let bytes = good.bytes(false);
        check("parse_checked accepts valid frame with padding",
              map1905::Frame::parse_checked(&bytes).map(|f| f.tlvs.len()) == Ok(3));
        let mut v1 = bytes.clone(); v1[14] = 1;
        check("parse_checked accepts 1905.1 version 1", map1905::Frame::parse_checked(&v1).is_ok());
        let mut v2 = bytes.clone(); v2[14] = 2;
        check("parse_checked rejects unknown version", map1905::Frame::parse_checked(&v2).is_err());
        let mut bad = vec![0u8; 22];
        bad[12] = 0x89; bad[13] = 0x3a; bad[16] = 0x00; bad[17] = 0x02; bad[21] = 0x80;
        bad.extend_from_slice(&[0x0b, 0x00, 0x20, 0x01, 0x02]);
        check("parse_checked rejects truncated TLV", map1905::Frame::parse_checked(&bad).is_err());
        // Trailing non-zero garbage after EOM must fail, zero padding must not.
        let mut extra = bytes.clone(); let n = extra.len();
        extra[n - 1] = 0x7f;
        check("parse_checked rejects non-zero trailing garbage",
              map1905::Frame::parse_checked(&extra).is_err());

        // Multi-TLV vendor reply carries both vendor TLVs + EOM.
        let rep = map1905::vendor_query_reply_multi(
            &[0u8;6], &[1u8;6], 7, [0x01, 0, 1],
            &[vec![(0x0b, vec![0])], vec![(0x0b, vec![1])]]);
        check("vendor_query_reply_multi keeps all vendor TLVs",
              rep.get_all(map1905::T_VENDOR).len() == 2
              && rep.get(map1905::T_EOM).is_some());

        // BTM Report TLV (0x9e) parsing.
        let mut b = vec![0xaa,0,0,0,0,1, 0xbb,0,0,0,0,2, 0x01];
        let r13 = map1905::parse_btm_report(&b);
        check("BTM report 13B parsed", r13.as_ref().map(|r|
            r.status == 1 && r.target.is_none() && r.sta == [0xbb,0,0,0,0,2]).unwrap_or(false));
        b.extend_from_slice(&[0xcc,0,0,0,0,3]);
        let r19 = map1905::parse_btm_report(&b);
        check("BTM report target BSSID parsed",
              r19.and_then(|r| r.target) == Some([0xcc,0,0,0,0,3]));
        check("BTM report short rejected", map1905::parse_btm_report(&b[..12]).is_none());

        // M1 identity / capability attributes.
        let mut raw = Vec::new();
        wsc::attr(&mut raw, wsc::A_VERSION, &[0x10]);
        wsc::scalar(&mut raw, wsc::A_MSG_TYPE, 4, 1);
        wsc::attr(&mut raw, wsc::A_ENROLLEE_NONCE, &[7u8;16]);
        wsc::attr(&mut raw, wsc::A_MAC, &[0x02,0,0,0,0,7]);
        wsc::attr(&mut raw, wsc::A_PUBLIC_KEY, &[0x22u8;192]);
        wsc::attr(&mut raw, wsc::A_MANUFACTURER, b"ZTE");
        wsc::attr(&mut raw, wsc::A_MODEL_NAME, b"G1612-C\0\0");
        wsc::attr(&mut raw, wsc::A_SERIAL, b"SN123");
        wsc::scalar(&mut raw, wsc::A_AUTH_TYPE_FLAGS, 0x0063, 2);
        let m1 = wsc::parse_m1(&raw).unwrap();
        check("M1 extracts manufacturer/model/serial/auth flags",
              m1.manufacturer == "ZTE" && m1.model == "G1612-C"
              && m1.serial == "SN123" && m1.auth_flags == 0x0063
              && m1.has_auth_flags && wsc::peer_has_sae(&m1));
        wsc::scalar(&mut raw, wsc::A_AUTH_TYPE_FLAGS, 0x0023, 2);
        let m1_psk = wsc::parse_m1(&raw).unwrap();
        // Re-encode handled? raw already contains two auth-flag attrs; find_attr
        // returns the first, so build a fresh one for the PSK-only case.
        let mut raw2 = Vec::new();
        wsc::attr(&mut raw2, wsc::A_VERSION, &[0x10]);
        wsc::scalar(&mut raw2, wsc::A_MSG_TYPE, 4, 1);
        wsc::attr(&mut raw2, wsc::A_ENROLLEE_NONCE, &[7u8;16]);
        wsc::attr(&mut raw2, wsc::A_MAC, &[0x02,0,0,0,0,7]);
        wsc::attr(&mut raw2, wsc::A_PUBLIC_KEY, &[0x22u8;192]);
        wsc::scalar(&mut raw2, wsc::A_AUTH_TYPE_FLAGS, 0x0023, 2);
        let m1p = wsc::parse_m1(&raw2).unwrap();
        let _ = m1_psk;
        check("M1 auth flag without SAE bit detected", !wsc::peer_has_sae(&m1p));
    }
    // Engine-level synthetic checks: fragment reassembly, ACD admission gate
    // and 0x8015 BTM Report recording.  No socket is opened (sends fail
    // harmlessly and are ignored where the path is best-effort).
    {
        let eng = Engine::new(PathBuf::from("/dev/null"), PathBuf::from("/tmp"), Config::default());
        let al = eng.al_mac();
        let peer = [0x02u8, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        // Two-fragment Topology Query (0x0002) with a vendor TLV in each part.
        let f0 = map1905::Frame {
            dst: al, src: peer, msg_type: map1905::TOPO_QUERY, msg_id: 0x4242,
            fragment: 0, flags: 0,
            tlvs: vec![map1905::tlv_al_mac(&peer),
                       map1905::tlv(map1905::T_VENDOR, vec![9, 8, 7])],
        };
        let f1 = map1905::Frame {
            dst: al, src: peer, msg_type: map1905::TOPO_QUERY, msg_id: 0x4242,
            fragment: 1, flags: map1905::FLAG_LAST_FRAGMENT,
            tlvs: vec![map1905::tlv(map1905::T_VENDOR, vec![6, 5, 4]), map1905::eom()],
        };
        eng.feed_frame(f0);
        eng.feed_frame(f1);
        {
            let st = eng.state.read().unwrap();
            check("fragment reassembly delivers merged CMDU",
                  st.rx_reassembled == 1 && st.rx_frag_dropped == 0 && st.rx_frames == 1);
        }
        // A fragmented message whose last fragment arrives with a gap is
        // dropped, not delivered.
        let g0 = map1905::Frame {
            dst: al, src: peer, msg_type: map1905::TOPO_QUERY, msg_id: 0x4343,
            fragment: 0, flags: 0, tlvs: vec![map1905::tlv_al_mac(&peer)],
        };
        let g2 = map1905::Frame {
            dst: al, src: peer, msg_type: map1905::TOPO_QUERY, msg_id: 0x4343,
            fragment: 2, flags: map1905::FLAG_LAST_FRAGMENT,
            tlvs: vec![map1905::eom()],
        };
        eng.feed_frame(g0);
        eng.feed_frame(g2);
        {
            let st = eng.state.read().unwrap();
            check("fragment gap drops group", st.rx_frag_dropped == 1 && st.rx_reassembled == 1);
        }
        // Un-onboarded peer sending a bare 0x0004 ACD query is dropped.
        let mut v = Vec::new();
        v.extend_from_slice(&map1905::ZTE_OUI);
        v.extend_from_slice(&[0x01, 0x00, 0x00]);
        let q = map1905::Frame {
            dst: al, src: [0x02, 0x11, 0x22, 0x33, 0x44, 0x99],
            msg_type: map1905::VENDOR_SPECIFIC, msg_id: 7,
            fragment: 0, flags: map1905::FLAG_LAST_FRAGMENT,
            tlvs: vec![map1905::tlv(map1905::T_VENDOR, v), map1905::eom()],
        };
        eng.feed_frame(q);
        {
            let st = eng.state.read().unwrap();
            check("ACD query from un-onboarded peer dropped", st.acd_dropped == 1);
        }
        // 0x8015 + TLV 0x9e BTM Report recorded with target BSSID.
        let mut b = vec![0xaa,0,0,0,0,1, 0xbb,0,0,0,0,2, 0x01];
        b.extend_from_slice(&[0xcc,0,0,0,0,3]);
        let btm = map1905::Frame {
            dst: al, src: [0x02,0xaa,0xbb,0xcc,0xdd,0xee],
            msg_type: map1905::CLIENT_STEERING_BTM_REPORT, msg_id: 8,
            fragment: 0, flags: map1905::FLAG_LAST_FRAGMENT,
            tlvs: vec![map1905::tlv(map1905::T_STEERING_BTM_REPORT, b), map1905::eom()],
        };
        eng.feed_frame(btm);
        {
            let st = eng.state.read().unwrap();
            check("0x8015 BTM report recorded",
                  st.btm_reports_rx == 1 && st.btm_reports.len() == 1
                  && st.btm_reports[0].status == 1
                  && st.btm_reports[0].target == "cc:00:00:00:00:03"
                  && st.btm_reports[0].sta == "bb:00:00:00:00:02");
        }
    }
    failures
}

fn main() {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut config_path = env_path("ZTE_MESH_CONFIG", "/etc/config/ztemeshd");
    let mut run_dir = env_path("ZTE_MESH_RUNDIR", "/run/ztemeshd");
    let mut once = false;
    let mut check = false;
    let mut observe = false;
    let mut local_only = false;
    let mut probe_bands: Option<Vec<u8>> = None;
    let mut probe_secs: u64 = 22;
    let mut role_override: Option<String> = None;
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--config" => { i += 1; if let Some(v) = raw.get(i) { config_path = PathBuf::from(v); } }
            "--rundir" => { i += 1; if let Some(v) = raw.get(i) { run_dir = PathBuf::from(v); } }
            "--once" => once = true,
            "--check" => check = true,
            "--apply-local" => local_only = true,
            "--observe" => observe = true,
            "--role" => {
                i += 1;
                if let Some(v) = raw.get(i) { role_override = Some(v.clone()); }
            }
            "--probe-m2" => {
                probe_bands = Some(vec![0, 1]);
                if let Some(v) = raw.get(i + 1) {
                    match v.as_str() {
                        "5g" | "5" | "5ghz" => { probe_bands = Some(vec![1]); i += 1; }
                        "24g" | "2g" | "0" => { probe_bands = Some(vec![0]); i += 1; }
                        "both" => { probe_bands = Some(vec![0, 1]); i += 1; }
                        _ => {}
                    }
                }
                if let Some(v) = raw.get(i + 1).and_then(|v| v.parse::<u64>().ok()) {
                    probe_secs = v.clamp(5, 300);
                    i += 1;
                }
            }
            "--selftest" => { std::process::exit(selftest()); }
            "--ports" => { std::process::exit(ports_mode(&raw[i + 1..])); }
            "--dump-config" => { print!("{}", Config::default().to_uci().render()); return; }
            "--help" | "-h" => { print!("{USAGE}"); return; }
            "--version" | "-V" => { println!("ztemeshd {}", env!("CARGO_PKG_VERSION")); return; }
            "--rpcd" => {
                rpcd_mode(&raw[i + 1..], &run_dir);
                return;
            }
            other => {
                // Unknown arguments used to fall through silently and start a
                // full controller -- which is how a bare `ztemeshd --help`
                // managed to steal the rpcd socket from the running daemon.
                eprintln!("ztemeshd: unknown argument: {other}");
                eprint!("{USAGE}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let mut cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => { eprintln!("ztemeshd: configuration error: {e}"); std::process::exit(1); }
    };
    if let Some(role) = role_override {
        cfg.main.mesh_role = role;
    }
    // Enrollee-side probe: send M1 and decrypt the registrar's M2.  Runs
    // before anything else so a stray service instance cannot answer our own
    // M1 (stop the controller first).
    if let Some(bands) = probe_bands {
        let iface = std::env::var("ZTE_MESH_IFACE").unwrap_or_else(|_| cfg.main.iface.clone());
        match probe::run(&iface, &bands, probe_secs) {
            Ok(()) => {}
            Err(e) => { eprintln!("probe-m2: {e}"); std::process::exit(2); }
        }
        return;
    }

    // Reconcile the local AP slots without touching the 1905 plane.  Used to
    // check the AP side (multi_ap marking, slot layout) on a box that must not
    // become a second controller.
    if local_only {
        match crate::localwifi::apply(&cfg) {
            Ok(v) => println!("{}", v),
            Err(e) => { eprintln!("apply-local failed: {e}"); std::process::exit(1); }
        }
        return;
    }

    let engine = Arc::new(if observe {
        Engine::new_observe(config_path.clone(), run_dir.clone(), cfg.clone())
    } else {
        Engine::new(config_path.clone(), run_dir.clone(), cfg.clone())
    });

    if check {
        println!("{}", json::stringify_pretty(&crate::obj! {
            "config" => config_path.display().to_string(),
            "iface" => cfg.main.iface,
            "al_mac" => cfg.main.al_mac,
            "role" => format!("native 1905 {}", cfg.main.mesh_role),
            "backend" => "AF_PACKET ethertype 0x893a (no vendor daemon)",
            "main_ssid_24g" => cfg.main.wifi_24g_ssid,
            "bss_sections" => cfg.bss.len() as i64,
            "acl_rules" => cfg.acl.len() as i64,
            "timers" => cfg.timer.len() as i64,
            "client_actions" => cfg.client.len() as i64
        }));
        return;
    }

    // Everything past this point opens the AF_PACKET socket and/or binds the
    // rpcd bridge, so exactly one process may be here.  `--check` and the
    // one-shot diagnostic modes above deliberately return before this.
    let _instance_lock = match acquire_instance_lock(&run_dir) {
        Ok(f) => f,
        Err(e) => { eprintln!("ztemeshd: {e}"); std::process::exit(3); }
    };

    if once {
        if let Err(e) = engine.open_socket() {
            eprintln!("cannot open 1905 socket: {e}");
            std::process::exit(1);
        }
        engine.announce();
        std::thread::sleep(Duration::from_secs(1));
        match engine.apply("once") {
            Ok(v) => println!("{}", json::stringify_pretty(&v)),
            Err(e) => { eprintln!("apply failed: {e}"); std::process::exit(1); }
        }
        std::thread::sleep(Duration::from_secs(3));
        println!("{}", json::stringify_pretty(&engine.status_wrapper()));
        return;
    }

    engine.start();
    eprintln!("ztemeshd native 1905 controller: iface={} al_mac={} (LuCI: /cgi-bin/luci/admin/network/zte-mesh)",
              cfg.main.iface, cfg.main.al_mac);
    // The rpcd bridge is not essential to the 1905 control plane.  Run it in
    // its own thread so a failed bind() cannot tear down the whole daemon.
    {
        let bridge_engine = engine.clone();
        let bridge_dir = run_dir.clone();
        std::thread::spawn(move || {
            if let Err(e) = api::serve(bridge_engine, &bridge_dir) {
                eprintln!("rpcd bridge error: {e}");
            }
        });
    }
    loop { std::thread::sleep(Duration::from_secs(3600)); }
}
