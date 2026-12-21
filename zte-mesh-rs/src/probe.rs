//! Enrollee-side WSC probe (diagnostic only).
//!
//! We can author M2 all day, but everything interesting in it is AES-encrypted
//! under a DH-derived KeyWrapKey, so the only way to learn *what the factory
//! controller actually says* is to be the enrollee: send an AP Autoconfiguration
//! Search plus a WSC M1, then decrypt the M2 that comes back with our own DH
//! secret.
//!
//! This is what tells us whether the 4th (backhaul) BSS list really carries a
//! marker that the agent demands before it enumerates slot 3 in the private
//! 0x0004 phase.
//!
//! It is never reachable from the service path; run it by hand with
//! `ztemeshd --probe-m2 [24g|5g] [seconds]` after stopping the controller (a
//! second controller on the wire would answer the M1 first).

use crate::{crypto, map1905 as m, rawsock, wsc};
use std::time::{Duration, Instant};

fn pad_text(s: &str, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    let src = s.as_bytes();
    let len = src.len().min(n);
    v[..len].copy_from_slice(&src[..len]);
    v
}

/// M1 attribute list, byte-identical to what a G1612 enrollee sends (attribute
/// order matters to the ZTE registrar: it walks the list once, front to back).
pub fn m1_list(mac: &[u8; 6], nonce: &[u8; 16], public: &[u8; 192], band: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(560);
    let mut uuid_e = vec![0u8; 10];
    uuid_e.extend_from_slice(mac);
    wsc::scalar(&mut out, wsc::A_VERSION, 0x10, 1);
    wsc::scalar(&mut out, wsc::A_MSG_TYPE, 0x04, 1);
    wsc::attr(&mut out, wsc::A_UUID_E, &uuid_e);
    wsc::attr(&mut out, wsc::A_MAC, mac);
    wsc::attr(&mut out, wsc::A_ENROLLEE_NONCE, nonce);
    wsc::attr(&mut out, wsc::A_PUBLIC_KEY, public);
    wsc::scalar(&mut out, wsc::A_AUTH_TYPE_FLAGS, 0x0063, 2);
    wsc::scalar(&mut out, wsc::A_ENCR_TYPE_FLAGS, 0x000f, 2);
    wsc::scalar(&mut out, wsc::A_CONN_TYPE, 0x01, 1);
    wsc::scalar(&mut out, wsc::A_CONFIG_METHODS, 0x01aa, 2);
    // 0x1044 rides with a constant 0x02 in every factory M1.
    out.extend_from_slice(&[0x10, 0x44, 0x00, 0x01, 0x02]);
    wsc::attr(&mut out, wsc::A_MANUFACTURER, &pad_text("ZTE", 64));
    wsc::attr(&mut out, wsc::A_MODEL_NAME, &pad_text("G1612-C", 32));
    wsc::attr(&mut out, wsc::A_MODEL_NUMBER, &pad_text("G1612-C", 32));
    wsc::attr(&mut out, wsc::A_SERIAL, &pad_text("01FFFFFF011FF23ZTEGD6FC2AFFD2", 32));
    wsc::attr(&mut out, wsc::A_PRIMARY_DEVICE_TYPE, &[0x00, 0x06, 0x00, 0x50, 0xf2, 0x04, 0x00, 0x01]);
    wsc::attr(&mut out, wsc::A_DEVICE_NAME, &pad_text("G1612-C", 32));
    // ZTE band encoding: 0x01 = 2.4 GHz, 0x02 = 5 GHz (the radio *index* is
    // what our own code uses internally, hence the +1).
    wsc::scalar(&mut out, wsc::A_RF_BANDS, if band == 1 { 0x02 } else { 0x01 }, 1);
    wsc::scalar(&mut out, wsc::A_ASSOC_STATE, 0, 2);
    wsc::scalar(&mut out, wsc::A_DEVICE_PASSWORD_ID, 0, 2);
    wsc::scalar(&mut out, wsc::A_CONFIG_ERROR, 0, 2);
    wsc::scalar(&mut out, wsc::A_OS_VERSION, 1, 4);
    out
}

pub fn radio_caps(band: u8) -> Vec<u8> {
    let mut v = if band == 1 { m::RADIO_5G.to_vec() } else { m::RADIO_24G.to_vec() };
    // opclass + a few channel bytes, exactly the shape the agent sends.
    if band == 1 {
        v.extend_from_slice(&[0x04, 0x04, 0x73, 0x00, 0x00, 0x76, 0x00, 0x00, 0x7c, 0x00, 0x00, 0x7d, 0x00, 0x00]);
    } else {
        v.extend_from_slice(&[0x04, 0x02, 0x51, 0x00, 0x00, 0x54, 0x00, 0x00]);
    }
    v
}

fn hex_dump(tag: &str, b: &[u8]) {
    println!("  {tag} ({} B):", b.len());
    for chunk in b.chunks(16) {
        let hex: Vec<String> = chunk.iter().map(|x| format!("{x:02x}")).collect();
        let txt: String = chunk.iter()
            .map(|&c| if (32..127).contains(&c) { c as char } else { '.' })
            .collect();
        println!("    {:<47}  {txt}", hex.join(" "));
    }
}

pub fn attr_list(plain: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= plain.len() {
        let id = u16::from_be_bytes([plain[i], plain[i + 1]]);
        let len = u16::from_be_bytes([plain[i + 2], plain[i + 3]]) as usize;
        i += 4;
        if i + len > plain.len() { break; }
        out.push((id, plain[i..i + len].to_vec()));
        i += len;
    }
    out
}

/// Decrypt one M2 attribute list; returns the plaintext attribute list.
pub fn decrypt_m2(list: &[u8], secret: &[u8; 32], our_nonce: &[u8; 16], our_mac: &[u8; 6])
    -> Result<Vec<u8>, String>
{
    let pub_raw = wsc::find_attr(list, wsc::A_PUBLIC_KEY).ok_or("M2 has no registrar public key")?;
    if pub_raw.len() != 192 { return Err(format!("registrar key length {}", pub_raw.len())); }
    let mut reg_pub = [0u8; 192];
    reg_pub.copy_from_slice(&pub_raw);
    let rn = wsc::find_attr(list, wsc::A_REGISTRAR_NONCE).ok_or("M2 has no registrar nonce")?;
    if rn.len() != 16 { return Err("registrar nonce length".into()); }
    let mut reg_nonce = [0u8; 16];
    reg_nonce.copy_from_slice(&rn);
    let enc = wsc::find_attr(list, wsc::A_ENCRYPTED_SETTINGS).ok_or("M2 has no encrypted settings")?;

    let dhkey = crypto::dh_shared_digest(secret, &reg_pub);
    let keys = crypto::registrar_keys_from_dhkey(&dhkey, our_nonce, our_mac, &reg_nonce);
    let mut authkey = [0u8; 32];
    authkey.copy_from_slice(&keys[..32]);
    let mut keywrap = [0u8; 32];
    keywrap.copy_from_slice(&keys[32..64]);

    let plain = crypto::wsc_decrypt(&keywrap, &enc)?;
    // Self-check: the Key Wrap Authenticator covers everything before it.
    if let Some((id, _)) = attr_list(&plain).iter().rev().find(|(id, _)| *id == wsc::A_KEY_WRAP_AUTH) {
        let _ = id;
        let cut = plain.len() - 4 - 8;
        let mut plain_at_attr = plain.clone();
        plain_at_attr.truncate(cut);
        let want = crypto::hmac8(&authkey, &plain_at_attr);
        let got = wsc::find_attr(&plain, wsc::A_KEY_WRAP_AUTH).unwrap_or_default();
        if got != want.to_vec() {
            return Err("Key Wrap Authenticator mismatch (wrong DH/KDF, or IV is not prefixed)".into());
        }
    }
    Ok(plain)
}

fn show_plain(plain: &[u8]) {
    for (id, v) in attr_list(plain) {
        let shown = match id {
            wsc::A_SSID => format!("\"{}\"", String::from_utf8_lossy(&v)),
            wsc::A_NETWORK_KEY => format!("\"{}\"", String::from_utf8_lossy(&v)),
            wsc::A_AUTH_TYPE | wsc::A_ENCR_TYPE => format!("0x{:04x}", u16::from_be_bytes([v[0], v[1]])),
            wsc::A_MULTI_AP_EXT => format!("{}  <-- Multi-AP extension", v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")),
            _ => format!("{} B {}", v.len(), v.iter().take(8).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")),
        };
        println!("    {id:04x} {shown}");
    }
}

/// Probe every requested band in one session.  The factory registrar picks the
/// band from its own per-enrollee progression, so a single M1 only ever yields
/// one band: 2.4 GHz first, then 5 GHz.
pub fn run(iface: &str, bands: &[u8], secs: u64) -> Result<(), String> {
    let sock = rawsock::RawSocket::open(iface).map_err(|e| format!("open {iface}: {e}"))?;
    // ZTE_PROBE_MAC lets us test whether the registrar's answer depends on the
    // enrollee identity it may have cached from earlier sessions.
    let mac = std::env::var("ZTE_PROBE_MAC").ok()
        .and_then(|s| rawsock::parse_mac(&s))
        .unwrap_or(sock.mac);
    println!("probe-m2: iface={iface} al_mac={} bands={bands:?}", rawsock::mac_text(&mac));
    for &band in bands {
        probe_one(&sock, &mac, band, secs)?;
    }
    Ok(())
}

fn probe_one(sock: &rawsock::RawSocket, mac: &[u8; 6], band: u8, secs: u64) -> Result<(), String> {
    let mac = *mac;
    println!("\n=== probe band {} ({} GHz)", band, if band == 1 { "5" } else { "2.4" });

    let sl = crypto::random_bytes(32).map_err(|e| e.to_string())?;
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&sl);
    let public = crypto::dh_public_key(&secret);
    let nl = crypto::random_bytes(16).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nl);

    // ---- 1. AP Autoconfiguration Search -------------------------------------
    let mid_search = u16::from_be_bytes([nl[0], nl[1]]);
    let search = m::Frame {
        dst: rawsock::MCAST_1905,
        src: mac,
        msg_type: m::AP_AUTOCONF_SEARCH,
        msg_id: mid_search,
        fragment: 0,
        flags: m::FLAG_LAST_FRAGMENT | m::FLAG_RELAY,
        tlvs: vec![
            m::tlv(m::T_AL_MAC, mac.to_vec()),
            m::tlv(m::T_SEARCHED_ROLE, vec![0x00]),
            // The agent sends 0x00 here for both radios -- the band is selected
            // by A_RF_BANDS (0x103c) in the M1, not by the search TLV.
            m::tlv(m::T_AUTOCONF_BAND, vec![0x00]),
            m::tlv(m::T_SUPPORTED_SERVICE, vec![0x01, 0x01]),
            m::tlv(m::T_SEARCHED_SERVICE, vec![0x01, 0x00]),
            m::zte_identity_vendor(),
            m::eom(),
        ],
    };
    let bytes = search.bytes(false);
    sock.send(&bytes, &rawsock::MCAST_1905).map_err(|e| format!("send search: {e}"))?;
    println!("sent 0x0007 (Autoconf Search) mid=0x{mid_search:04x}, {} B", bytes.len());

    // ---- 2. Wait for 0x0008 and learn who the registrar is ------------------
    let t0 = Instant::now();
    let mut registrar: Option<[u8; 6]> = None;
    while t0.elapsed() < Duration::from_secs(6) {
        match sock.recv() {
            Ok(Some(raw)) => {
                let f = match m::Frame::parse(&raw) { Some(f) => f, None => continue };
                if f.msg_type == m::AP_AUTOCONF_RESPONSE && f.msg_id == mid_search {
                    registrar = Some(f.src);
                    println!("got 0x0008 from {} -> registrar", rawsock::mac_text(&f.src));
                    break;
                }
            }
            Ok(None) => continue,
            Err(e) => return Err(format!("recv: {e}")),
        }
    }
    let registrar = match registrar {
        Some(r) => r,
        None => return Err("no 0x0008 within 6 s: no controller answered the search".into()),
    };

    // ---- 3. WSC M1 ---------------------------------------------------------
    let m1 = m1_list(&mac, &nonce, &public, band);
    let mid_m1 = mid_search.wrapping_add(0x10);
    let frame = m::Frame {
        dst: registrar,
        src: mac,
        msg_type: m::AP_AUTOCONF_WSC,
        msg_id: mid_m1,
        fragment: 0,
        flags: m::FLAG_LAST_FRAGMENT,
        tlvs: vec![
            m::tlv(m::T_WSC, m1.clone()),
            m::tlv(0x85, radio_caps(band)),
            m::zte_identity_vendor(),
            m::eom(),
        ],
    };
    let bytes = frame.bytes(false);
    sock.send(&bytes, &registrar).map_err(|e| format!("send M1: {e}"))?;
    let rf = wsc::find_attr(&m1, wsc::A_RF_BANDS).map(|v| v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")).unwrap_or_default();
    println!("sent 0x0009 M1 mid=0x{mid_m1:04x} list={} B cmdu={} B rf_bands={rf}", m1.len(), bytes.len());

    // ---- 4. Collect and decrypt the M2 -------------------------------------
    let mut groups: Vec<(u16, Vec<Vec<u8>>)> = Vec::new();
    let mut seen = 0usize;
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        match sock.recv() {
            Ok(Some(raw)) => {
                let f = match m::Frame::parse(&raw) { Some(f) => f, None => continue };
                if f.msg_type != m::AP_AUTOCONF_WSC || f.src != registrar { continue; }
                if f.dst != mac && f.dst != rawsock::MCAST_1905 { continue; }
                let lists: Vec<Vec<u8>> = f.get_all(m::T_WSC).into_iter()
                    .filter(|t| wsc::find_attr(&t.value, wsc::A_MSG_TYPE).map(|v| v.first() == Some(&5)) == Some(true))
                    .map(|t| t.value.clone())
                    .collect();
                if lists.is_empty() { continue; }
                seen += 1;
                println!("  <- M2 frag={} flags=0x{:02x} mid=0x{:04x} lists={} ({} B)",
                         f.fragment, f.flags, f.msg_id, lists.len(), raw.len());
                match groups.iter_mut().find(|(gid, _)| *gid == f.msg_id) {
                    Some((_, v)) => v.extend(lists),
                    None => groups.push((f.msg_id, lists)),
                }
                if f.flags & m::FLAG_LAST_FRAGMENT != 0 { continue; }
            }
            Ok(None) => continue,
            Err(e) => return Err(format!("recv: {e}")),
        }
    }
    if seen == 0 {
        println!("no M2 received in {secs} s");
        return Err("no M2".into());
    }

    for (gid, lists) in &groups {
        println!("\n=== M2 message mid=0x{gid:04x}: {} BSS list(s)", lists.len());
        for (idx, list) in lists.iter().enumerate() {
            println!("\n--- list {} ({} B encrypted shell)", idx + 1, list.len());
            // Outer (clear) attributes first: these are what a sniffer sees.
            let outer: Vec<String> = attr_list(list).iter()
                .map(|(id, v)| match *id {
                    wsc::A_RF_BANDS => format!("103c:{}", v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")),
                    _ => format!("{id:04x}:{}", v.len()),
                }).collect();
            let band_outer = wsc::find_attr(list, wsc::A_RF_BANDS)
                .map(|v| v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(""))
                .unwrap_or_default();
            println!("  outer attrs: {}", outer.join(" "));
            match decrypt_m2(list, &secret, &nonce, &mac) {
                Ok(plain) => {
                    let ssid = wsc::find_attr(&plain, wsc::A_SSID)
                        .map(|v| String::from_utf8_lossy(&v).to_string()).unwrap_or_default();
                    let key = wsc::find_attr(&plain, wsc::A_NETWORK_KEY)
                        .map(|v| String::from_utf8_lossy(&v).to_string()).unwrap_or_default();
                    let mae = wsc::find_attr(&plain, wsc::A_MULTI_AP_EXT)
                        .map(|v| v.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "))
                        .unwrap_or_else(|| "-".into());
                    let mac = wsc::find_attr(&plain, wsc::A_MAC)
                        .map(|v| rawsock::mac_text(&{ let mut m=[0u8;6]; m.copy_from_slice(&v[..6]); m }))
                        .unwrap_or_else(|| "-".into());
                    println!("  SUMMARY band=0x{band_outer} ssid=\"{ssid}\" key=\"{key}\" bssid={mac} multi_ap=[{mae}] {} B", plain.len());
                    hex_dump("plaintext", &plain);
                    show_plain(&plain);
                }
                Err(e) => println!("  decrypt failed: {e}"),
            }
        }
    }
    Ok(())
}
