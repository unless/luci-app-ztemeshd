//! WSC (Wi-Fi Simple Config) Registrar: turn an agent's M1 into M2 messages
//! carrying the LuCI WLAN profile, then wrap them in CMDU 0x0009 fragments.
//!
//! A ZTE agent sends one M1 per radio.  The factory controller answers with a
//! fragmented 0x0009 holding four WSC TLVs (the four BSS slots of that radio),
//! each a complete M2 attribute list with its own DH keys and encrypted
//! settings.  Verified against the 198-frame cold-join capture.

use crate::crypto::{self, hmac8, random_bytes, wsc_encrypt};
use crate::map1905::{self, Frame};

pub const A_VERSION: u16 = 0x104a;
pub const A_MSG_TYPE: u16 = 0x1022;
pub const A_UUID_E: u16 = 0x1047;
pub const A_MAC: u16 = 0x1020;
pub const A_ENROLLEE_NONCE: u16 = 0x101a;
pub const A_PUBLIC_KEY: u16 = 0x1032;
pub const A_AUTH_TYPE_FLAGS: u16 = 0x1004;
pub const A_ENCR_TYPE_FLAGS: u16 = 0x1010;
pub const A_CONN_TYPE: u16 = 0x100d;
pub const A_CONFIG_METHODS: u16 = 0x1008;
pub const A_MANUFACTURER: u16 = 0x1021;
pub const A_MODEL_NAME: u16 = 0x1023;
pub const A_MODEL_NUMBER: u16 = 0x1024;
pub const A_SERIAL: u16 = 0x1042;
pub const A_PRIMARY_DEVICE_TYPE: u16 = 0x1054;
pub const A_DEVICE_NAME: u16 = 0x1011;
pub const A_RF_BANDS: u16 = 0x103c;
pub const A_ASSOC_STATE: u16 = 0x1002;
pub const A_CONFIG_ERROR: u16 = 0x1009;
pub const A_DEVICE_PASSWORD_ID: u16 = 0x1012;
pub const A_OS_VERSION: u16 = 0x102d;
pub const A_REGISTRAR_NONCE: u16 = 0x1039;
pub const A_UUID_R: u16 = 0x1048;
pub const A_ENCRYPTED_SETTINGS: u16 = 0x1018;
pub const A_AUTHENTICATOR: u16 = 0x1005;
pub const A_SSID: u16 = 0x1045;
pub const A_AUTH_TYPE: u16 = 0x1003;
pub const A_ENCR_TYPE: u16 = 0x100f;
pub const A_NETWORK_KEY: u16 = 0x1027;
pub const A_MULTI_AP_EXT: u16 = 0x1049;
pub const A_KEY_WRAP_AUTH: u16 = 0x101e;

/// WSC attributes are [type(2) length(2) value], big endian.
pub fn attr(out: &mut Vec<u8>, tag: u16, value: &[u8]) {
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

pub fn scalar(out: &mut Vec<u8>, tag: u16, value: u32, n: usize) {
    let bytes = value.to_be_bytes();
    attr(out, tag, &bytes[4 - n..]);
}

pub fn find_attr(data: &[u8], tag: u16) -> Option<Vec<u8>> {
    let mut at = 0;
    while at + 4 <= data.len() {
        let t = u16::from_be_bytes([data[at], data[at + 1]]);
        let n = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
        at += 4;
        if at + n > data.len() { return None; }
        if t == tag { return Some(data[at..at + n].to_vec()); }
        at += n;
    }
    None
}

fn fixed_text(text: &str, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    let src = text.as_bytes();
    let len = src.len().min(n);
    v[..len].copy_from_slice(&src[..len]);
    v
}

#[derive(Clone, Debug)]
pub struct M1 {
    pub raw: Vec<u8>,
    pub nonce: [u8; 16],
    pub mac: [u8; 6],
    pub public: [u8; 192],
    /// Peer identity / capability attributes (optional in M1, present on real
    /// ZTE agents: Manufacturer "ZTE", Model Name "G1612-C", serial, ...).
    /// Extracted so the node table can show the real model/serial and the M2
    /// capability flags can follow what the peer actually supports.
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub device_name: String,
    pub auth_flags: u16,
    pub encr_flags: u16,
    pub has_auth_flags: bool,
    pub has_encr_flags: bool,
}

/// WSC text attribute: NUL-padded UTF-8; trim at the first NUL and blanks.
fn text_attr(data: &[u8], tag: u16) -> String {
    match find_attr(data, tag) {
        Some(v) => {
            let end = v.iter().position(|b| *b == 0).unwrap_or(v.len());
            String::from_utf8_lossy(&v[..end]).trim().to_string()
        }
        None => String::new(),
    }
}

fn u16_attr(data: &[u8], tag: u16) -> Option<u16> {
    let v = find_attr(data, tag)?;
    if v.len() != 2 { return None; }
    Some(u16::from_be_bytes([v[0], v[1]]))
}

pub fn parse_m1(data: &[u8]) -> Result<M1, String> {
    if data.len() < 64 { return Err("M1 too short".into()); }
    let mt = find_attr(data, A_MSG_TYPE).ok_or("M1 has no message type")?;
    if mt.first() != Some(&4) { return Err("not a WSC M1".into()); }
    let nonce = find_attr(data, A_ENROLLEE_NONCE).ok_or("M1 has no enrollee nonce")?;
    let mac = find_attr(data, A_MAC).ok_or("M1 has no MAC")?;
    let public = find_attr(data, A_PUBLIC_KEY).ok_or("M1 has no public key")?;
    if nonce.len() != 16 || mac.len() != 6 || public.len() != 192 {
        return Err(format!("M1 attribute length mismatch: nonce={} mac={} pub={}",
                           nonce.len(), mac.len(), public.len()));
    }
    let mut n = [0u8; 16]; n.copy_from_slice(&nonce);
    let mut m = [0u8; 6]; m.copy_from_slice(&mac);
    let mut p = [0u8; 192]; p.copy_from_slice(&public);
    let auth_flags = u16_attr(data, A_AUTH_TYPE_FLAGS);
    let encr_flags = u16_attr(data, A_ENCR_TYPE_FLAGS);
    Ok(M1 {
        raw: data.to_vec(), nonce: n, mac: m, public: p,
        manufacturer: text_attr(data, A_MANUFACTURER),
        model: text_attr(data, A_MODEL_NAME),
        serial: text_attr(data, A_SERIAL),
        device_name: text_attr(data, A_DEVICE_NAME),
        auth_flags: auth_flags.unwrap_or(0),
        encr_flags: encr_flags.unwrap_or(0),
        has_auth_flags: auth_flags.is_some(),
        has_encr_flags: encr_flags.is_some(),
    })
}

/// Whether the peer advertises WPA3-SAE support in its M1 authentication type
/// flags (bit 0x0040).  A missing/zero attribute is treated as "supports SAE"
/// so M2 stays byte-identical to the factory capture for agents that omit it.
pub fn peer_has_sae(m1: &M1) -> bool {
    !m1.has_auth_flags || m1.auth_flags == 0 || (m1.auth_flags & 0x0040) != 0
}

/// Band an agent's M1 declares.  A_RF_BANDS (0x103c) is a bit mask: bit0 =
/// 2.4 GHz, bit1 = 5 GHz.  golden-coldjoin.pcap #47/#48 carry 01 / 02, so the
/// M1 itself is the authoritative band selector -- the AP-Radio-Identifier TLV
/// is missing on some M1s.
pub fn m1_band(m1: &M1) -> Option<u8> { find_attr(&m1.raw, A_RF_BANDS).and_then(|v| v.first().copied()) }

#[derive(Clone, Debug)]
pub struct Profile {
    pub ssid: String,
    pub key: String,
    /// Original LuCI security name: none / psk2 / psk-mixed / sae / sae-mixed
    pub security: String,
    pub enabled: bool,
    pub hidden: bool,
    pub radio: usize,
    pub slot: u8,
}

/// Multi-AP BSS role byte written into A_MULTI_AP_EXT (00:37:2a 06 01 <role>).
/// 0x00 fronthaul/enabled, 0x40 backhaul, 0x10 disabled.  Kept as a pure
/// function so the selftest can pin the factory semantics.
pub fn bss_role(profile: &Profile) -> u8 {
    if !profile.enabled { 0x10 }
    else if profile.slot == 3 && profile.radio == 1 { 0x40 }
    else { 0x00 }
}

impl Profile {
    /// WSC AuthType / EncrType values for this profile.  Pure SAE and
    /// SAE-mixed fall back to WPA2-PSK when the peer's M1 does not advertise
    /// SAE (bit 0x0040); otherwise a SAE-only M2 could never be applied.
    fn auth_encr(&self, peer_sae: bool) -> (u32, u32) {
        match self.security.as_str() {
            "none" => (0x0001, 0x0001),
            "psk2" => (0x0020, 0x0008),
            "psk-mixed" => (0x0022, 0x000c),
            "sae" => (if peer_sae { 0x0040 } else { 0x0020 }, 0x0008),
            "sae-mixed" => (if peer_sae { 0x0060 } else { 0x0020 }, 0x0008),
            _ => (0x0020, 0x0008),
        }
    }
}

/// Registrar material shared by the four M2 lists of one 0x0009 message.
/// Only one 1536-bit exponentiation is needed per M1 (the DH shared secret);
/// each M2 still gets its own registrar nonce and AES IV so the four messages
/// are cryptographically distinct and cannot be treated as replays.
pub struct RegistrarSession {
    pub public: [u8; 192],
    pub dhkey: [u8; 32],
}

pub fn prepare_session(m1: &M1) -> RegistrarSession {
    let (secret, public) = crypto::controller_dh_keypair();
    RegistrarSession {
        public: *public,
        dhkey: crypto::dh_shared_digest(secret, &m1.public),
    }
}

/// One complete M2 attribute list for one BSS.  The encrypted settings carry
/// SSID, authentication/encryption types, network key and the Multi-AP
/// extension; the authenticator covers M1 || M2 (excluding itself).
pub fn build_m2(m1: &M1, profile: &Profile, controller_mac: &[u8; 6],
                model: &str, serial: &str) -> Result<Vec<u8>, String> {
    build_m2_with_session(m1, profile, controller_mac, model, serial, &prepare_session(m1))
}

fn build_m2_with_session(m1: &M1, profile: &Profile, controller_mac: &[u8; 6],
                         model: &str, serial: &str,
                         session: &RegistrarSession) -> Result<Vec<u8>, String> {
    let reg_nonce_v = random_bytes(16).map_err(|e| e.to_string())?;
    let iv_v = random_bytes(16).map_err(|e| e.to_string())?;
    let mut reg_nonce = [0u8; 16]; reg_nonce.copy_from_slice(&reg_nonce_v);
    let mut iv = [0u8; 16]; iv.copy_from_slice(&iv_v);

    let our_pub = session.public;
    let keys = crypto::registrar_keys_from_dhkey(&session.dhkey, &m1.nonce, &m1.mac, &reg_nonce);
    let mut authkey = [0u8; 32]; authkey.copy_from_slice(&keys[..32]);
    let mut keywrap = [0u8; 32]; keywrap.copy_from_slice(&keys[32..64]);

    let peer_sae = peer_has_sae(m1);
    let (auth, encr) = profile.auth_encr(peer_sae);
    let auth_flags_m2: u32 = if peer_sae { 0x0063 } else { 0x0023 };
    let mut plain = Vec::new();
    attr(&mut plain, A_SSID, profile.ssid.as_bytes());
    // The factory carries the BSS MAC attribute in every list; it is all zeros,
    // meaning "this device".  Kept for byte-level parity with the factory M2.
    attr(&mut plain, A_MAC, &[0u8; 6]);
    scalar(&mut plain, A_AUTH_TYPE, auth, 2);
    scalar(&mut plain, A_ENCR_TYPE, encr, 2);
    if profile.security != "none" && !profile.key.is_empty() {
        attr(&mut plain, A_NETWORK_KEY, profile.key.as_bytes());
    }
    // OUI 00:37:2a + Multi-AP subelement 6 (length 1).  That single byte is the
    // BSS role and it is the gate the ZTE agent validates before it enumerates
    // a slot.  Recovered from the factory M2 (`ztemeshd --probe-m2`) and
    // confirmed 2026-12-12 by closing .4's 2.4G primary BSS and decrypting the
    // resulting Renew M2:
    //   0x00 = fronthaul, enabled
    //   0x40 = backhaul BSS (factory 5G slot3 CUC-Mesh<mac4>)
    //   0x10 = BSS disabled (factory sends a single slot0 list with this role
    //          when the primary 2.4G BSS is switched off).
    // Writing 0x00 on a disabled slot would make the child keep the BSS up.
    let bss_role = bss_role(profile);
    attr(&mut plain, A_MULTI_AP_EXT, &[0x00, 0x37, 0x2a, 0x06, 0x01, bss_role]);
    let kwa = hmac8(&authkey, &plain);
    attr(&mut plain, A_KEY_WRAP_AUTH, &kwa);
    let encrypted = wsc_encrypt(&keywrap, &plain, &iv);

    let mut m2 = Vec::new();
    scalar(&mut m2, A_VERSION, 0x10, 1);
    scalar(&mut m2, A_MSG_TYPE, 0x05, 1);
    attr(&mut m2, A_ENROLLEE_NONCE, &m1.nonce);
    attr(&mut m2, A_REGISTRAR_NONCE, &reg_nonce);
    // Factory UUID-R: fixed 10-byte prefix followed by the controller AL MAC.
    let mut uuid_r = vec![0u8; 16];
    uuid_r[..10].copy_from_slice(&[0,0,0,0,0,0,0x10,0,0,0]);
    uuid_r[10..].copy_from_slice(controller_mac);
    attr(&mut m2, A_UUID_R, &uuid_r);
    attr(&mut m2, A_PUBLIC_KEY, &our_pub);

    // The fixed device attribute set the agent walks in order.  The factory
    // controller fills these with its own identity.
    scalar(&mut m2, A_AUTH_TYPE_FLAGS, auth_flags_m2, 2);
    scalar(&mut m2, A_ENCR_TYPE_FLAGS, 0x000f, 2);
    scalar(&mut m2, A_CONN_TYPE, 0x01, 1);
    scalar(&mut m2, A_CONFIG_METHODS, 0x01aa, 2);
    attr(&mut m2, A_MANUFACTURER, &fixed_text("ZTE", 64));
    attr(&mut m2, A_MODEL_NAME, &fixed_text(model, 32));
    attr(&mut m2, A_MODEL_NUMBER, &fixed_text(model, 32));
    attr(&mut m2, A_SERIAL, &fixed_text(serial, 32));
    attr(&mut m2, A_PRIMARY_DEVICE_TYPE, &[0x00, 0x06, 0x00, 0x50, 0xf2, 0x04, 0x00, 0x01]);
    attr(&mut m2, A_DEVICE_NAME, &fixed_text(model, 32));
    // A_RF_BANDS is which band this M2 configures, NOT a fixed 2.4 GHz flag.
    // golden-coldjoin.pcap #51 (2.4G M2) has 103c 0001 01 and #54 (5G M2) has
    // 103c 0001 02; writing 01 into a 5G M2 is why the G1612 refused ours.
    scalar(&mut m2, A_RF_BANDS, if profile.radio == 0 { 0x01 } else { 0x02 }, 1);
    scalar(&mut m2, A_ASSOC_STATE, 0, 2);
    scalar(&mut m2, A_CONFIG_ERROR, 0, 2);
    scalar(&mut m2, A_DEVICE_PASSWORD_ID, 0, 2);
    scalar(&mut m2, A_OS_VERSION, 1, 4);
    attr(&mut m2, A_ENCRYPTED_SETTINGS, &encrypted);

    let mut signed = Vec::with_capacity(m1.raw.len() + m2.len());
    signed.extend_from_slice(&m1.raw);
    signed.extend_from_slice(&m2);
    let authenticator = hmac8(&authkey, &signed);
    attr(&mut m2, A_AUTHENTICATOR, &authenticator);
    Ok(m2)
}

/// Build the fragmented CMDU 0x0009 answer, matching the factory's three-frame
/// shape from golden-coldjoin.pcap:
///
///   frag 0  fl=0x00  WSC[M2] WSC[M2]
///   frag 1  fl=0x00  WSC[M2] WSC[M2] AP-Radio-Identifier
///   frag 2  fl=0x80  ZTE-Vendor-Identity End-Of-Message
///
/// Only the final fragment is marked "last fragment"; none of the WSC-bearing
/// fragments carry an EOM, because the agent reassembles by message id + the
/// last-fragment flag.
pub fn m2_fragments(dst: &[u8; 6], src: &[u8; 6], mid: u16, m1: &M1,
                    profiles: &[Profile], radio_id: &[u8; 6],
                    model: &str, serial: &str) -> Result<Vec<Frame>, String> {
    let session = prepare_session(m1);
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    for p in profiles {
        bodies.push(build_m2_with_session(m1, p, src, model, serial, &session)?);
    }
    if bodies.is_empty() { return Err("no profiles to send".into()); }

    // Two M2 attribute lists per fragment, the factory's fixed grouping.
    let mut groups: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut cur: Vec<Vec<u8>> = Vec::new();
    let mut size = 22usize;
    for b in bodies {
        let need = 3 + b.len();
        if !cur.is_empty() && (cur.len() >= 2 || size + need > 1400) {
            groups.push(cur);
            cur = Vec::new();
            size = 22;
        }
        cur.push(b);
        size += need;
    }
    if !cur.is_empty() { groups.push(cur); }

    let mut out = Vec::new();
    let wsc_fragments = groups.len();
    for (i, group) in groups.into_iter().enumerate() {
        let mut tlvs: Vec<_> = group.into_iter()
            .map(|b| map1905::tlv(map1905::T_WSC, b)).collect();
        // The radio identifier rides on the last WSC fragment (factory frame 52).
        if i + 1 == wsc_fragments {
            tlvs.push(map1905::tlv(map1905::T_AP_RADIO_ID, radio_id.to_vec()));
        }
        out.push(Frame {
            dst: *dst, src: *src,
            msg_type: map1905::AP_AUTOCONF_WSC,
            msg_id: mid,
            fragment: i as u8,
            flags: 0,
            tlvs,
        });
    }
    // Vendor-only trailer, and the only frame with the last-fragment flag.
    out.push(Frame {
        dst: *dst, src: *src,
        msg_type: map1905::AP_AUTOCONF_WSC,
        msg_id: mid,
        fragment: wsc_fragments as u8,
        flags: map1905::FLAG_LAST_FRAGMENT,
        tlvs: vec![map1905::zte_identity_vendor(), map1905::eom()],
    });
    Ok(out)
}

/// Reassemble the WSC attribute lists of a fragmented 0x0009 message.
pub fn collect_wsc(frames: &[Frame]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        for t in f.get_all(map1905::T_WSC) { out.extend_from_slice(&t.value); }
    }
    out
}

