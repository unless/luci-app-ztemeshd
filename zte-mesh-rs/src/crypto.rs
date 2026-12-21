//! Minimal cryptographic primitives for the WSC (Wi-Fi Simple Config) Registrar.
//!
//! WSC M2 needs SHA-256, HMAC-SHA256, AES-128-CBC and DH over the RFC 3526
//! 1536-bit MODP group.  Implemented here from the standard library only so the
//! OpenWrt binary stays a single static executable.

use std::fs::File;
use std::io::{self, Read};
use std::sync::OnceLock;

// ------------------------------------------------------------------ SHA-256

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() { out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes()); }
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(96);
    for x in k.iter() {
        inner.push(x ^ 0x36);
        outer.push(x ^ 0x5c);
    }
    inner.extend_from_slice(data);
    let digest = sha256(&inner);
    outer.extend_from_slice(&digest);
    sha256(&outer)
}

pub fn hmac8(key: &[u8; 32], data: &[u8]) -> [u8; 8] {
    let d = hmac_sha256(key, data);
    [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

// ------------------------------------------------------------------- AES-128

const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

fn xtime(x: u8) -> u8 { (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 } }

fn expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut w = [0u8; 176];
    w[..16].copy_from_slice(key);
    let mut at = 16usize;
    let mut rcon: u8 = 1;
    while at < 176 {
        let mut t = [w[at - 4], w[at - 3], w[at - 2], w[at - 1]];
        if at % 16 == 0 {
            t.rotate_left(1);
            for x in t.iter_mut() { *x = SBOX[*x as usize]; }
            t[0] ^= rcon;
            rcon = xtime(rcon);
        }
        for i in 0..4 { w[at + i] = w[at - 16 + i] ^ t[i]; }
        at += 4;
    }
    let mut rounds = [[0u8; 16]; 11];
    for i in 0..11 { rounds[i].copy_from_slice(&w[i * 16..i * 16 + 16]); }
    rounds
}

fn aes_encrypt_block(block: &[u8; 16], rounds: &[[u8; 16]; 11]) -> [u8; 16] {
    let mut s = *block;
    for i in 0..16 { s[i] ^= rounds[0][i]; }
    for round in 1..11 {
        for x in s.iter_mut() { *x = SBOX[*x as usize]; }
        let t = s;
        s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
        if round < 10 {
            for c in 0..4 {
                let i = 4 * c;
                let a = [s[i], s[i + 1], s[i + 2], s[i + 3]];
                s[i]     = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3];
                s[i + 1] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3];
                s[i + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]);
                s[i + 3] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]);
            }
        }
        for i in 0..16 { s[i] ^= rounds[round][i]; }
    }
    s
}

/// AES-128-CBC with a caller-supplied IV.  `plain` must be a multiple of 16.
pub fn aes128_cbc_encrypt(key: &[u8; 16], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let rounds = expand_key(key);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(plain.len());
    for chunk in plain.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 { block[i] = chunk[i] ^ prev[i]; }
        prev = aes_encrypt_block(&block, &rounds);
        out.extend_from_slice(&prev);
    }
    out
}

fn inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    for (i, &v) in SBOX.iter().enumerate() { inv[v as usize] = i as u8; }
    inv
}

fn gmul(a: u8, b: u8) -> u8 {
    let mut p = 0u8;
    let mut a = a;
    let mut b = b;
    while b != 0 {
        if b & 1 != 0 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    p
}

fn aes_decrypt_block(block: &[u8; 16], rounds: &[[u8; 16]; 11]) -> [u8; 16] {
    let inv = inv_sbox();
    let mut s = *block;
    // Inverse of the final half-round: SubBytes, ShiftRows, AddRoundKey(K10).
    for i in 0..16 { s[i] ^= rounds[10][i]; }
    for x in s.iter_mut() { *x = inv[*x as usize]; }
    let t = s;
    s[1] = t[13]; s[5] = t[1]; s[9] = t[5]; s[13] = t[9];
    s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
    s[3] = t[7]; s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
    // Inverse of each full round: AddRoundKey, InvMixColumns, InvShiftRows,
    // InvSubBytes (exact mirror of SubBytes/ShiftRows/MixColumns/AddRoundKey).
    for round in (1..10).rev() {
        for i in 0..16 { s[i] ^= rounds[round][i]; }
        let t = s;
        for c in 0..4 {
            let i = 4 * c;
            let a = [t[i], t[i + 1], t[i + 2], t[i + 3]];
            s[i]     = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
            s[i + 1] = gmul(a[0], 9)  ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
            s[i + 2] = gmul(a[0], 13) ^ gmul(a[1], 9)  ^ gmul(a[2], 14) ^ gmul(a[3], 11);
            s[i + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9)  ^ gmul(a[3], 14);
        }
        let t = s;
        s[1] = t[13]; s[5] = t[1]; s[9] = t[5]; s[13] = t[9];
        s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
        s[3] = t[7]; s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
        for x in s.iter_mut() { *x = inv[*x as usize]; }
    }
    for i in 0..16 { s[i] ^= rounds[0][i]; }
    s
}

/// AES-128-CBC decrypt.  `ct` must be a multiple of 16, no padding removed.
pub fn aes128_cbc_decrypt(key: &[u8; 16], iv: &[u8; 16], ct: &[u8]) -> Vec<u8> {
    let rounds = expand_key(key);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(ct.len());
    for chunk in ct.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let plain = aes_decrypt_block(&block, &rounds);
        let mut v = [0u8; 16];
        for i in 0..16 { v[i] = plain[i] ^ prev[i]; }
        out.extend_from_slice(&v);
        prev.copy_from_slice(chunk);
    }
    out
}

/// Inverse of `wsc_encrypt`.  Accepts `IV || ciphertext` and returns the
/// plaintext with the PKCS#7 padding removed.  Enrollee side only (diagnostics).
pub fn wsc_decrypt(keywrap: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 32 || (data.len() - 16) % 16 != 0 {
        return Err(format!("encrypted settings length {} is not IV + n*16", data.len()));
    }
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&data[..16]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&keywrap[..16]);
    let mut plain = aes128_cbc_decrypt(&key, &iv, &data[16..]);
    if let Some(&pad) = plain.last() {
        if pad >= 1 && pad <= 16 && plain.len() >= pad as usize
            && plain[plain.len() - pad as usize..].iter().all(|&b| b == pad) {
            plain.truncate(plain.len() - pad as usize);
        }
    }
    Ok(plain)
}

/// WSC Encrypted Settings: random IV, PKCS#7 padding that always adds a full
/// block when aligned, AES-128-CBC under the first 16 bytes of KeyWrapKey.
pub fn wsc_encrypt(keywrap: &[u8; 32], plain: &[u8], iv: &[u8; 16]) -> Vec<u8> {
    let pad = 16 - (plain.len() % 16);
    let mut data = plain.to_vec();
    data.extend(std::iter::repeat(pad as u8).take(pad));
    let mut key = [0u8; 16];
    key.copy_from_slice(&keywrap[..16]);
    let mut out = iv.to_vec();
    out.extend_from_slice(&aes128_cbc_encrypt(&key, iv, &data));
    out
}

// -------------------------------------------------------------- DH group 5

const PRIME_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08",
    "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD",
    "3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625",
    "E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A8",
    "99FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163",
    "BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3A",
    "D961C62F356208552BB9ED529077096966D670C354E4ABC9804",
    "F1746C08CA237327FFFFFFFFFFFFFFFF"
);

fn hex_to_limbs(hex: &str) -> Vec<u32> {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or(0))
        .collect();
    be_to_limbs(&bytes)
}

fn be_to_limbs(bytes: &[u8]) -> Vec<u32> {
    let mut v = Vec::with_capacity(bytes.len() / 4 + 1);
    for chunk in bytes.rchunks(4) {
        let mut x = 0u32;
        for (i, b) in chunk.iter().rev().enumerate() { x |= (*b as u32) << (i * 8); }
        v.push(x);
    }
    while v.len() > 1 && *v.last().unwrap() == 0 { v.pop(); }
    v
}

fn limbs_to_be(v: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 4);
    for x in v.iter().rev() { out.extend_from_slice(&x.to_be_bytes()); }
    while out.len() > 1 && out[0] == 0 { out.remove(0); }
    out
}

fn mul(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() { return vec![0]; }
    let acc_len = a.len() + b.len();
    let mut acc = vec![0u128; acc_len];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            acc[i + j] += (*x as u128) * (*y as u128);
        }
    }
    let mut out = Vec::with_capacity(acc_len + 1);
    let mut carry = 0u128;
    for x in acc {
        let v = x + carry;
        out.push(v as u32);
        carry = v >> 32;
    }
    while carry > 0 { out.push(carry as u32); carry >>= 32; }
    while out.len() > 1 && *out.last().unwrap() == 0 { out.pop(); }
    out
}

fn cmp_limbs(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in (0..n).rev() {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y { return x.cmp(&y); }
    }
    std::cmp::Ordering::Equal
}

fn sub_inplace(a: &mut [u32], b: &[u32]) {
    let mut borrow = 0i64;
    for i in 0..a.len() {
        let x = a[i] as i64 - b.get(i).copied().unwrap_or(0) as i64 - borrow;
        if x < 0 { a[i] = (x + (1i64 << 32)) as u32; borrow = 1; }
        else { a[i] = x as u32; borrow = 0; }
    }
}

fn shift_one(r: &mut [u32]) {
    let mut carry = 0u32;
    for x in r.iter_mut() {
        let next = *x >> 31;
        *x = (*x << 1) | carry;
        carry = next;
    }
}

fn mod_reduce(a: &[u32], m: &[u32]) -> Vec<u32> {
    if cmp_limbs(a, m) == std::cmp::Ordering::Less { return a.to_vec(); }
    let mut r = vec![0u32; m.len() + 1];
    for bit in (0..a.len() * 32).rev() {
        shift_one(&mut r);
        let limb = bit / 32;
        if limb < a.len() && (a[limb] >> (bit % 32)) & 1 == 1 { r[0] |= 1; }
        if cmp_limbs(&r, m) != std::cmp::Ordering::Less { sub_inplace(&mut r, m); }
    }
    while r.len() > 1 && *r.last().unwrap() == 0 { r.pop(); }
    r
}

/// `b` carries base^(2^j), so the exponent MUST be walked least-significant
/// bit first (bytes in reverse, bits 0..8).  Walking it MSB-first here would
/// compute base^(bitreverse(exp)) and the agent could never derive the same
/// KeyWrapKey.
fn mod_pow(base: &[u32], exp: &[u8], m: &[u32]) -> Vec<u32> {
    let mut result = vec![1u32];
    let mut b = mod_reduce(base, m);
    for byte in exp.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 == 1 {
                result = mod_reduce(&mul(&result, &b), m);
            }
            b = mod_reduce(&mul(&b, &b), m);
        }
    }
    result
}

/// Registrar public key: 2^secret mod p, right-aligned in a 192-byte buffer.
pub fn dh_public_key(secret: &[u8; 32]) -> [u8; 192] {
    let p = hex_to_limbs(PRIME_HEX);
    let y = mod_pow(&[2u32], secret, &p);
    let be = limbs_to_be(&y);
    let mut out = [0u8; 192];
    let n = be.len().min(192);
    out[192 - n..].copy_from_slice(&be[be.len() - n..]);
    out
}

/// Shared secret: peer_public^secret mod p.  The factory daemon hashes a
/// 192-byte buffer with the short DH result LEFT-aligned (not right-aligned),
/// which is essential for interoperability.
fn dh_shared(secret: &[u8; 32], peer_public: &[u8; 192]) -> [u8; 192] {
    let p = hex_to_limbs(PRIME_HEX);
    let y = be_to_limbs(peer_public);
    let z = mod_pow(&y, secret, &p);
    let be = limbs_to_be(&z);
    let mut out = [0u8; 192];
    let n = be.len().min(192);
    out[..n].copy_from_slice(&be[..n]);
    out
}

const KDF_LABEL: &[u8] = b"Wi-Fi Easy and Secure Key Derivation";

/// SHA-256 of the 192-byte (left-aligned) DH shared secret.  With one fixed
/// registrar keypair this is the ONLY 1536-bit exponentiation needed per M1:
/// the four M2 messages of a CMDU differ only by their registrar nonce, so the
/// remaining key derivation is a handful of cheap HMAC-SHA256 calls.
pub fn dh_shared_digest(secret: &[u8; 32], peer_public: &[u8; 192]) -> [u8; 32] {
    sha256(&dh_shared(secret, peer_public))
}

/// 96 bytes: AuthKey(32), KeyWrapKey(32), EMSK(32).
pub fn registrar_keys_from_dhkey(dhkey: &[u8; 32], enrollee_nonce: &[u8; 16],
                                 enrollee_mac: &[u8; 6],
                                 registrar_nonce: &[u8; 16]) -> [u8; 96] {
    let mut seed = Vec::with_capacity(38);
    seed.extend_from_slice(enrollee_nonce);
    seed.extend_from_slice(enrollee_mac);
    seed.extend_from_slice(registrar_nonce);
    let kdk = hmac_sha256(dhkey, &seed);
    let mut input = vec![0u8; 4 + KDF_LABEL.len() + 4];
    input[4..4 + KDF_LABEL.len()].copy_from_slice(KDF_LABEL);
    let n = input.len();
    input[n - 2] = 2;
    input[n - 1] = 0x80;
    let mut out = [0u8; 96];
    for i in 0..3 {
        input[3] = (i + 1) as u8;
        let block = hmac_sha256(&kdk, &input);
        out[i * 32..i * 32 + 32].copy_from_slice(&block);
    }
    out
}

/// Kept for the self-test / known-answer checks.
pub fn registrar_keys(secret: &[u8; 32], enrollee_public: &[u8; 192],
                      enrollee_nonce: &[u8; 16], enrollee_mac: &[u8; 6],
                      registrar_nonce: &[u8; 16]) -> [u8; 96] {
    registrar_keys_from_dhkey(&dh_shared_digest(secret, enrollee_public),
                              enrollee_nonce, enrollee_mac, registrar_nonce)
}

/// One long-lived registrar DH keypair for the whole controller process.  WSC
/// permits a registrar to reuse its key; previously every one of the four M2
/// attribute lists generated a fresh 256-bit exponent (2 exponentiations each),
/// which took ~4 s per M1 on the router and made agents time out and repeat M1.
static CONTROLLER_DH: OnceLock<([u8; 32], [u8; 192])> = OnceLock::new();

pub fn controller_dh_keypair() -> &'static ([u8; 32], [u8; 192]) {
    CONTROLLER_DH.get_or_init(|| {
        let mut secret = [0u8; 32];
        // Fail fast: never fall back to an all-zero (predictable) DH private
        // key when the entropy source is unavailable.  wsc.rs already treats
        // random_bytes() failures as errors, so this is the last silent downgrade.
        let v = random_bytes(32).expect("registrar DH keypair requires /dev/urandom");
        secret.copy_from_slice(&v);
        let public = dh_public_key(&secret);
        (secret, public)
    })
}

pub fn random_bytes(n: usize) -> io::Result<Vec<u8>> {
    let mut f = File::open("/dev/urandom")?;
    let mut out = vec![0u8; n];
    f.read_exact(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sha_and_hmac_vectors() {
        let h = sha256(b"abc");
        assert_eq!(h[..4], [0xba, 0x78, 0x16, 0xbf]);
        let h = sha256(b"");
        assert_eq!(h[..4], [0xe3, 0xb0, 0xc4, 0x42]);
    }
    #[test]
    fn aes_dec_roundtrip() {
        let key = [0u8,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
        let pt = [0x00u8,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                  0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff];
        let r = expand_key(&key);
        let ct = aes_encrypt_block(&pt, &r);
        let back = aes_decrypt_block(&ct, &r);
        println!("ct={:02x?}\nback={:02x?}\npt={:02x?}", ct, back, pt);
        assert_eq!(back, pt);
    }

    #[test]
    fn aes_known_vector() {
        // FIPS-197 AES-128 ECB: key 000102...0f, plaintext 001122...ff
        let key = [0u8,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];
        let plain = [0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                     0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff];
        let out = aes_encrypt_block(&plain, &expand_key(&key));
        // FIPS-197 Appendix C.1
        assert_eq!(out, [0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,
                         0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a]);
    }
    #[test]
    fn dh_self_consistency() {
        // Small sanity check: a 32-byte secret produces a 192-byte public key.
        let secret = [7u8; 32];
        let pubkey = dh_public_key(&secret);
        assert_eq!(pubkey.len(), 192);
        assert!(pubkey.iter().any(|x| *x != 0));
    }
}
