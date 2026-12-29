//! Hashing primitives for zfsdedup (zero external dependencies):
//! - `FastHash` (128-bit wyhash-inspired folded mul-mix): ~15-30+ GB/s per core for
//!   duplicate candidate indexing (always paired with mandatory byte-for-byte `pread` verify).
//! - `Sha256` (FIPS 180-4): standard SHA-256 for `--manifest` / `verify`.

use std::fmt;

// ===================== FAST 128-BIT HASH (FOR DEDUP INDEXING) =====================

const S0: u64 = 0xa076_1d64_78bd_642f;
const S1: u64 = 0xe703_7ed1_a0b4_28db;
const S2: u64 = 0x8ebc_6af0_9c88_c6e3;
const S3: u64 = 0x5899_65cc_7537_4cc3;

#[inline(always)]
fn mum(a: u64, b: u64) -> u64 {
    let r = (a as u128).wrapping_mul(b as u128);
    (r as u64) ^ ((r >> 64) as u64)
}

#[inline(always)]
fn read_u64_le(p: &[u8]) -> u64 {
    u64::from_le_bytes(p[..8].try_into().unwrap())
}

#[inline(always)]
fn read_u32_le(p: &[u8]) -> u64 {
    u32::from_le_bytes(p[..4].try_into().unwrap()) as u64
}

/// Fast 128-bit non-cryptographic hash for duplicate candidate discovery.
/// Safe for dedup because every clone is gated by mandatory byte-for-byte verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FastHash(pub u64, pub u64);

#[derive(Clone)]
pub struct FastHasher {
    seed0: u64,
    seed1: u64,
    seed2: u64,
    total_len: u64,
    rem: [u8; 64],
    rem_len: usize,
}

impl Default for FastHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl FastHasher {
    #[inline]
    pub fn new() -> Self {
        Self {
            seed0: S0,
            seed1: S1,
            seed2: S2,
            total_len: 0,
            rem: [0u8; 64],
            rem_len: 0,
        }
    }

    #[inline]
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.rem_len > 0 {
            let need = 64 - self.rem_len;
            if data.len() < need {
                self.rem[self.rem_len..self.rem_len + data.len()].copy_from_slice(data);
                self.rem_len += data.len();
                return;
            }
            self.rem[self.rem_len..64].copy_from_slice(&data[..need]);
            let block = self.rem;
            self.mix64(&block);
            data = &data[need..];
            self.rem_len = 0;
        }

        while data.len() >= 64 {
            self.mix64(&data[..64]);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.rem[..data.len()].copy_from_slice(data);
            self.rem_len = data.len();
        }
    }

    #[inline(always)]
    fn mix64(&mut self, b: &[u8]) {
        self.seed0 = mum(read_u64_le(&b[0..8]) ^ S1, read_u64_le(&b[8..16]) ^ self.seed0);
        self.seed1 = mum(read_u64_le(&b[16..24]) ^ S2, read_u64_le(&b[24..32]) ^ self.seed1);
        self.seed2 = mum(read_u64_le(&b[32..40]) ^ S3, read_u64_le(&b[40..48]) ^ self.seed2);
        let t = mum(read_u64_le(&b[48..56]) ^ S0, read_u64_le(&b[56..64]) ^ self.seed0);
        self.seed0 ^= t;
    }

    #[inline]
    pub fn finalize(mut self) -> FastHash {
        let tail = &self.rem[..self.rem_len];
        let mut i = 0usize;
        while i + 8 <= tail.len() {
            self.seed0 = mum(read_u64_le(&tail[i..i + 8]) ^ S1, self.seed0 ^ S3);
            i += 8;
        }
        if i + 4 <= tail.len() {
            self.seed1 = mum(read_u32_le(&tail[i..i + 4]) ^ S2, self.seed1 ^ S0);
            i += 4;
        }
        let mut last = 0u64;
        while i < tail.len() {
            last = (last << 8) | (tail[i] as u64);
            i += 1;
        }
        let h0 = mum(self.seed0 ^ self.seed1 ^ self.total_len, last ^ S1);
        let h1 = mum(self.seed1 ^ self.seed2 ^ last, self.seed0 ^ self.total_len ^ S2);
        FastHash(h0, h1)
    }
}

/// Single-pass 128-bit hash + all-zero detector.
/// Returns `None` if every byte in `data` is zero (so sparse/zero chunks can be skipped
/// without reading the buffer a second time), otherwise returns `Some(FastHash)`.
#[inline]
pub fn fast_hash128_nonzero(data: &[u8]) -> Option<FastHash> {
    let mut s0 = S0;
    let mut s1 = S1;
    let mut s2 = S2;
    let mut any_nonzero: u64 = 0;
    let len = data.len() as u64;
    let mut p = data;

    while p.len() >= 64 {
        let w0 = read_u64_le(&p[0..8]);
        let w1 = read_u64_le(&p[8..16]);
        let w2 = read_u64_le(&p[16..24]);
        let w3 = read_u64_le(&p[24..32]);
        let w4 = read_u64_le(&p[32..40]);
        let w5 = read_u64_le(&p[40..48]);
        let w6 = read_u64_le(&p[48..56]);
        let w7 = read_u64_le(&p[56..64]);
        any_nonzero |= w0 | w1 | w2 | w3 | w4 | w5 | w6 | w7;
        s0 = mum(w0 ^ S1, w1 ^ s0);
        s1 = mum(w2 ^ S2, w3 ^ s1);
        s2 = mum(w4 ^ S3, w5 ^ s2);
        let t = mum(w6 ^ S0, w7 ^ s0);
        s0 ^= t;
        p = &p[64..];
    }

    while p.len() >= 8 {
        let w = read_u64_le(&p[0..8]);
        any_nonzero |= w;
        s0 = mum(w ^ S1, s0 ^ S3);
        p = &p[8..];
    }
    if p.len() >= 4 {
        let w = read_u32_le(&p[0..4]);
        any_nonzero |= w;
        s1 = mum(w ^ S2, s1 ^ S0);
        p = &p[4..];
    }
    let mut last = 0u64;
    for &b in p {
        any_nonzero |= b as u64;
        last = (last << 8) | (b as u64);
    }

    if any_nonzero == 0 {
        None
    } else {
        Some(FastHash(
            mum(s0 ^ s1 ^ len, last ^ S1),
            mum(s1 ^ s2 ^ last, s0 ^ len ^ S2),
        ))
    }
}

#[inline]
pub fn fast_hash128(data: &[u8]) -> FastHash {
    let mut s0 = S0;
    let mut s1 = S1;
    let mut s2 = S2;
    let len = data.len() as u64;
    let mut p = data;

    while p.len() >= 64 {
        s0 = mum(read_u64_le(&p[0..8]) ^ S1, read_u64_le(&p[8..16]) ^ s0);
        s1 = mum(read_u64_le(&p[16..24]) ^ S2, read_u64_le(&p[24..32]) ^ s1);
        s2 = mum(read_u64_le(&p[32..40]) ^ S3, read_u64_le(&p[40..48]) ^ s2);
        let t = mum(read_u64_le(&p[48..56]) ^ S0, read_u64_le(&p[56..64]) ^ s0);
        s0 ^= t;
        p = &p[64..];
    }

    while p.len() >= 8 {
        s0 = mum(read_u64_le(&p[0..8]) ^ S1, s0 ^ S3);
        p = &p[8..];
    }
    if p.len() >= 4 {
        s1 = mum(read_u32_le(&p[0..4]) ^ S2, s1 ^ S0);
        p = &p[4..];
    }
    let mut last = 0u64;
    for &b in p {
        last = (last << 8) | (b as u64);
    }
    FastHash(
        mum(s0 ^ s1 ^ len, last ^ S1),
        mum(s1 ^ s2 ^ last, s0 ^ len ^ S2),
    )
}

// ===================== FIPS 180-4 SHA-256 (FOR MANIFESTS) =====================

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

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Digest(pub [u8; 32]);

impl Digest {
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &b in &self.0 {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u128,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u128) * 8);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            data = &data[need..];
            self.buf_len = 0;
        }

        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> Digest {
        let total_bits = self.total_bits as u64;

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        Digest(out)
    }

    #[inline(always)]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
pub fn sha256(data: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Returns true if all bytes in `buf` are zero.
#[inline]
pub fn is_all_zero(buf: &[u8]) -> bool {
    let (prefix, middle, suffix) = unsafe { buf.align_to::<u64>() };
    prefix.iter().all(|&b| b == 0)
        && middle.iter().all(|&w| w == 0)
        && suffix.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nist_vectors() {
        assert_eq!(
            sha256(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256(&million_a).to_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn test_fast_hash_streaming_matches_oneshot() {
        let data: Vec<u8> = (0..131072).map(|i| (i * 37 % 251) as u8).collect();
        let oneshot = fast_hash128(&data);
        let mut h = FastHasher::new();
        h.update(&data[..17]);
        h.update(&data[17..4099]);
        h.update(&data[4099..]);
        assert_eq!(oneshot, h.finalize());

        let mut flipped = data.clone();
        flipped[65536] ^= 1;
        assert_ne!(oneshot, fast_hash128(&flipped));
    }

    #[test]
    fn test_is_all_zero() {
        assert!(is_all_zero(&[]));
        assert!(is_all_zero(&[0u8; 4096]));
        let mut b = [0u8; 4096];
        b[1234] = 1;
        assert!(!is_all_zero(&b));
        b[1234] = 0;
        b[4095] = 0xff;
        assert!(!is_all_zero(&b));
    }
}
