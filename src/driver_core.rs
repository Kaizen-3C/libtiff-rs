//! The op-script interpreter shared by `src/bin/differential_driver.rs` (stdout) and the
//! differential fuzz target (in-process, string return) — one implementation, two callers, so
//! there's no risk of the fuzz oracle drifting from the checked driver. Mirrors
//! `cref/_driver.c`'s per-line dispatch; see `HARNESS.md` for the op-script format.

use crate::{lzw_decode_filled, next_decode_mem, packbits_decode, thunder_decode};

const MAXBUF: usize = 1 << 20;

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Matches C's `atol(s)` (== `(long)strtol(s, NULL, 10)`, and `long` is 64-bit on this LP64
/// target): skip leading isspace() (space/\t/\n/\v/\f/\r), optional sign, then a run of decimal
/// digits, stopping at the first non-digit — not Rust's `str::parse`, which rejects the whole
/// string on any trailing garbage. `cref/_driver.c` parses every numeric op-script field with
/// real `atol()`, so the port matches that exactly to keep the two engines' tokenization in
/// lockstep. Overflow saturates to i64::MAX/MIN, matching atol's ERANGE-then-ignore
/// behavior; every caller here additionally clamps the result to a small sane range, so the
/// saturation direction rarely matters in practice, but the leading-digit-then-stop parsing does.
fn atol(s: &str) -> i64 {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r') {
        i += 1;
    }
    let neg = i < b.len() && b[i] == b'-';
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let mut val: i64 = 0;
    let mut saturated = false;
    let mut any = false;
    while i < b.len() && b[i].is_ascii_digit() {
        any = true;
        if !saturated {
            let d = (b[i] - b'0') as i64;
            match val.checked_mul(10).and_then(|v| v.checked_add(d)) {
                Some(v) => val = v,
                None => saturated = true,
            }
        }
        i += 1;
    }
    if !any {
        return 0;
    }
    if saturated {
        return if neg { i64::MIN } else { i64::MAX };
    }
    if neg {
        -val
    } else {
        val
    }
}

fn load_hex(hex: Option<&str>) -> Vec<u8> {
    let mut v = Vec::new();
    if let Some(hex) = hex {
        let hb = hex.as_bytes();
        let mut i = 0usize;
        while 2 * i + 1 < hb.len() {
            match (hexval(hb[2 * i]), hexval(hb[2 * i + 1])) {
                (Some(hi), Some(lo)) => {
                    if v.len() >= MAXBUF {
                        break;
                    }
                    v.push((hi << 4) | lo);
                    i += 1;
                }
                _ => break,
            }
        }
    }
    v
}

/// Output buffers start filled with this byte, as in `cref/_driver.c`, so a decoder that leaves
/// bytes unwritten is distinguishable from one that writes zeros.
const OUT_FILL: u8 = 0xA5;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_block(h: &mut [u32; 8], p: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([p[4 * i], p[4 * i + 1], p[4 * i + 2], p[4 * i + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut k] = *h;
    for i in 0..64 {
        let t1 = k
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(K256[i])
            .wrapping_add(w[i]);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        k = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, k]) {
        *x = x.wrapping_add(y);
    }
}

/// SHA-256 (FIPS 180-4) of the whole buffer as 64 lowercase hex digits, matching
/// `sha256_hex` in `cref/_driver.c`, so the differential compares every output byte.
fn sha256_hex(buf: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut chunks = buf.chunks_exact(64);
    for block in &mut chunks {
        sha256_block(&mut h, block);
    }
    let rest = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rest.len()].copy_from_slice(rest);
    tail[rest.len()] = 0x80;
    let tl = if rest.len() < 56 { 64 } else { 128 };
    tail[tl - 8..tl].copy_from_slice(&((buf.len() as u64) * 8).to_be_bytes());
    for block in tail[..tl].chunks_exact(64) {
        sha256_block(&mut h, block);
    }
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

/// Runs one op-script line and returns its trace ("R ...\n.\n"), or "" for an empty/tag-less
/// line (matching `cref/_driver.c`'s `if (!codec) continue;`, which skips the whole iteration —
/// no output at all).
pub fn run_line(line: &str) -> String {
    // _driver.c's `strtok` operates on a NUL-terminated C string: an embedded 0x00 anywhere in
    // the line silently ends it there for every downstream C string function (strtok, atol),
    // even though Rust strings can contain interior NULs freely. Truncate up front so both
    // engines tokenize identical content — the differential fuzzer surfaced this gap within the
    // first ~1,200 executions.
    let line = match line.find('\0') {
        Some(pos) => &line[..pos],
        None => line,
    };

    // `strtok(line, " \t\r\n")` splits on exactly those 4 ASCII bytes — not `split_whitespace`'s
    // full Unicode White_Space set (which also treats \v/\f/NBSP/etc. as separators). A byte
    // strtok keeps as part of a token, split_whitespace would treat as a boundary, silently
    // shifting where each argument starts.
    let mut it = line
        .split([' ', '\t', '\r', '\n'])
        .filter(|s| !s.is_empty());
    let codec = match it.next() {
        Some(t) if !t.is_empty() => t.as_bytes()[0],
        _ => return String::new(),
    };

    let (ret, outsize, digest, rawcc) = match codec {
        b'P' => {
            let occ = atol(it.next().unwrap_or("0")).clamp(0, MAXBUF as i64);
            let raw = load_hex(it.next());
            let mut buf = vec![OUT_FILL; occ as usize];
            let (ret, rawcc) = packbits_decode(&raw, &mut buf);
            (ret, occ, sha256_hex(&buf), rawcc)
        }
        b'T' => {
            // maxpixels tells thunder_decode how many bytes of `buf` it may write
            // ((maxpixels+1)/2); clamp maxpixels itself (not just outbytes) so the two can
            // never disagree — an unclamped maxpixels with a clamped buffer allocation is a
            // driver-only global-buffer-overflow in the C reference (found by the differential
            // fuzz target; real libtiff callers always derive both from the same source, so
            // this was never reachable via a real TIFF, only via this driver's own
            // inconsistent clamping — see the matching fix in cref/_driver.c).
            let maxpixels = atol(it.next().unwrap_or("0"))
                .max(0)
                .min(2 * MAXBUF as i64 - 1);
            let raw = load_hex(it.next());
            let outbytes = ((maxpixels + 1) / 2).min(MAXBUF as i64);
            let mut buf = vec![OUT_FILL; outbytes as usize];
            let (ret, rawcc) = thunder_decode(&raw, &mut buf, maxpixels);
            (ret, outbytes, sha256_hex(&buf), rawcc)
        }
        b'N' => {
            let occ = atol(it.next().unwrap_or("0")).clamp(0, MAXBUF as i64);
            let scan = atol(it.next().unwrap_or("1"));
            let iw = atol(it.next().unwrap_or("0")) as u32;
            let raw = load_hex(it.next());
            let mut buf = vec![OUT_FILL; occ as usize];
            let (ret, rawcc) = next_decode_mem(&raw, &mut buf, occ, scan, iw);
            (ret, occ, sha256_hex(&buf), rawcc)
        }
        _ => {
            // 'L' (and any unknown tag) -> LZW
            let occ = atol(it.next().unwrap_or("0")).clamp(0, MAXBUF as i64);
            let raw = load_hex(it.next());
            let (ret, output, rawcc) = lzw_decode_filled(&raw, occ as usize, OUT_FILL);
            (ret, occ, sha256_hex(&output), rawcc)
        }
    };

    format!("R {} {} {} {}\n.\n", ret, outsize, digest, rawcc)
}
