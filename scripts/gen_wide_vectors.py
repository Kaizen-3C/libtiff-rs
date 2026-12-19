#!/usr/bin/env python3
"""Generate the widened codec envelope (LZW / PackBits / Thunder / NeXT) for the differential.

The curated envelope in tests/vectors/tiff_inputs.txt is small: inputs of at most ~1.7 KB and
outputs of at most 8,000 bytes. This generator adds a second, larger envelope that reaches the
code paths a small corpus cannot: LZW table fill to the 12-bit limit and the resets that follow
it, outputs up to the driver's 1 MiB buffer, every PackBits header boundary, Thunder and NeXT
images far wider than before, and truncations / bit-flips at many offsets of long streams.

It is fully deterministic: all randomness comes from a fixed-seed splitmix64 written out below
(no `random` module), so the same file is produced by any Python 3. The inputs are not checked
in (some lines are ~2 MB of hex); `scripts/regen_goldens.sh` regenerates them, checks their
sha256 against tests/vectors/tiff_wide_inputs.sha256, runs the upstream-built C and the Rust
driver over them, and byte-compares both against tests/vectors/tiff_wide_golden.txt.

Every case also gets a label and, for streams this script built with one of its encoders, a
claim: the case is well-formed, so the C decoder must return 1 and produce exactly the bytes the
encoder started from. `check` mode verifies every claim against the C output, so a "valid" case
that the C decoder does not round-trip fails the run instead of silently testing a reject path.

Usage:
  python3 scripts/gen_wide_vectors.py gen   <inputs_out> <claims_out>
  python3 scripts/gen_wide_vectors.py check <claims> <c_output>
"""
import hashlib
import sys

M64 = (1 << 64) - 1
MAXBUF = 1 << 20          # the drivers' input and output buffer size
MAX_INPUT = 1_000_000     # keep every hex line well under the C driver's 2 MiB line buffer


# ---------------------------------------------------------------------------------------------
# deterministic PRNG and helpers

class Rng:
    def __init__(self, seed):
        self.x = seed & M64

    def next(self):
        self.x = (self.x + 0x9E3779B97F4A7C15) & M64
        z = self.x
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        return z ^ (z >> 31)

    def below(self, n):
        return self.next() % n

    def bytes(self, n):
        out = bytearray()
        while len(out) < n:
            out += self.next().to_bytes(8, "little")
        return bytes(out[:n])


def sha256_hex(b):
    # The drivers print the SHA-256 of the whole decoded buffer (cref/_driver.c, src/driver_core.rs).
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------------------------
# source data

WORDS = [b"the", b"tiff", b"strip", b"tile", b"image", b"width", b"length", b"row", b"pixel",
         b"sample", b"photometric", b"compression", b"predictor", b"planar", b"lzw", b"and",
         b"of", b"a", b"to", b"in", b"is", b"for", b"with", b"directory", b"offset", b"count"]


def d_random(r, n):
    return r.bytes(n)


def d_const(n, b=0):
    return bytes([b]) * n


def d_alpha(r, n, k):
    """Bytes from a small alphabet of k symbols: slow-ish table growth, long strings."""
    out = bytearray()
    while len(out) < n:
        v = r.next()
        for _ in range(8):
            out.append(0x41 + (v & 0xFF) % k)
            v >>= 8
    return bytes(out[:n])


def d_runs(r, n, maxrun=300):
    out = bytearray()
    while len(out) < n:
        out += bytes([r.below(256)]) * (1 + r.below(maxrun))
    return bytes(out[:n])


def d_text(r, n):
    out = bytearray()
    while len(out) < n:
        out += WORDS[r.below(len(WORDS))]
        out += b" " if r.below(12) else b"\n"
    return bytes(out[:n])


def d_ramp(n):
    return bytes(i & 0xFF for i in range(n))


def d_mixed(r, n):
    out = bytearray()
    kinds = [lambda m: d_random(r, m), lambda m: d_runs(r, m), lambda m: d_text(r, m),
             lambda m: d_alpha(r, m, 3), lambda m: d_const(m, r.below(256))]
    while len(out) < n:
        out += kinds[r.below(len(kinds))](1 + r.below(5000))
    return bytes(out[:n])


# ---------------------------------------------------------------------------------------------
# LZW encoder (MSB-first, early-change; same code-width and clear conventions as libtiff's
# LZWEncode/LZWPostEncode in tif_lzw.c, plus switches that drive the decoder into its other
# states). Returns (stream, decoded_bytes, code_spans) where code_spans lists (start, length)
# of every data code in the decoded output.

CLEAR, EOI, FIRST = 256, 257, 258


class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.nb = 0

    def put(self, code, width):
        self.acc = (self.acc << width) | code
        self.nb += width
        while self.nb >= 8:
            self.nb -= 8
            self.out.append((self.acc >> self.nb) & 0xFF)
        self.acc &= (1 << self.nb) - 1

    def flush(self):
        if self.nb:
            self.out.append((self.acc << (8 - self.nb)) & 0xFF)
            self.acc = 0
            self.nb = 0
        return bytes(self.out)


def lzw_encode(data, policy="libtiff", clear_every=0, double_clear=False, eoi=True,
               initial_clear=True):
    """policy:
      libtiff  - emit CLEAR when the next free code reaches 4094 (what libtiff writes)
      full     - fill the table to 4096 entries; after the one code the decoder still accepts
                 at that point (it then has no free entry), emit CLEAR
      full_eoi - same fill, then end the stream with EOI right after that code
      overrun  - same fill, then keep emitting codes with no CLEAR (decoder must reject)
    clear_every: also emit an early CLEAR after this many table additions (0 = never)
    double_clear: every early CLEAR is followed by a second, consecutive CLEAR
    """
    w = BitWriter()
    spans = []
    pos = 0
    if not data:
        if eoi:
            w.put(EOI, 9)
        return w.flush(), b"", spans
    nbits, maxcode, free_ent = 9, 511, FIRST
    table = {}
    frozen = False
    adds_since_clear = 0
    if initial_clear:
        w.put(CLEAR, 9)
    ent = data[0]
    entlen = 1

    def reset():
        nonlocal nbits, maxcode, free_ent, table, frozen, adds_since_clear
        nbits, maxcode, free_ent = 9, 511, FIRST
        table = {}
        frozen = False
        adds_since_clear = 0

    consumed = 0  # decoded bytes represented by codes emitted so far
    stop_at = None
    for i in range(1, len(data)):
        c = data[i]
        key = (ent << 8) | c
        if key in table:  # a full table still matches; it only stops growing
            ent = table[key]
            entlen += 1
            continue
        w.put(ent, nbits)
        spans.append((consumed, entlen))
        consumed += entlen
        if frozen:
            if policy == "full":
                w.put(CLEAR, nbits)
                reset()
            elif policy == "full_eoi":
                stop_at = consumed
                break
            # overrun: stay frozen, keep emitting
            ent, entlen = c, 1
            continue
        table[key] = free_ent
        free_ent += 1
        adds_since_clear += 1
        if policy == "libtiff" and free_ent == 4094:
            w.put(CLEAR, nbits)
            reset()
        elif policy != "libtiff" and free_ent == 4096:
            frozen = True  # code width stays at 12; decoder now has no free entry
        elif free_ent > maxcode:
            nbits += 1
            maxcode = (1 << nbits) - 1
        elif clear_every and adds_since_clear >= clear_every:
            w.put(CLEAR, nbits)
            reset()
            if double_clear:
                w.put(CLEAR, 9)
        ent, entlen = c, 1

    if stop_at is not None:
        w.put(EOI, nbits)
        return w.flush(), data[:stop_at], spans

    # LZWPostEncode
    w.put(ent, nbits)
    spans.append((consumed, entlen))
    consumed += entlen
    if not frozen:
        free_ent += 1
        if policy == "libtiff" and free_ent == 4094:
            w.put(CLEAR, nbits)
            nbits = 9
        elif free_ent > maxcode and nbits < 12:
            nbits += 1
    if eoi:
        w.put(EOI, nbits)
    return w.flush(), data, spans


# ---------------------------------------------------------------------------------------------
# PackBits encoder

def packbits_encode(data, max_lit=128, max_run=128, min_run=3, nop_every=0):
    out = bytearray()
    i, n = 0, len(data)
    lit = bytearray()
    ops = 0

    def flush_lit():
        nonlocal lit
        while lit:
            chunk = lit[:max_lit]
            out.append(len(chunk) - 1)
            out.extend(chunk)
            lit = lit[len(chunk):]

    while i < n:
        j = i
        while j < n and j - i < max_run and data[j] == data[i]:
            j += 1
        run = j - i
        if run >= min_run:
            flush_lit()
            out.append((257 - run) & 0xFF)  # -(run-1)
            out.append(data[i])
            i = j
        else:
            lit.append(data[i])
            i += 1
            if len(lit) == max_lit:
                flush_lit()
        ops += 1
        if nop_every and ops % nop_every == 0:
            flush_lit()
            out.append(0x80)
    flush_lit()
    return bytes(out)


# ---------------------------------------------------------------------------------------------
# Thunder encoder (4-bit pixels). Returns (stream, expected_output_bytes).

def thunder_pack(pixels, maxpixels):
    out = bytearray((maxpixels + 1) // 2)
    for k, p in enumerate(pixels[:maxpixels]):
        if k & 1:
            out[k >> 1] |= p
        else:
            out[k >> 1] = p << 4
    return bytes(out)


D2 = {0: 0, 1: 1, -1: 3}
D3 = {0: 0, 1: 1, 2: 2, 3: 3, -3: 5, -2: 6, -1: 7}


def sdelta(a, b):
    d = (b - a) & 0xF
    return d - 16 if d >= 8 else d


def thunder_encode(r, pixels, use_run=True, use_d2=True, use_d3=True, skips=False):
    out = bytearray()
    last = 0
    i, n = 0, len(pixels)
    while i < n:
        j = i
        while use_run and j < n and j - i < 63 and pixels[j] == last:
            j += 1
        if j - i >= 2:
            out.append(j - i)
            i = j
            continue
        if use_d2 and i + 2 < n:
            a = sdelta(last, pixels[i])
            b = sdelta(pixels[i], pixels[i + 1])
            c = sdelta(pixels[i + 1], pixels[i + 2])
            if a in D2 and b in D2 and c in D2:
                out.append(0x40 | (D2[a] << 4) | (D2[b] << 2) | D2[c])
                last = pixels[i + 2]
                i += 3
                continue
        if use_d3 and i + 1 < n:
            a = sdelta(last, pixels[i])
            b = sdelta(pixels[i], pixels[i + 1])
            if a in D3 and b in D3:
                out.append(0x80 | (D3[a] << 3) | D3[b])
                last = pixels[i + 1]
                i += 2
                continue
        if skips and use_d2 and r.below(4) == 0:
            a = sdelta(last, pixels[i])
            if a in D2:  # one pixel in a 2-bit-delta byte, other two slots skipped
                out.append(0x40 | (D2[a] << 4) | (2 << 2) | 2)
                last = pixels[i]
                i += 1
                continue
        if skips and use_d3 and r.below(4) == 0:
            a = sdelta(last, pixels[i])
            if a in D3:  # one pixel in a 3-bit-delta byte, second slot skipped
                out.append(0x80 | (4 << 3) | D3[a])
                last = pixels[i]
                i += 1
                continue
        out.append(0xC0 | pixels[i])
        last = pixels[i]
        i += 1
    return bytes(out)


def px_random(r, n):
    return [b & 0xF for b in r.bytes(n)]


def px_smooth(r, n):
    out, v = [], r.below(16)
    for _ in range(n):
        k = r.below(10)
        if k < 5:
            pass
        elif k < 8:
            v = (v + (1 if k & 1 else -1)) & 0xF
        elif k < 9:
            v = (v + r.below(7) - 3) & 0xF
        else:
            v = r.below(16)
        out.append(v)
    return out


def px_runs(r, n):
    out = []
    while len(out) < n:
        out += [r.below(16)] * (1 + r.below(200))
    return out[:n]


# ---------------------------------------------------------------------------------------------
# NeXT encoder (2-bit pixels, 4 per byte). Returns (stream, expected_output_bytes).

def next_run_row(pix, iw, scanline):
    """Expected row bytes after run-mode decode of the first iw pixels of `pix`."""
    row = bytearray(b"\xff" * scanline)
    for k in range(iw):
        v = pix[k]
        b = k >> 2
        s = 6 - 2 * (k & 3)
        if k & 3 == 0:
            row[b] = v << 6
        else:
            row[b] |= v << s
    return bytes(row)


def next_encode(r, rows, scanline, iw, modes="lsr"):
    """rows: number of scanlines. Returns (stream, expected)."""
    out = bytearray()
    exp = bytearray()
    for _ in range(rows):
        m = modes[r.below(len(modes))]
        if m == "l":
            data = r.bytes(scanline)
            out.append(0x00)
            out += data
            exp += data
        elif m == "s":
            off = r.below(min(scanline, 65535) + 1)
            n = r.below(min(scanline - off, 65535) + 1)
            data = r.bytes(n)
            out.append(0x40)
            out += bytes([off >> 8, off & 0xFF, n >> 8, n & 0xFF])
            out += data
            row = bytearray(b"\xff" * scanline)
            row[off:off + n] = data
            exp += row
        else:
            pix = []
            while len(pix) < iw:
                pix += [r.below(4)] * (1 + r.below(90))
            pix = pix[:iw]
            k = 0
            while k < iw:
                g = pix[k]
                j = k
                while j < iw and j - k < 63 and pix[j] == g:
                    j += 1
                out.append((g << 6) | (j - k))
                k = j
            exp += next_run_row(pix, iw, scanline)
    return bytes(out), bytes(exp)


# ---------------------------------------------------------------------------------------------
# case assembly

class Cases:
    def __init__(self):
        self.lines = []
        self.claims = []

    def add(self, line, label, claim=None):
        self.lines.append(line)
        self.claims.append(f"{label}\t{claim if claim else '-'}")

    def valid(self, line, label, expected):
        self.add(line, label, f"V {sha256_hex(expected)}")


def hx(b):
    assert len(b) <= MAX_INPUT, len(b)
    return b.hex()


def mutations(r, stream, count):
    """Truncation points and bit-flip positions spread over the whole stream."""
    n = len(stream)
    cuts = sorted(set([0, 1, 2, 3, 7, 8, 9, 15, 16, 17, n // 2, n - 1, n - 2, n - 3, n - 8, n - 9]
                      + [r.below(max(n, 1)) for _ in range(count)]))
    cuts = [c for c in cuts if 0 <= c < n]
    flips = sorted(set(r.below(max(n * 8, 1)) for _ in range(count)))
    return cuts, flips


def flip(stream, bit):
    b = bytearray(stream)
    b[bit >> 3] ^= 0x80 >> (bit & 7)
    return bytes(b)


def gen_lzw(C, r):
    # 1. well-formed streams across sizes and data kinds, occ == decoded size
    kinds = [("random", lambda n: d_random(r, n)), ("zeros", lambda n: d_const(n)),
             ("alpha2", lambda n: d_alpha(r, n, 2)), ("alpha5", lambda n: d_alpha(r, n, 5)),
             ("runs", lambda n: d_runs(r, n)), ("text", lambda n: d_text(r, n)),
             ("ramp", lambda n: d_ramp(n)), ("mixed", lambda n: d_mixed(r, n))]
    sizes = [1, 2, 3, 4, 5, 255, 256, 257, 1000, 4093, 4094, 4096, 9000, 30000, 100000, 400000]
    for name, fn in kinds:
        for n in sizes:
            data = fn(n)
            s, dec, _ = lzw_encode(data)
            C.valid(f"L {len(dec)} {hx(s)}", f"lzw valid {name} n={n}", dec)
    # largest: up to the 1 MiB output buffer (low-entropy, so the input stays under the cap)
    for name, data in [("zeros", d_const(MAXBUF)), ("alpha3", d_alpha(r, MAXBUF, 3)),
                       ("text", d_text(r, MAXBUF)), ("runs", d_runs(r, MAXBUF)),
                       ("mixed", d_mixed(r, 700000)), ("random", d_random(r, 600000))]:
        s, dec, _ = lzw_encode(data)
        C.valid(f"L {len(dec)} {hx(s)}", f"lzw valid large {name} n={len(dec)}", dec)
    # occ above the buffer: both drivers clamp occ to 1 MiB
    data = d_alpha(r, MAXBUF, 4)
    s, dec, _ = lzw_encode(data)
    C.valid(f"L {MAXBUF + 12345} {hx(s)}", "lzw valid occ clamped to 1MiB", dec)

    # 2. table fill and the states that follow it
    for name, data in [("random", d_random(r, 60000)), ("text", d_text(r, 200000)),
                       ("alpha4", d_alpha(r, 150000, 4)), ("mixed", d_mixed(r, 120000))]:
        for pol in ["libtiff", "full", "full_eoi"]:
            s, dec, _ = lzw_encode(data, policy=pol)
            C.valid(f"L {len(dec)} {hx(s)}", f"lzw table {pol} {name}", dec)
            C.add(f"L {len(dec) + 1} {hx(s)}", f"lzw table {pol} {name} occ+1")
        s, dec, _ = lzw_encode(data, policy="overrun")
        C.add(f"L {len(dec)} {hx(s)}", f"lzw table overrun {name} (reject expected)")
    # 3. early and consecutive CLEARs at every width boundary
    for k in [1, 2, 3, 50, 252, 253, 254, 255, 256, 509, 765, 766, 767, 1789, 1790, 1791, 3000,
              3835, 3836]:
        data = d_mixed(r, 40000)
        for dbl in (False, True):
            s, dec, _ = lzw_encode(data, clear_every=k, double_clear=dbl)
            C.valid(f"L {len(dec)} {hx(s)}", f"lzw clear_every={k} double={dbl}", dec)
    # CLEAR immediately followed by EOI, and a stream that is only CLEARs then EOI
    w = BitWriter()
    for _ in range(5):
        w.put(CLEAR, 9)
    w.put(EOI, 9)
    s = w.flush()
    C.valid(f"L 0 {hx(s)}", "lzw clears then eoi occ=0", b"")
    C.add(f"L 1 {hx(s)}", "lzw clears then eoi occ=1")
    # no initial CLEAR (decoder has no free entry yet: reject)
    for name, data in [("text", d_text(r, 5000)), ("random", d_random(r, 5000))]:
        s, dec, _ = lzw_encode(data, initial_clear=False)
        C.add(f"L {len(dec)} {hx(s)}", f"lzw no initial clear {name}")

    # 4. occ smaller / equal / larger, cut inside codes of length 2, 3, >=4, repeated and not
    for name, data in [("text", d_text(r, 50000)), ("zeros", d_const(70000)),
                       ("alpha2", d_alpha(r, 50000, 2)), ("random", d_random(r, 20000))]:
        s, dec, spans = lzw_encode(data)
        N = len(dec)
        occs = {0, 1, 2, 3, 4, 5, N // 2, N - 1, N, N + 1, N + 1000}
        occs |= {1 + r.below(N + 100) for _ in range(25)}
        by_len = {}
        for st, ln in spans:
            by_len.setdefault(min(ln, 5), []).append((st, ln))
        for ln_class, lst in sorted(by_len.items()):
            for _ in range(6):
                st, ln = lst[r.below(len(lst))]
                for d in (1, 2, 3, ln - 1, ln):
                    if 0 < d <= ln:
                        occs.add(st + d)
            # the longest codes of each class
        longest = sorted(spans, key=lambda x: -x[1])[:5]
        for st, ln in longest:
            for d in (1, 2, 3, ln // 2, ln - 1, ln):
                if 0 < d <= ln:
                    occs.add(st + d)
        for occ in sorted(o for o in occs if o <= MAXBUF):
            if occ <= N:
                C.valid(f"L {occ} {hx(s)}", f"lzw occ {name} occ={occ}/{N}", dec[:occ])
            else:
                C.add(f"L {occ} {hx(s)}", f"lzw occ {name} occ={occ}/{N}")

    # 5. missing EOI and data after EOI
    for name, data in [("text", d_text(r, 30000)), ("random", d_random(r, 9000))]:
        s, dec, _ = lzw_encode(data, eoi=False)
        C.valid(f"L {len(dec)} {hx(s)}", f"lzw no eoi {name} occ=N", dec)
        C.add(f"L {len(dec) + 1} {hx(s)}", f"lzw no eoi {name} occ=N+1")
        s, dec, _ = lzw_encode(data)
        for extra in (1, 7, 8, 9, 100):
            C.valid(f"L {len(dec)} {hx(s + r.bytes(extra))}", f"lzw trailing {extra} {name}", dec)
    # old-style (bit-reversed) header: upstream rejects without LZW_COMPAT
    for b1 in (0x01, 0x03, 0xFF, 0x00, 0x02):
        for tail in (b"", r.bytes(1), r.bytes(500)):
            s = bytes([0x00, b1]) + tail
            C.add(f"L 100 {hx(s)}", f"lzw oldstyle 00{b1:02x} +{len(tail)}")
    C.add("L 100 00", "lzw single 00 byte")

    # 6. truncations and bit flips spread across long streams
    for name, data in [("text", d_text(r, 60000)), ("random", d_random(r, 12000)),
                       ("zeros", d_const(300000))]:
        s, dec, _ = lzw_encode(data)
        cuts, flips = mutations(r, s, 60)
        for c in cuts:
            C.add(f"L {len(dec)} {hx(s[:c])}", f"lzw trunc {name} at {c}/{len(s)}")
        for b in flips:
            C.add(f"L {len(dec)} {hx(flip(s, b))}", f"lzw flip {name} bit {b}")
        for _ in range(10):
            at = r.below(len(s))
            m = bytearray(s)
            for k in range(at, min(at + 1 + r.below(16), len(s))):
                m[k] = (0x00, 0xFF)[r.below(2)]
            C.add(f"L {len(dec)} {hx(bytes(m))}", f"lzw smear {name} at {at}")
    # 7. large unstructured input
    for n in (4096, 65536, 500000):
        g = bytes([0x80]) + r.bytes(n - 1)  # a CLEAR-looking first byte, then noise
        C.add(f"L {MAXBUF} {hx(g)}", f"lzw garbage n={n}")


def gen_packbits(C, r):
    sizes = [1, 2, 127, 128, 129, 130, 255, 256, 257, 1000, 65536, 300000]
    kinds = [("random", lambda n: d_random(r, n)), ("zeros", lambda n: d_const(n, 0xAA)),
             ("runs", lambda n: d_runs(r, n)), ("text", lambda n: d_text(r, n)),
             ("mixed", lambda n: d_mixed(r, n))]
    for name, fn in kinds:
        for n in sizes:
            data = fn(n)
            s = packbits_encode(data)
            C.valid(f"P {n} {hx(s)}", f"pb valid {name} n={n}", data)
    for name, data in [("random", d_random(r, 980000)), ("runs", d_runs(r, MAXBUF)),
                       ("zeros", d_const(MAXBUF, 7)), ("mixed", d_mixed(r, MAXBUF))]:
        s = packbits_encode(data)
        C.valid(f"P {len(data)} {hx(s)}", f"pb valid large {name} n={len(data)}", data)
    data = d_runs(r, MAXBUF)
    C.valid(f"P {MAXBUF + 999} {hx(packbits_encode(data))}", "pb valid occ clamped", data)
    # encoder shape variations: literal/run length caps on both sides of 128, min run 2, nops
    data = d_mixed(r, 50000)
    for ml in (1, 2, 127, 128):
        for mr in (2, 3, 127, 128):
            for minr in (2, 3):
                s = packbits_encode(data, max_lit=ml, max_run=mr, min_run=minr)
                C.valid(f"P {len(data)} {hx(s)}", f"pb shape lit={ml} run={mr} min={minr}", data)
    for ne in (1, 2, 17):
        s = packbits_encode(data, nop_every=ne)
        C.valid(f"P {len(data)} {hx(s)}", f"pb nops every {ne}", data)
    # every header value, alone and at the end of input
    for h in range(256):
        n = h - 256 if h >= 128 else h
        if n >= 0:
            body = r.bytes(n + 1)
            exp = body
        elif n == -128:
            body, exp = b"", b""
        else:
            body = r.bytes(1)
            exp = body * (-n + 1)
        s = bytes([h]) + body
        if exp:
            C.valid(f"P {len(exp)} {hx(s)}", f"pb header {n}", exp)
            C.add(f"P {len(exp) - 1} {hx(s)}", f"pb header {n} occ-1")
            C.add(f"P {len(exp) + 1} {hx(s)}", f"pb header {n} occ+1")
            C.add(f"P {len(exp)} {hx(s[:-1])}", f"pb header {n} body short by 1")
        else:
            C.add(f"P 5 {hx(s)}", f"pb header {n} (nop) alone")
        C.add(f"P 300 {hx(bytes([h]))}", f"pb header {n} with no body")
    # occ cutting runs and literals at every offset of a short stream
    data = bytes([1, 2, 3]) + bytes([9]) * 128 + d_random(r, 128) + bytes([5]) * 2
    s = packbits_encode(data)
    for occ in range(0, len(data) + 3):
        if occ <= len(data):
            C.valid(f"P {occ} {hx(s)}", f"pb cut occ={occ}", data[:occ])
        else:
            C.add(f"P {occ} {hx(s)}", f"pb cut occ={occ}")
    # truncations, flips
    data = d_mixed(r, 30000)
    s = packbits_encode(data)
    cuts, flips = mutations(r, s, 60)
    for c in cuts:
        C.add(f"P {len(data)} {hx(s[:c])}", f"pb trunc at {c}")
    for b in flips:
        C.add(f"P {len(data)} {hx(flip(s, b))}", f"pb flip bit {b}")
    for n in (5000, 400000):
        C.add(f"P {MAXBUF} {hx(r.bytes(n))}", f"pb garbage n={n}")


def gen_thunder(C, r):
    pxkinds = [("random", px_random), ("smooth", px_smooth), ("runs", px_runs)]
    sizes = [1, 2, 3, 4, 63, 64, 65, 127, 128, 1001, 50000, 400000]
    for name, fn in pxkinds:
        for mp in sizes:
            pix = fn(r, mp)
            for flags in [(1, 1, 1, 0), (1, 1, 1, 1), (0, 0, 0, 0), (1, 0, 0, 0), (0, 1, 0, 1),
                          (0, 0, 1, 1)]:
                if mp > 50000 and flags != (1, 1, 1, 1):
                    continue
                s = thunder_encode(r, pix, *map(bool, flags))
                C.valid(f"T {mp} {hx(s)}", f"th valid {name} mp={mp} modes={flags}",
                        thunder_pack(pix, mp))
    for name, fn, mp in [("runs", px_runs, 2 * MAXBUF - 1), ("smooth", px_smooth, 1200000),
                         ("random", px_random, 900000), ("runs", px_runs, 2 * MAXBUF - 2)]:
        pix = fn(r, mp)
        s = thunder_encode(r, pix, skips=True)
        C.valid(f"T {mp} {hx(s)}", f"th valid large {name} mp={mp}", thunder_pack(pix, mp))
    pix = px_runs(r, 2 * MAXBUF - 1)
    s = thunder_encode(r, pix)
    C.valid(f"T 3000000 {hx(s)}", "th valid maxpixels clamped", thunder_pack(pix, 2 * MAXBUF - 1))
    # pixel-limit boundaries: the same stream against maxpixels around its true count
    for name, fn in pxkinds:
        pix = fn(r, 777)
        s = thunder_encode(r, pix, skips=True)
        for mp in (0, 1, 2, 775, 776, 778, 779, 1000):
            C.add(f"T {mp} {hx(s)}", f"th limit {name} {mp}/777")
    # every opcode byte after an even and an odd pixel count
    for pre in (b"", b"\xc5"):
        for op in range(256):
            for mp in (1, 2, 3, 64, 65, 200):
                C.add(f"T {mp} {hx(pre + bytes([op]))}", f"th op {op:02x} pre={len(pre)} mp={mp}")
    pix = px_smooth(r, 40000)
    s = thunder_encode(r, pix, skips=True)
    cuts, flips = mutations(r, s, 60)
    for c in cuts:
        C.add(f"T {len(pix)} {hx(s[:c])}", f"th trunc at {c}")
    for b in flips:
        C.add(f"T {len(pix)} {hx(flip(s, b))}", f"th flip bit {b}")
    for n, mp in ((5000, 20000), (300000, 2 * MAXBUF - 1)):
        C.add(f"T {mp} {hx(r.bytes(n))}", f"th garbage n={n} mp={mp}")


def gen_next(C, r):
    shapes = [(1, 4), (1, 1), (2, 5), (3, 12), (3, 9), (16, 64), (16, 61), (100, 400), (100, 397),
              (1000, 4000), (4096, 16384), (65535, 262140), (65536, 262144), (70000, 280000)]
    for S, iw in shapes:
        rows_list = [1, 2, 7]
        if S <= 1000:
            rows_list.append(min(300, MAXBUF // S))
        for rows in rows_list:
            for modes in ("l", "s", "r", "lsr"):
                if S >= 4096 and modes in ("l", "lsr") and rows > 2:
                    continue
                s, exp = next_encode(r, rows, S, iw, modes)
                if len(s) > MAX_INPUT:
                    continue
                C.valid(f"N {rows * S} {S} {iw} {hx(s)}", f"nx valid S={S} iw={iw} rows={rows} "
                        f"modes={modes}", exp)
    # large: fill the 1 MiB buffer with run-mode rows
    for S, iw in ((1024, 4096), (512, 2000), (8192, 32768)):
        rows = MAXBUF // S
        s, exp = next_encode(r, rows, S, iw, "rs")
        C.valid(f"N {rows * S} {S} {iw} {hx(s)}", f"nx valid large S={S} rows={rows}", exp)
    # fewer rows of data than occ asks for (rest stays white, ret 1); fractional occ (ret 0)
    s, exp = next_encode(r, 5, 40, 160, "lsr")
    for occ in (0, 40, 80, 200, 240, 400, 199, 201, 1):
        C.add(f"N {occ} 40 160 {hx(s)}", f"nx occ={occ} S=40")
    # iw wider than the scanline holds, iw zero, scanline zero/negative/huge
    for S, iw in ((4, 17), (4, 100), (10, 0), (10, 4000000000)):
        s, _ = next_encode(r, 3, S, min(iw, 4 * S) or 1, "r")
        C.add(f"N {3 * S} {S} {iw} {hx(s)}", f"nx iw={iw} S={S}")
    for S in ("0", "-5", "9223372036854775807", "4294967296"):
        C.add(f"N 64 {S} 16 {hx(r.bytes(70))}", f"nx scanline={S}")
    # literal span bounds around the scanline end and 16-bit fields
    for S in (10, 65535, 65536, 70000):
        for off, n in ((0, S), (S, 0), (S - 1, 1), (S - 1, 2), (0, S + 1), (65535, 0),
                       (65535, 1), (0, 65535), (1, 65535), (4000, 65535)):
            if n > 65535 or off > 65535:
                continue
            body = bytes([0x40, off >> 8, off & 0xFF, n >> 8, n & 0xFF]) + r.bytes(n)
            C.add(f"N {S} {S} {4 * S} {hx(body)}", f"nx span S={S} off={off} n={n}")
            C.add(f"N {S} {S} {4 * S} {hx(body[:-1])}", f"nx span short S={S} off={off} n={n}")
    # every first byte as a mode, short tails
    for op in range(256):
        C.add(f"N 8 4 16 {hx(bytes([op]) + r.bytes(3))}", f"nx op {op:02x}")
        C.add(f"N 8 4 16 {hx(bytes([op]))}", f"nx op {op:02x} alone")
    s, exp = next_encode(r, 200, 50, 197, "lsr")
    cuts, flips = mutations(r, s, 60)
    for c in cuts:
        C.add(f"N {200 * 50} 50 197 {hx(s[:c])}", f"nx trunc at {c}")
    for b in flips:
        C.add(f"N {200 * 50} 50 197 {hx(flip(s, b))}", f"nx flip bit {b}")
    for n, S, iw in ((5000, 64, 256), (400000, 1000, 4000)):
        C.add(f"N {MAXBUF // S * S} {S} {iw} {hx(r.bytes(n))}", f"nx garbage n={n} S={S}")


def gen(inputs_path, claims_path):
    C = Cases()
    gen_lzw(C, Rng(0x4C5A57))        # "LZW"
    gen_packbits(C, Rng(0x5042))     # "PB"
    gen_thunder(C, Rng(0x5448))      # "TH"
    gen_next(C, Rng(0x4E58))         # "NX"
    with open(inputs_path, "w", newline="\n") as f:
        for line in C.lines:
            f.write(line + "\n")
    with open(claims_path, "w", newline="\n") as f:
        for c in C.claims:
            f.write(c + "\n")
    total = sum(len(x) for x in C.lines)
    nvalid = sum(1 for c in C.claims if not c.endswith("\t-"))
    print(f"widened envelope: {len(C.lines)} cases ({nvalid} well-formed with round-trip "
          f"claims), {total / 1e6:.1f} MB of op-script")


def check(claims_path, c_out_path):
    claims = [l.rstrip("\n") for l in open(claims_path)]
    recs = [l.split() for l in open(c_out_path) if l.startswith("R ")]
    if len(recs) != len(claims):
        print(f"FAIL claims: {len(claims)} cases but {len(recs)} results")
        return 1
    bad = 0
    for cl, rec in zip(claims, recs):
        label, claim = cl.split("\t")
        if claim == "-":
            continue
        _, digest = claim.split()
        if rec[1] != "1" or rec[3] != digest:
            bad += 1
            if bad <= 20:
                print(f"FAIL claim: {label}: C gave ret={rec[1]} sha256={rec[3]}, encoder expects "
                      f"ret=1 sha256={digest}")
    n = sum(1 for c in claims if not c.endswith("\t-"))
    if bad:
        print(f"FAIL claims: {bad} of {n} well-formed cases do not round-trip through the C")
        return 1
    print(f"OK  claims: all {n} well-formed cases round-trip through the upstream C decoders")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "gen":
        gen(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        sys.exit(check(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
