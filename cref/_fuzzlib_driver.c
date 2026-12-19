/* In-process callable wrapper over the codec dispatcher, for differential fuzzing. Same
   op-script logic as _driver.c's per-line body — same trace grammar, same field-by-field
   formatting — just returning the trace via a caller-owned buffer (open_memstream) instead of
   printing it, and taking one already-decoded line directly instead of reading a stdin line via
   fgets. Keep in lockstep with _driver.c's per-case body — any behavioral difference here
   invalidates the differential-fuzz oracle. Matches _driver.c's empty-line semantics: a line
   with no codec tag produces no output at all. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(int c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* SHA-256 of the whole decoded buffer (FIPS 180-4): a 256-bit digest of every output byte
   instead of the earlier 32-bit one. Plain C, no library: the reference stays self-contained. */
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, k, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) | ((uint32_t)p[4*i+2] << 8) | p[4*i+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; k = h[7];
    for (i = 0; i < 64; i++) {
        t1 = k + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}
/* Writes 64 lowercase hex digits and a NUL into hex[65]. */
static void sha256_hex(const uint8_t *p, tmsize_t n, char hex[65]) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t tail[128];
    uint64_t bits = (uint64_t)n * 8;
    tmsize_t i, full = n - (n % 64), rest = n % 64, tl;
    for (i = 0; i < full; i += 64) sha256_block(h, p + i);
    memset(tail, 0, sizeof tail);
    if (rest) memcpy(tail, p + full, (size_t)rest);
    tail[rest] = 0x80;
    tl = (rest < 56) ? 64 : 128;
    for (i = 0; i < 8; i++) tail[tl - 1 - i] = (uint8_t)(bits >> (8 * i));
    for (i = 0; i < tl; i += 64) sha256_block(h, tail + i);
    for (i = 0; i < 8; i++) sprintf(hex + 8 * i, "%08x", (unsigned)h[i]);
}
#undef ROR32
/* Output buffers are pre-filled with 0xA5, not zero, so a decoder that leaves bytes unwritten is
   distinguishable from one that writes zeros. */
#define OUT_FILL 0xA5

static uint8_t fz_inbuf[1 << 20];
static uint8_t fz_outbuf[1 << 20];

static tmsize_t load_hex(const char *hex) {
    tmsize_t n = 0;
    if (!hex)
        return 0;
    for (long i = 0; hex[2 * i] && hex[2 * i + 1]; i++) {
        int hi = hexval((unsigned char)hex[2 * i]);
        int lo = hexval((unsigned char)hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            break;
        if (n >= (tmsize_t)sizeof(fz_inbuf))
            break;
        fz_inbuf[n++] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

char *run_case_c(const uint8_t *linebytes, size_t n, size_t *outlen) {
    char *buf = NULL;
    size_t bufsz = 0;
    FILE *out = open_memstream(&buf, &bufsz);
    if (!out) {
        *outlen = 0;
        return NULL;
    }

    char *mline = (char *)malloc(n + 1);
    if (!mline) {
        fclose(out);
        *outlen = bufsz;
        return buf;
    }
    memcpy(mline, linebytes, n);
    mline[n] = '\0';

    char *codec = strtok(mline, " \t\r\n");
    if (codec) {
        char c = codec[0];

        TIFF tif;
        memset(&tif, 0, sizeof tif);
        tif.tif_row = 0;

        tmsize_t outbytes = 0;
        int ret = 0;

        if (c == 'P') {
            tmsize_t occ = atol(strtok(NULL, " \t\r\n") ?: "0");
            tmsize_t nn = load_hex(strtok(NULL, " \t\r\n"));
            if (occ < 0)
                occ = 0;
            if (occ > (tmsize_t)sizeof(fz_outbuf))
                occ = sizeof(fz_outbuf);
            outbytes = occ;
            tif.tif_rawdata = fz_inbuf;
            tif.tif_rawdatasize = nn;
            tif.tif_rawcp = fz_inbuf;
            tif.tif_rawcc = nn;
            memset(fz_outbuf, OUT_FILL, (size_t)outbytes);
            extern int PackBitsDecode(TIFF *, uint8_t *, tmsize_t, uint16_t);
            ret = PackBitsDecode(&tif, fz_outbuf, occ, 0);
        } else if (c == 'T') {
            tmsize_t maxpixels = atol(strtok(NULL, " \t\r\n") ?: "0");
            tmsize_t nn = load_hex(strtok(NULL, " \t\r\n"));
            if (maxpixels < 0)
                maxpixels = 0;
            /* See the matching comment in _driver.c: clamp maxpixels itself so it can never
               disagree with the clamped output-buffer size below. */
            if (maxpixels > 2 * (tmsize_t)sizeof(fz_outbuf) - 1)
                maxpixels = 2 * (tmsize_t)sizeof(fz_outbuf) - 1;
            outbytes = (maxpixels + 1) / 2;
            if (outbytes > (tmsize_t)sizeof(fz_outbuf))
                outbytes = sizeof(fz_outbuf);
            tif.tif_rawdata = fz_inbuf;
            tif.tif_rawdatasize = nn;
            tif.tif_rawcp = fz_inbuf;
            tif.tif_rawcc = nn;
            memset(fz_outbuf, OUT_FILL, (size_t)outbytes);
            extern int ThunderDecode(TIFF *, uint8_t *, tmsize_t);
            ret = ThunderDecode(&tif, fz_outbuf, maxpixels);
        } else if (c == 'N') {
            tmsize_t occ = atol(strtok(NULL, " \t\r\n") ?: "0");
            tmsize_t scan = atol(strtok(NULL, " \t\r\n") ?: "1");
            uint32_t iw = (uint32_t)atol(strtok(NULL, " \t\r\n") ?: "0");
            tmsize_t nn = load_hex(strtok(NULL, " \t\r\n"));
            if (occ < 0)
                occ = 0;
            if (occ > (tmsize_t)sizeof(fz_outbuf))
                occ = sizeof(fz_outbuf);
            if (scan <= 0)
                scan = 1;
            outbytes = occ;
            tif.tif_scanlinesize = scan;
            tif.tif_dir.td_imagewidth = iw;
            tif.tif_flags = 0;
            tif.tif_rawdata = fz_inbuf;
            tif.tif_rawdatasize = nn;
            tif.tif_rawcp = fz_inbuf;
            tif.tif_rawcc = nn;
            memset(fz_outbuf, OUT_FILL, (size_t)outbytes);
            extern int NeXTDecode(TIFF *, uint8_t *, tmsize_t, uint16_t);
            ret = NeXTDecode(&tif, fz_outbuf, occ, 0);
        } else { /* 'L' */
            tmsize_t occ = atol(strtok(NULL, " \t\r\n") ?: "0");
            tmsize_t nn = load_hex(strtok(NULL, " \t\r\n"));
            if (occ < 0)
                occ = 0;
            if (occ > (tmsize_t)sizeof(fz_outbuf))
                occ = sizeof(fz_outbuf);
            outbytes = occ;
            memset(fz_outbuf, OUT_FILL, (size_t)outbytes); /* before setup, as in _driver.c */
            tif.tif_setupdecode = LZWSetupDecode;
            if (LZWSetupDecode(&tif)) {
                tif.tif_rawdata = fz_inbuf;
                tif.tif_rawdatasize = nn;
                tif.tif_rawcp = fz_inbuf;
                tif.tif_rawcc = nn;
                if (LZWPreDecode(&tif, 0))
                    ret = LZWDecode(&tif, fz_outbuf, occ, 0);
            }
            if (tif.tif_data) {
                LZWCodecState *sp = (LZWCodecState *)tif.tif_data;
                if (sp->dec_codetab)
                    free(sp->dec_codetab);
                free(tif.tif_data);
            }
        }

        char digest[65];
        sha256_hex(fz_outbuf, outbytes, digest);
        fprintf(out, "R %d %" PRId64 " %s %" PRId64 "\n", ret, (int64_t)outbytes, digest,
                (int64_t)tif.tif_rawcc);
        fprintf(out, ".\n");
    }

    free(mline);
    fclose(out);
    *outlen = bufsz;
    return buf;
}

void free_case_c(char *p) {
    free(p);
}
