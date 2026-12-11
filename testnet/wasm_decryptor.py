"""WASM içinde çalışan çözücü: scrypt + AES-256-GCM (v3/v4 veri düzeni).

Kaynak, wasmc'nin Python alt kümesiyle yazılmıştır ve import sırasında bir kez WebAssembly'ye derlenir.
Her şifreli .wasm dosyası bu kodu kendi içinde taşır.

Bellek düzeni (tek modül belleği):
  0x00000  PW   parola (<=64 bayt; daha uzunsa çağıran SHA-256 özetini verir, HMAC ile eşdeğerdir)
  0x10000  V    scrypt çalışma alanı (128 MiB)
  0x8010000 BLOB  salt(16) | nonce(12) | şifreli veri | etiket(16)  -> çözüm yerinde BLOB+28'e yazılır
Dışa aktarımlar: memory, pw() -> ofset, blob() -> ofset, decrypt(pw_uzunluk, blob_uzunluk) -> düz uzunluk | <0
"""
import time

from wasmc import Compiler, uleb, sleb

BLOB = 0x8010000
PAGE = 65536
PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103,
          107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223,
          227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311]


def _iroot(n: int, k: int) -> int:
    lo, hi = 0, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


SHA_K = [_iroot(p << 96, 3) & 0xFFFFFFFF for p in PRIMES]
SHA_H = [_iroot(p << 64, 2) & 0xFFFFFFFF for p in PRIMES[:8]]
L4 = [0x0000, 0x1C20, 0x3840, 0x2460, 0x7080, 0x6CA0, 0x48C0, 0x54E0,
      0xE100, 0xFD20, 0xD940, 0xC560, 0x9180, 0x8DA0, 0xA9C0, 0xB5E0]


def _salsa_rounds() -> str:
    col = [(4, 0, 12, 7), (8, 4, 0, 9), (12, 8, 4, 13), (0, 12, 8, 18), (9, 5, 1, 7), (13, 9, 5, 9), (1, 13, 9, 13),
           (5, 1, 13, 18), (14, 10, 6, 7), (2, 14, 10, 9), (6, 2, 14, 13), (10, 6, 2, 18), (3, 15, 11, 7),
           (7, 3, 15, 9), (11, 7, 3, 13), (15, 11, 7, 18)]
    row = [(1, 0, 3, 7), (2, 1, 0, 9), (3, 2, 1, 13), (0, 3, 2, 18), (6, 5, 4, 7), (7, 6, 5, 9), (4, 7, 6, 13),
           (5, 4, 7, 18), (11, 10, 9, 7), (8, 11, 10, 9), (9, 8, 11, 13), (10, 9, 8, 18), (12, 15, 14, 7),
           (13, 12, 15, 9), (14, 13, 12, 13), (15, 14, 13, 18)]
    return "".join(f"        x{d} = x{d} ^ rotl(x{a} + x{b}, {n})\n" for d, a, b, n in col + row)


def _aes_enc() -> str:
    s = "def aes_enc(inp: i32, out: i32):\n"
    for c in range(4):
        s += f"    s{c}: i32 = ld32(inp + {4 * c}) ^ ld32(RK + {4 * c})\n"
    for r in range(1, 14):
        for c in range(4):
            parts = []
            for row in range(4):
                src = (c + row) % 4
                sh = 8 * row
                idx = f"(s{src} & 255)" if sh == 0 else (f"(s{src} >> 24)" if sh == 24 else f"((s{src} >> {sh}) & 255)")
                t = f"ld32(TE0 + ({idx} << 2))"
                parts.append(t if sh == 0 else f"rotl({t}, {sh})")
            s += f"    t{c}: i32 = {' ^ '.join(parts)} ^ ld32(RK + {16 * r + 4 * c})\n"
        for c in range(4):
            s += f"    s{c} = t{c}\n"
    for c in range(4):
        parts = []
        for row in range(4):
            src = (c + row) % 4
            sh = 8 * row
            idx = f"(s{src} & 255)" if sh == 0 else (f"(s{src} >> 24)" if sh == 24 else f"((s{src} >> {sh}) & 255)")
            t = f"ld8(SBOX + {idx})"
            parts.append(t if sh == 0 else f"({t} << {sh})")
        s += f"    st32(out + {4 * c}, ({' | '.join(parts)}) ^ ld32(RK + {224 + 4 * c}))\n"
    return s


SOURCE = f'''
PW = 0x0000
KEY = 0x0040
SBOX = 0x0080
RK = 0x0180
TE0 = 0x0300
HL = 0x0700
HH = 0x0780
L4 = 0x0800
SK = 0x0900
SH = 0x0A00
SW = 0x0A40
STAIL = 0x0B40
BUFA = 0x1000
BUFB = 0x2000
INNER = 0x2100
B = 0x3000
X = 0x3800
Y = 0x3C00
MSG = 0x4400
TBLK = 0x4480
CBLK = 0x5000
KS = 0x5010
GS = 0x5020
TMP = 0x5030
V = 0x10000
BLOB = {BLOB}
N = 131072

def pw() -> i32:
    return PW

def blob() -> i32:
    return BLOB

def bswap(x: i32) -> i32:
    return (x << 24) | ((x & 0xff00) << 8) | ((x >> 8) & 0xff00) | (x >> 24)

def init_tables():
{"".join(f"    st32(SK + {4 * i}, {k})" + chr(10) for i, k in enumerate(SHA_K))}{"".join(f"    st32(L4 + {4 * i}, {k})" + chr(10) for i, k in enumerate(L4))}    p: i32 = 1
    q: i32 = 1
    first: i32 = 1
    while first or p != 1:
        first = 0
        p = (p ^ (p << 1) ^ (((p >> 7) & 1) * 0x11b)) & 0xff
        q = (q ^ (q << 1)) & 0xff
        q = (q ^ (q << 2)) & 0xff
        q = (q ^ (q << 4)) & 0xff
        q = (q ^ (((q >> 7) & 1) * 9)) & 0xff
        xf: i32 = q ^ (((q << 1) | (q >> 7)) & 0xff) ^ (((q << 2) | (q >> 6)) & 0xff) ^ (((q << 3) | (q >> 5)) & 0xff) ^ (((q << 4) | (q >> 4)) & 0xff)
        st8(SBOX + p, xf ^ 0x63)
    st8(SBOX, 0x63)
    for x in range(0, 256):
        s: i32 = ld8(SBOX + x)
        s2: i32 = ((s << 1) ^ (((s >> 7) & 1) * 0x1b)) & 0xff
        st32(TE0 + x * 4, s2 | (s << 8) | (s << 16) | ((s2 ^ s) << 24))

def sha_block(p: i32):
    for i in range(0, 16):
        st32(SW + i * 4, bswap(ld32(p + i * 4)))
    for i in range(16, 64):
        w15: i32 = ld32(SW + (i - 15) * 4)
        w2: i32 = ld32(SW + (i - 2) * 4)
        s0: i32 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3)
        s1: i32 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10)
        st32(SW + i * 4, ld32(SW + (i - 16) * 4) + s0 + ld32(SW + (i - 7) * 4) + s1)
    a: i32 = ld32(SH)
    b: i32 = ld32(SH + 4)
    c: i32 = ld32(SH + 8)
    d: i32 = ld32(SH + 12)
    e: i32 = ld32(SH + 16)
    f: i32 = ld32(SH + 20)
    g: i32 = ld32(SH + 24)
    h: i32 = ld32(SH + 28)
    for i in range(0, 64):
        t1: i32 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + ld32(SK + i * 4) + ld32(SW + i * 4)
        t2: i32 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))
        h = g
        g = f
        f = e
        e = d + t1
        d = c
        c = b
        b = a
        a = t1 + t2
    st32(SH, ld32(SH) + a)
    st32(SH + 4, ld32(SH + 4) + b)
    st32(SH + 8, ld32(SH + 8) + c)
    st32(SH + 12, ld32(SH + 12) + d)
    st32(SH + 16, ld32(SH + 16) + e)
    st32(SH + 20, ld32(SH + 20) + f)
    st32(SH + 24, ld32(SH + 24) + g)
    st32(SH + 28, ld32(SH + 28) + h)

def sha256(p: i32, n: i32, out: i32):
{"".join(f"    st32(SH + {4 * i}, {k})" + chr(10) for i, k in enumerate(SHA_H))}    full: i32 = n // 64
    for i in range(0, full):
        sha_block(p + i * 64)
    rem: i32 = n - full * 64
    memzero(STAIL, 128)
    memcopy(STAIL, p + full * 64, rem)
    st8(STAIL + rem, 0x80)
    tl: i32 = 64
    if rem >= 56:
        tl = 128
    st32(STAIL + tl - 4, bswap(n << 3))
    st32(STAIL + tl - 8, bswap(n >> 29))
    sha_block(STAIL)
    if tl == 128:
        sha_block(STAIL + 64)
    for i in range(0, 8):
        st32(out + i * 4, bswap(ld32(SH + i * 4)))

def hmac(key: i32, klen: i32, msg: i32, mlen: i32, out: i32):
    for i in range(0, 64):
        k: i32 = 0
        if i < klen:
            k = ld8(key + i)
        st8(BUFA + i, k ^ 0x36)
        st8(BUFB + i, k ^ 0x5c)
    memcopy(BUFA + 64, msg, mlen)
    sha256(BUFA, 64 + mlen, INNER)
    memcopy(BUFB + 64, INNER, 32)
    sha256(BUFB, 96, out)

def salsa8(src: i32, dst: i32):
{"".join(f"    x{i}: i32 = ld32(src + {4 * i})" + chr(10) for i in range(16))}    for r in range(0, 4):
{_salsa_rounds()}{"".join(f"    st32(dst + {4 * i}, ld32(src + {4 * i}) + x{i})" + chr(10) for i in range(16))}
def blockmix(b: i32, y: i32):
    memcopy(TBLK, b + 960, 64)
    for i in range(0, 16):
        for j in range(0, 16):
            st32(TBLK + j * 4, ld32(TBLK + j * 4) ^ ld32(b + i * 64 + j * 4))
        salsa8(TBLK, TBLK)
        memcopy(y + i * 64, TBLK, 64)
    for i in range(0, 8):
        memcopy(b + i * 64, y + i * 128, 64)
        memcopy(b + 512 + i * 64, y + i * 128 + 64, 64)

def romix():
    for i in range(0, N):
        memcopy(V + i * 1024, B, 1024)
        blockmix(B, Y)
    for i in range(0, N):
        j: i32 = ld32(B + 960) & 131071
        for k in range(0, 256, 4):
            st32(B + k * 4, ld32(B + k * 4) ^ ld32(V + j * 1024 + k * 4))
            st32(B + k * 4 + 4, ld32(B + k * 4 + 4) ^ ld32(V + j * 1024 + k * 4 + 4))
            st32(B + k * 4 + 8, ld32(B + k * 4 + 8) ^ ld32(V + j * 1024 + k * 4 + 8))
            st32(B + k * 4 + 12, ld32(B + k * 4 + 12) ^ ld32(V + j * 1024 + k * 4 + 12))
        blockmix(B, Y)

def scrypt(pwlen: i32):
    for blk in range(1, 33):
        memcopy(MSG, BLOB, 16)
        st32(MSG + 16, bswap(blk))
        hmac(PW, pwlen, MSG, 20, B + (blk - 1) * 32)
    romix()
    st32(B + 1024, 0x01000000)
    hmac(PW, pwlen, B, 1028, KEY)

def subword(w: i32) -> i32:
    return ld8(SBOX + (w & 255)) | (ld8(SBOX + ((w >> 8) & 255)) << 8) | (ld8(SBOX + ((w >> 16) & 255)) << 16) | (ld8(SBOX + (w >> 24)) << 24)

def aes_key(k: i32):
    for i in range(0, 8):
        st32(RK + i * 4, ld32(k + i * 4))
    rcon: i32 = 1
    for i in range(8, 60):
        t: i32 = ld32(RK + (i - 1) * 4)
        if i % 8 == 0:
            t = subword(rotr(t, 8)) ^ rcon
            rcon = ((rcon << 1) ^ (((rcon >> 7) & 1) * 0x1b)) & 0xff
        elif i % 8 == 4:
            t = subword(t)
        st32(RK + i * 4, ld32(RK + (i - 8) * 4) ^ t)

{_aes_enc()}
def gcm_table():
    memzero(CBLK, 16)
    aes_enc(CBLK, TMP)
    vh: i64 = (i64(bswap(ld32(TMP))) << 32) | i64(bswap(ld32(TMP + 4)))
    vl: i64 = (i64(bswap(ld32(TMP + 8))) << 32) | i64(bswap(ld32(TMP + 12)))
    memzero(HL, 128)
    memzero(HH, 128)
    st64(HL + 64, vl)
    st64(HH + 64, vh)
    i: i32 = 4
    while i > 0:
        t: i64 = (vl & 1) * 0xe100000000000000
        vl = (vh << 63) | (vl >> 1)
        vh = (vh >> 1) ^ t
        st64(HL + i * 8, vl)
        st64(HH + i * 8, vh)
        i = i >> 1
    i = 2
    while i < 16:
        h1: i64 = ld64(HH + i * 8)
        l1: i64 = ld64(HL + i * 8)
        for j in range(1, i):
            st64(HH + (i + j) * 8, h1 ^ ld64(HH + j * 8))
            st64(HL + (i + j) * 8, l1 ^ ld64(HL + j * 8))
        i = i << 1

def gcm_mult(x: i32):
    lo: i32 = ld8(x + 15) & 15
    hi: i32 = 0
    rem: i32 = 0
    zh: i64 = ld64(HH + lo * 8)
    zl: i64 = ld64(HL + lo * 8)
    i: i32 = 15
    while True:
        lo = ld8(x + i) & 15
        hi = ld8(x + i) >> 4
        if i != 15:
            rem = i32(zl) & 15
            zl = (zh << 60) | (zl >> 4)
            zh = zh >> 4
            zh = zh ^ (i64(ld32(L4 + rem * 4)) << 48)
            zh = zh ^ ld64(HH + lo * 8)
            zl = zl ^ ld64(HL + lo * 8)
        rem = i32(zl) & 15
        zl = (zh << 60) | (zl >> 4)
        zh = zh >> 4
        zh = zh ^ (i64(ld32(L4 + rem * 4)) << 48)
        zh = zh ^ ld64(HH + hi * 8)
        zl = zl ^ ld64(HL + hi * 8)
        if i == 0:
            break
        i -= 1
    st32(x, bswap(i32(zh >> 32)))
    st32(x + 4, bswap(i32(zh)))
    st32(x + 8, bswap(i32(zl >> 32)))
    st32(x + 12, bswap(i32(zl)))

def ghash_block(p: i32):
    st32(GS, ld32(GS) ^ ld32(p))
    st32(GS + 4, ld32(GS + 4) ^ ld32(p + 4))
    st32(GS + 8, ld32(GS + 8) ^ ld32(p + 8))
    st32(GS + 12, ld32(GS + 12) ^ ld32(p + 12))
    gcm_mult(GS)

def tag_ok(ct: i32, ctlen: i32, nonce: i32, tagp: i32) -> i32:
    memzero(GS, 16)
    memzero(TMP, 16)
    st32(TMP, 0x3345464e)
    ghash_block(TMP)
    full: i32 = ctlen // 16
    for i in range(0, full):
        ghash_block(ct + i * 16)
    rem: i32 = ctlen - full * 16
    if rem != 0:
        memzero(TMP, 16)
        memcopy(TMP, ct + full * 16, rem)
        ghash_block(TMP)
    memzero(TMP, 16)
    st8(TMP + 7, 32)
    bits: i64 = i64(ctlen) << 3
    st32(TMP + 8, bswap(i32(bits >> 32)))
    st32(TMP + 12, bswap(i32(bits)))
    ghash_block(TMP)
    memcopy(CBLK, nonce, 12)
    st32(CBLK + 12, 0x01000000)
    aes_enc(CBLK, TMP)
    diff: i32 = 0
    for i in range(0, 16):
        diff = diff | (ld8(GS + i) ^ ld8(TMP + i) ^ ld8(tagp + i))
    return diff == 0

def ctr_crypt(ct: i32, ctlen: i32, nonce: i32):
    memcopy(CBLK, nonce, 12)
    ctr: i32 = 2
    off: i32 = 0
    while off + 16 <= ctlen:
        st32(CBLK + 12, bswap(ctr))
        aes_enc(CBLK, KS)
        st32(ct + off, ld32(ct + off) ^ ld32(KS))
        st32(ct + off + 4, ld32(ct + off + 4) ^ ld32(KS + 4))
        st32(ct + off + 8, ld32(ct + off + 8) ^ ld32(KS + 8))
        st32(ct + off + 12, ld32(ct + off + 12) ^ ld32(KS + 12))
        ctr += 1
        off += 16
    if off < ctlen:
        st32(CBLK + 12, bswap(ctr))
        aes_enc(CBLK, KS)
        for k in range(0, ctlen - off):
            st8(ct + off + k, ld8(ct + off + k) ^ ld8(KS + k))

def decrypt(pwlen: i32, blen: i32) -> i32:
    if pwlen == 0 or pwlen > 64 or blen < 44:
        return -1
    init_tables()
    scrypt(pwlen)
    aes_key(KEY)
    gcm_table()
    ctlen: i32 = blen - 44
    if tag_ok(BLOB + 28, ctlen, BLOB + 16, BLOB + 28 + ctlen) == 0:
        memzero(KEY, 32)
        memzero(RK, 240)
        return -2
    ctr_crypt(BLOB + 28, ctlen, BLOB + 16)
    memzero(KEY, 32)
    memzero(RK, 240)
    return ctlen
'''


def _sec(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb(len(payload)) + payload


# v2: aşamalı çözme (ilerleme günlüğü için). v1 kaynağı (SOURCE) bayt bayt aynı kalır; böylece v1 dosyalar
# tanınmaya devam eder. v2 = v1 işlevleri + aşağıdakiler (sonuna eklenir, indeksler değişmez).
EXTRA = '''
def kdf(pwlen: i32) -> i32:
    if pwlen == 0 or pwlen > 64:
        return -1
    init_tables()
    scrypt(pwlen)
    aes_key(KEY)
    gcm_table()
    memzero(GS, 16)
    memzero(TMP, 16)
    st32(TMP, 0x3345464e)
    ghash_block(TMP)
    return 0

def ghash_run(off: i32, n: i32):
    for i in range(0, n // 16):
        ghash_block(BLOB + 28 + off + i * 16)

def verify(ctlen: i32) -> i32:
    full: i32 = ctlen // 16
    rem: i32 = ctlen - full * 16
    if rem != 0:
        memzero(TMP, 16)
        memcopy(TMP, BLOB + 28 + full * 16, rem)
        ghash_block(TMP)
    memzero(TMP, 16)
    st8(TMP + 7, 32)
    bits: i64 = i64(ctlen) << 3
    st32(TMP + 8, bswap(i32(bits >> 32)))
    st32(TMP + 12, bswap(i32(bits)))
    ghash_block(TMP)
    memcopy(CBLK, BLOB + 16, 12)
    st32(CBLK + 12, 0x01000000)
    aes_enc(CBLK, TMP)
    diff: i32 = 0
    for i in range(0, 16):
        diff = diff | (ld8(GS + i) ^ ld8(TMP + i) ^ ld8(BLOB + 28 + ctlen + i))
    memzero(GS, 16)
    if diff == 0:
        return 0
    memzero(KEY, 32)
    memzero(RK, 240)
    return -2

def ctr_run(off: i32, n: i32):
    memcopy(CBLK, BLOB + 16, 12)
    ctr: i32 = off // 16 + 2
    p: i32 = BLOB + 28 + off
    end: i32 = p + n
    while p + 16 <= end:
        st32(CBLK + 12, bswap(ctr))
        aes_enc(CBLK, KS)
        st32(p, ld32(p) ^ ld32(KS))
        st32(p + 4, ld32(p + 4) ^ ld32(KS + 4))
        st32(p + 8, ld32(p + 8) ^ ld32(KS + 8))
        st32(p + 12, ld32(p + 12) ^ ld32(KS + 12))
        ctr += 1
        p += 16
    if p < end:
        st32(CBLK + 12, bswap(ctr))
        aes_enc(CBLK, KS)
        for k in range(0, end - p):
            st8(p + k, ld8(p + k) ^ ld8(KS + k))

def wipe():
    memzero(KEY, 32)
    memzero(RK, 240)
    memzero(GS, 16)
'''

# v3: memory64 (Wasm 3.0). Bellek adresleri i64 olduğundan şifreli veri 4 GiB'ın ötesine uzanabilir.
# Bu işlevler v1/v2 işlevlerinin sonuna eklenir; sabit bölge adresleri (i32) otomatik i64'e genişletilir.
EXTRA3 = '''
def blob64() -> i64:
    return BLOB

def ghash_block64(p: i64):
    st32(GS, ld32(GS) ^ ld32(p))
    st32(GS + 4, ld32(GS + 4) ^ ld32(p + 4))
    st32(GS + 8, ld32(GS + 8) ^ ld32(p + 8))
    st32(GS + 12, ld32(GS + 12) ^ ld32(p + 12))
    gcm_mult(GS)

def ghash_run64(off: i64, n: i64):
    p: i64 = BLOB + 28 + off
    q: i64 = p + n
    while p + 16 <= q:
        ghash_block64(p)
        p += 16

def verify64(ctlen: i64) -> i32:
    full: i64 = ctlen // 16
    rem: i64 = ctlen - full * 16
    if rem != 0:
        memzero(TMP, 16)
        memcopy(TMP, BLOB + 28 + full * 16, rem)
        ghash_block(TMP)
    memzero(TMP, 16)
    st8(TMP + 7, 32)
    bits: i64 = ctlen << 3
    st32(TMP + 8, bswap(i32(bits >> 32)))
    st32(TMP + 12, bswap(i32(bits)))
    ghash_block(TMP)
    memcopy(CBLK, BLOB + 16, 12)
    st32(CBLK + 12, 0x01000000)
    aes_enc(CBLK, TMP)
    tagp: i64 = BLOB + 28 + ctlen
    diff: i32 = 0
    for i in range(0, 16):
        diff = diff | (ld8(GS + i) ^ ld8(TMP + i) ^ ld8(tagp + i64(i)))
    memzero(GS, 16)
    if diff == 0:
        return 0
    memzero(KEY, 32)
    memzero(RK, 240)
    return -2

def ctr_run64(off: i64, n: i64):
    memcopy(CBLK, BLOB + 16, 12)
    ctr: i32 = i32(off // 16) + 2
    p: i64 = BLOB + 28 + off
    end: i64 = p + n
    while p + 16 <= end:
        st32(CBLK + 12, bswap(ctr))
        aes_enc(CBLK, KS)
        st32(p, ld32(p) ^ ld32(KS))
        st32(p + 4, ld32(p + 4) ^ ld32(KS + 4))
        st32(p + 8, ld32(p + 8) ^ ld32(KS + 8))
        st32(p + 12, ld32(p + 12) ^ ld32(KS + 12))
        ctr += 1
        p += 16
    if p < end:
        st32(CBLK + 12, bswap(ctr))
        aes_enc(CBLK, KS)
        for k in range(0, i32(end - p)):
            st8(p + i64(k), ld8(p + i64(k)) ^ ld8(KS + k))

def decrypt64(pwlen: i32, blen: i64) -> i64:
    if blen < 44:
        return -1
    if kdf(pwlen) != 0:
        return -1
    ctlen: i64 = blen - 44
    ghash_run64(0, ctlen - ctlen % 16)
    if verify64(ctlen) != 0:
        return -2
    ctr_run64(0, ctlen)
    wipe()
    return ctlen
'''

EXPORTS_V1 = [("pw", "pw"), ("blob", "blob"), ("decrypt", "decrypt")]
EXPORTS_V2 = EXPORTS_V1 + [("kdf", "kdf"), ("ghash", "ghash_run"), ("verify", "verify"),
                           ("ctr", "ctr_run"), ("wipe", "wipe")]
EXPORTS_V3 = [("pw", "pw"), ("blob", "blob64"), ("kdf", "kdf"), ("ghash", "ghash_run64"), ("verify", "verify64"),
              ("ctr", "ctr_run64"), ("wipe", "wipe"), ("decrypt", "decrypt64")]
MAGIC = b"\x00asm\x01\x00\x00\x00"
CODE_FIRST_FN = {1: "pw", 2: "pw"}


class Built:
    """Kaynağı WebAssembly'ye derlenmiş çözücü; derleme istatistiklerini de tutar."""

    def __init__(self, source: str, exports, mem64: bool = False, blob_base: int = BLOB):
        t0 = time.perf_counter()
        comp = Compiler(source, mem64=mem64)
        self.types, self.funcs, self.exports, self.code = comp.sections(exports)
        self.seconds = time.perf_counter() - t0
        self.func_sizes = dict(comp.func_sizes)
        self.n_funcs = len(comp.order)
        self.export_names = ["memory"] + [n for n, _ in exports]
        self.source_lines = source.count("\n")
        self.mem64, self.blob_base = mem64, blob_base

    def pages(self, blob_len: int) -> int:
        return self.blob_base // PAGE + max(1, -(-blob_len // PAGE))

    def parts(self, blob_len: int):
        """-> (kod_kısmı, veri_başlığı). Kod kısmı tek başına geçerli bir modüldür (veri bölümü yok)."""
        pages = self.pages(blob_len)
        if self.mem64:                                              # bayrak 0x05: üst sınır var + 64-bit indeks
            mem = b"\x01\x05" + uleb(pages) + uleb(pages)
            data_prefix = b"\x01\x00\x42" + sleb(self.blob_base) + b"\x0b" + uleb(blob_len)
        else:
            mem = b"\x01\x01" + uleb(pages) + uleb(pages)            # min = max: büyüme yok
            data_prefix = b"\x01\x00\x41" + sleb(self.blob_base) + b"\x0b" + uleb(blob_len)
        code_part = (MAGIC + _sec(1, self.types) + _sec(3, self.funcs) + _sec(5, mem) + _sec(7, self.exports)
                     + _sec(10, self.code))
        data_head = bytes([11]) + uleb(len(data_prefix) + blob_len) + data_prefix
        return code_part, data_head


def make(version: int) -> Built:
    """Çözücüyü her çağrıda yeniden derler (önbelleksiz)."""
    if version == 1:
        return Built(SOURCE, EXPORTS_V1)
    if version == 2:
        return Built(SOURCE + EXTRA, EXPORTS_V2)
    return Built(SOURCE + EXTRA + EXTRA3, EXPORTS_V3, mem64=True)


_sections_cache = {}


def built(version: int = 2) -> Built:
    if version not in _sections_cache:
        _sections_cache[version] = make(version)
    return _sections_cache[version]


def module_header(blob_len: int, version: int = 2) -> bytes:
    """Veri baytları hariç tüm modül (derlenmiş kod + bellek + veri bölümü başlığı)."""
    a, b = built(version).parts(blob_len)
    return a + b


def max_blob_len(version: int = 2) -> int:
    """v1/v2: WASM 32-bit bellek tavanı (65535 sayfa - sabit bölge). v3: AES-GCM'in kendi tavanı (2^36 - 32 bayt)."""
    if version >= 3:
        return (1 << 36) - 4096
    return (65535 - BLOB // PAGE) * PAGE


built(1)
built(2)
built(3)
