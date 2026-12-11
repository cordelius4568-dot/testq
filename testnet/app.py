"""Sayısal Dosya Şifreleme - sertleştirilmiş sürüm.

Biçim (v4): WASM ikili modülü. Şifreli veri (salt + nonce + AES-GCM çıktısı) modülün bellek veri bölümüne
gömülür; modül, scrypt + AES-256-GCM çözücüsünü kendi içinde taşır ve her şifrelemede sunucuda anında derlenir.
Çözme ayrı bir WAMR sürecinde, aşamalı ve canlı günlükle yapılır. Eski v1/v2/v3 TXT biçimleri yalnızca çözülür.

İşlemler (şifreleme/çözme) arka plan işi olarak çalışır; tarayıcı /job/<id> ile canlı günlüğü yoklar.
Boyut sınırı yoktur. Modül 32-bit (v2, ≤ ~3,87 GiB) veya 64-bit (v3, Wasm 3.0 memory64, ≤ AES-GCM tavanı ~64 GiB)
bellekle üretilir; asıl sınır sunucunun RAM'idir.
"""
import json
import os
import re
import hashlib
import secrets
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from array import array
from collections import deque
from io import BytesIO
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from flask import Flask, Response, abort, jsonify, render_template, request
from flask import Request as FlaskRequest

import wasm_decryptor as wd

assert array("i").itemsize == 4, "32-bit int bekleniyor"

# ------------------------------------------------------------------ sabitler
MAX_BLOB_V2 = wd.max_blob_len(2)             # wasm32 belleği (~3,87 GiB)
MAX_BLOB_V3 = wd.max_blob_len(3)             # memory64: AES-GCM'in kendi tavanı (2^36 - 32 bayt); yükleme sınırı yok
MAX_HEAD = 8 * 1024                          # eski biçim başlığı en fazla 8 KB
MAX_META = 4096
PAD_BLOCK = 64 * 1024
CHUNK = 4 * 1024 * 1024                      # şifreleme/aktarım adımı (ilerleme günlüğü de bu adımla akar)
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
SECTION_NAMES = {1: "tür", 3: "işlev", 5: "bellek", 7: "dışa aktarım", 10: "kod", 11: "veri"}

MAGIC = "NUMERIC-FILE-ENCRYPTION"
INNER_MAGIC = b"NFE2"
AAD_V3 = b"NFE3"

KDF_N, KDF_R, KDF_P = 2 ** 17, 8, 1          # ~128 MiB RAM
LEGACY_KDF_N = 2 ** 14

# Hız sınırları (IP başına)
RATE_WINDOW, RATE_MAX = 60, 12               # dakikada 12 istek
FAIL_MAX, FAIL_WINDOW, FAIL_LOCK = 5, 600, 600  # 10 dk'da 5 hatalı çözme -> 10 dk kilit
HEAVY_SLOTS = 2                              # aynı anda en fazla 2 ağır işlem (fazlası sırada bekler)
MAX_JOBS_PER_IP = 4                          # IP başına açık (bekleyen/çalışan/indirilmemiş) iş
RESULT_TTL = 300                             # bitmiş işin sonucu bellekte en çok 5 dk tutulur

DANGEROUS_MIME = {
    "text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript",
    "application/javascript", "application/x-javascript", "text/xml", "application/xml",
}
MIME_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+\-]{1,127}/[A-Za-z0-9!#$&^_.+\-]{1,127}$")
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
NUM_CHUNK_RE = re.compile(rb"-?[0-9]{1,10}(?:,-?[0-9]{1,10})*")
JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,32}$")

GENERIC_DECRYPT_ERROR = "Çözme başarısız. Dosya bozuk, biçimi desteklenmiyor veya şifre yanlış."


# ------------------------------------------------------------------ uygulama
class MemoryRequest(FlaskRequest):
    """Yüklenen dosyalar asla geçici dosya olarak diske yazılmaz."""

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        return BytesIO()


app = Flask(__name__)
app.request_class = MemoryRequest
app.debug = False
app.config.update(
    MAX_CONTENT_LENGTH=None,                 # yükleme boyutu sınırı yok
    MAX_FORM_MEMORY_SIZE=2 * 1024 * 1024,    # parola + alanlar
    MAX_FORM_PARTS=10,
    TRUSTED_HOSTS=["127.0.0.1", "localhost", "[::1]"]
    + [h.strip() for h in os.environ.get("ALLOWED_HOSTS", "").split(",") if h.strip()],
    JSON_SORT_KEYS=False,
)


class UserError(Exception):
    pass


# ------------------------------------------------------------------ hız sınırı
_lock = threading.Lock()
_hits: dict[str, deque] = {}
_fails: dict[str, deque] = {}
_locked: dict[str, float] = {}
_heavy = threading.BoundedSemaphore(HEAVY_SLOTS)


def _gc(now: float):
    if len(_hits) > 10_000:
        for d in (_hits, _fails):
            for k in [k for k, v in d.items() if not v or now - v[-1] > 3600]:
                d.pop(k, None)
        for k in [k for k, v in _locked.items() if v < now]:
            _locked.pop(k, None)


def rate_check(ip: str) -> int:
    """0 = serbest, aksi halde beklenecek saniye."""
    now = time.monotonic()
    with _lock:
        _gc(now)
        if _locked.get(ip, 0) > now:
            return int(_locked[ip] - now) + 1
        q = _hits.setdefault(ip, deque())
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_MAX:
            return int(RATE_WINDOW - (now - q[0])) + 1
        q.append(now)
    return 0


def record_fail(ip: str):
    now = time.monotonic()
    with _lock:
        q = _fails.setdefault(ip, deque())
        while q and now - q[0] > FAIL_WINDOW:
            q.popleft()
        q.append(now)
        if len(q) >= FAIL_MAX:
            _locked[ip] = now + FAIL_LOCK
            q.clear()


def record_success(ip: str):
    with _lock:
        _fails.pop(ip, None)


# ------------------------------------------------------------------ istek koruması
def _same_origin_fetch_meta():
    site = request.headers.get("Sec-Fetch-Site")
    if site is not None and site not in ("same-origin", "none"):
        abort(403)


@app.before_request
def guard():
    if request.method == "GET" and request.path.startswith("/job/"):
        _same_origin_fetch_meta()
        if not request.path.endswith("/download") and request.headers.get("X-Requested-With") != "fetch":
            abort(403)
        return None
    if request.method != "POST":
        return None
    if request.path not in ("/encrypt", "/decrypt"):
        return None
    # CSRF / çapraz site: tarayıcı üstbilgileri + özel başlık
    _same_origin_fetch_meta()
    origin = request.headers.get("Origin")
    if origin is not None and origin.rstrip("/") != request.host_url.rstrip("/"):
        abort(403)
    if request.headers.get("X-Requested-With") != "fetch":
        abort(403)
    if not (request.mimetype or "").startswith("multipart/form-data"):
        abort(400)
    wait = rate_check(request.remote_addr or "?")
    if wait:
        resp = jsonify(error=f"Çok fazla deneme. {wait} saniye sonra tekrar deneyin.")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(wait)
        return resp
    return None


@app.after_request
def security_headers(resp):
    h = resp.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=(), payment=(), usb=(), interest-cohort=()"
    h["X-Permitted-Cross-Domain-Policies"] = "none"
    h["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
    )
    if request.is_secure:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/static/"):
        h["Cache-Control"] = "public, max-age=3600"
    else:
        h["Cache-Control"] = "no-store"
        h["Pragma"] = "no-cache"
    return resp


def _err(status, msg):
    resp = jsonify(error=msg)
    resp.status_code = status
    return resp


@app.errorhandler(400)
def e400(_e):
    return _err(400, "Geçersiz istek.")


@app.errorhandler(403)
def e403(_e):
    return _err(403, "Erişim reddedildi.")


@app.errorhandler(404)
def e404(_e):
    return _err(404, "Bulunamadı.")


@app.errorhandler(405)
def e405(_e):
    return _err(405, "Yöntem desteklenmiyor.")


@app.errorhandler(413)
def e413(_e):
    return _err(413, "Dosya çok büyük.")


@app.errorhandler(500)
def e500(_e):
    return _err(500, "Beklenmeyen bir hata oluştu.")


# ------------------------------------------------------------------ yardımcılar
def derive_key(password: str, salt: bytes, n: int = KDF_N) -> bytes:
    # Uzunluk sınırı yok; yalnızca boş parola reddedilir.
    if not password:
        raise UserError("Şifre boş olamaz.")
    return Scrypt(salt=salt, length=32, n=n, r=KDF_R, p=KDF_P).derive(password.encode("utf-8"))


# ------------------------------------------------------------------ biçim yardımcıları
def fnum(x: float, d: int = 1) -> str:
    return f"{x:.{d}f}".replace(".", ",")


def fmt_size(n: float) -> str:
    units = ("bayt", "KiB", "MiB", "GiB")
    x, i = float(n), 0
    while x >= 1024 and i < 3:
        x /= 1024
        i += 1
    return f"{int(x)} bayt" if i == 0 else f"{fnum(x, 2)} {units[i]}".replace(".", ",")


# ------------------------------------------------------------------ işler (canlı günlük)
class Job:
    """Arka plan işi: canlı günlük + sonuç. Parola ve anahtar hiçbir zaman burada tutulmaz."""

    def __init__(self, kind: str, ip: str):
        self.id = secrets.token_urlsafe(16)
        self.kind, self.ip = kind, ip
        self.t0 = time.monotonic()
        self.state = "queued"          # queued | running | done | error | released
        self.logs: list[dict] = []
        self.seq = 0
        self.error = None
        self.result = None             # bytes benzeri (memoryview/bytearray/bytes)
        self.name = self.mime = None
        self.size = 0
        self.finished = None
        self.lock = threading.Lock()

    def log(self, msg: str, lvl: str = "info", key: str | None = None):
        with self.lock:
            self.seq += 1
            self.logs.append({"s": self.seq, "t": int((time.monotonic() - self.t0) * 1000), "l": lvl, "m": msg, "k": key})

    def entries_after(self, after: int) -> list:
        with self.lock:
            out = []
            for e in reversed(self.logs):
                if e["s"] <= after:
                    break
                out.append(e)
            out.reverse()
            return out

    def set_state(self, state: str):
        with self.lock:
            self.state = state

    def finish(self, result, name: str, mime: str):
        with self.lock:
            self.result, self.name, self.mime, self.size = result, name, mime, len(result)
            self.state, self.finished = "done", time.monotonic()

    def fail(self, msg: str):
        self.log(msg, "err")
        with self.lock:
            self.error, self.state, self.finished = msg, "error", time.monotonic()
            self.result = None

    def release(self, msg: str):
        self.log(msg, "dim")
        with self.lock:
            self.result, self.state, self.finished = None, "released", time.monotonic()


_jobs: dict[str, Job] = {}
_jobs_lock = threading.Lock()


def sweep_jobs():
    now = time.monotonic()
    with _jobs_lock:
        for jid in [k for k, j in _jobs.items() if j.finished is not None and now - j.finished > RESULT_TTL]:
            _jobs.pop(jid).result = None


def new_job(kind: str, ip: str) -> Job:
    sweep_jobs()
    with _jobs_lock:
        active = sum(1 for j in _jobs.values() if j.ip == ip and j.state in ("queued", "running", "done"))
        if active >= MAX_JOBS_PER_IP:
            raise UserError("Çok fazla açık işleminiz var. Birinin bitmesini veya indirilmesini bekleyin.")
        job = Job(kind, ip)
        _jobs[job.id] = job
        return job


def get_job(jid: str) -> Job | None:
    if not JOB_ID_RE.match(jid):
        return None
    with _jobs_lock:
        return _jobs.get(jid)


class Prog:
    """Throttle'lı ilerleme satırı (aynı anahtarlı satır istemcide yerinde güncellenir)."""

    def __init__(self, job: Job, key: str, label: str):
        self.job, self.key, self.label = job, key, label
        self.t0 = time.perf_counter()
        self.last_t, self.last_pct = 0.0, -1

    def tick(self, done: int, total: int):
        now = time.perf_counter()
        pct = 100 if total == 0 else min(100, int(done * 100 / total))
        if pct < 100 and (pct == self.last_pct or now - self.last_t < 0.2):
            return
        self.last_t, self.last_pct = now, pct
        rate = done / max(now - self.t0, 1e-6) / (1024 * 1024)
        fill = pct // 5
        bar = "█" * fill + "░" * (20 - fill)
        self.job.log(f"{self.label} {bar} {pct:3d}%  {fmt_size(done)} / {fmt_size(total)}  {fnum(rate, 1)} MiB/sn",
                     "ok" if pct == 100 else "prog", self.key)


# ------------------------------------------------------------------ WASM derleyici / WAMR
class WasmInfo(NamedTuple):
    version: int
    blob_len: int
    blob_off: int
    sections: list


def _read_uleb(buf, pos: int):
    result = shift = 0
    for _ in range(9):                       # 63 bit: 64-bit (memory64) modüllerde uzunluklar 32 bitten büyük olabilir
        if pos >= len(buf):
            raise UserError("bad wasm")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
    raise UserError("bad wasm")


def parse_wasm(raw) -> WasmInfo:
    """Yalnızca bizim derlediğimiz kanonik modülü (v1, v2 veya v3-memory64) kabul eder.

    Başlık (kod dahil) birebir yeniden üretilip karşılaştırılır; böylece WAMR'da yalnızca bizim derlediğimiz kod
    çalışır, yüklenen dosyadan gelen tek şey veri baytlarıdır.
    """
    if bytes(raw[:8]) != WASM_MAGIC:
        raise UserError("bad wasm")
    pos, secs = 8, []
    for _ in range(8):
        if pos >= len(raw):
            break
        sec_id = raw[pos]
        size, p = _read_uleb(raw, pos + 1)
        secs.append((sec_id, size))
        if sec_id == 11:
            prefix = bytes(raw[p:p + 3])
            if p + size != len(raw) or prefix not in (b"\x01\x00\x41", b"\x01\x00\x42"):
                raise UserError("bad wasm")
            _, q = _read_uleb(raw, p + 3)                # veri ofseti (sabit; başlık karşılaştırmasında doğrulanır)
            q += 1                                        # 0x0b (end)
            blob_len, q = _read_uleb(raw, q)
            if q + blob_len != len(raw) or not 44 <= blob_len <= MAX_BLOB_V3:
                raise UserError("bad wasm")
            head = bytes(raw[:q])
            for ver in ((3,) if prefix == b"\x01\x00\x42" else (2, 1)):   # 0x42 = i64.const (memory64)
                if ver < 3 and blob_len > MAX_BLOB_V2:
                    continue
                if head == wd.module_header(blob_len, ver):
                    return WasmInfo(ver, blob_len, q, secs)
            raise UserError("bad wasm")                  # kanonik biçim değil
        pos = p + size
    raise UserError("bad wasm")


class EngineError(Exception):
    """WAMR çözme motoru kullanılamıyor."""


HOST_DIR = Path(__file__).resolve().parent / "wasm_host"
# wasm32 modülleri hızlı yorumlayıcıda, memory64 (v3) modülleri klasik yorumlayıcıda çalışır
# (WAMR belgelerine göre memory64 yalnızca klasik yorumlayıcı ve AOT'de destekli).
HOSTS = {"fast": HOST_DIR / "wamr_host", "mem64": HOST_DIR / "wamr_host64"}
_build_lock = threading.Lock()
_host_ok: dict[str, bool] = {}


def _host_runs(kind: str) -> bool:
    """Host çalışıyor mu? Boş girdiyi 2 koduyla reddetmesi çalıştığını gösterir."""
    try:
        proc = subprocess.run([str(HOSTS[kind])], input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=20, env={}, close_fds=True)
        return proc.returncode == 2
    except (OSError, subprocess.SubprocessError) as exc:
        app.logger.error("%s çalıştırılamadı: %s", HOSTS[kind].name, exc)
        return False


def ensure_host(kind: str = "fast", log=None):
    """Host'u doğrular; çalışmıyorsa izin verir, hâlâ olmazsa cc ile (cmake'siz) yeniden derler."""
    if _host_ok.get(kind):
        return
    path = HOSTS[kind]
    with _build_lock:
        if _host_ok.get(kind):
            return
        if path.exists():
            if _host_runs(kind):
                _host_ok[kind] = True
                return
            try:
                path.chmod(0o755)
            except OSError:
                pass
            if _host_runs(kind):
                _host_ok[kind] = True
                return
            app.logger.error("%s bu makinede çalışmıyor, kaynaktan yeniden derleniyor", path.name)
            try:
                path.unlink()
            except OSError:
                pass
        if log:
            log(f"{path.name} bu makinede yok/çalışmıyor; kaynaktan derleniyor (cc)…", "warn")
        try:
            proc = subprocess.run(["sh", str(HOST_DIR / "build.sh"), kind], capture_output=True, timeout=900)
        except (OSError, subprocess.SubprocessError) as exc:
            app.logger.error("%s derlenemedi: %s", path.name, exc)
            raise EngineError(f"{path.name} derlenemedi")
        if proc.returncode != 0:
            app.logger.error("%s derlenemedi (cc kurulu mu?): %s", path.name,
                             proc.stderr.decode("utf-8", "replace")[-600:])
            raise EngineError(f"{path.name} derlenemedi")
        if not _host_runs(kind):
            raise EngineError(f"{path.name} çalışmıyor")
        _host_ok[kind] = True


def _host_event(job: Job, line: str, st: dict, blob_len: int):
    """wamr_host'un stderr olaylarını Türkçe canlı günlüğe çevirir."""
    parts = line.split()
    if not parts:
        return
    ev, args = parts[0], parts[1:]
    try:
        if ev == "V":
            job.log(f"WAMR {'.'.join(args[:3])} başlatıldı ({args[3] if len(args) > 3 else '?'} yorumlayıcı, ayrı süreç, "
                    "WASI/ağ/dosya yok)", "ok")
        elif ev == "LOADED":
            job.log(f"Modül yüklendi, WASM doğrulayıcısından geçti ({fmt_size(int(args[0]))} kod)", "ok")
        elif ev == "INST":
            pages = wd.built(st["ver"]).pages(blob_len)
            job.log(f"Örnek oluşturuldu: {'64' if st['ver'] == 3 else '32'}-bit doğrusal bellek {pages} sayfa ({fmt_size(pages * 65536)}), "
                    f"şifreli veri ofseti 0x{int(args[0]):x}", "ok")
            st["prog"] = Prog(job, "recv", "Şifreli veri modül belleğine aktarılıyor")
        elif ev == "RECV":
            st["prog"].tick(int(args[0]), int(args[1]))
        elif ev == "KDF_START":
            st["t"] = time.perf_counter()
            job.log("scrypt (N=2^17, r=8, p=1) WASM içinde çalışıyor — 128 MiB modül belleği kullanılıyor…")
        elif ev == "KDF_DONE":
            job.log(f"Anahtar türetildi ({fnum(time.perf_counter() - st['t'], 1)} sn); AES-256 anahtar çizelgesi ve "
                    "GHASH tablosu hazır", "ok")
            st["prog"] = Prog(job, "ghash", "GCM etiketi doğrulanıyor (GHASH)")
        elif ev == "GHASH":
            st["prog"].tick(int(args[0]), int(args[1]))
        elif ev == "VERIFY":
            if args[0] == "ok":
                job.log("GCM etiketi eşleşti — veri bütünlüğü ve parola doğrulandı", "ok")
                st["prog"] = Prog(job, "ctr", "AES-256-CTR ile çözülüyor")
            else:
                job.log("GCM etiketi eşleşmedi; düz veri üretilmedi, anahtar belleği silindi", "err")
        elif ev == "CTR":
            st["prog"].tick(int(args[0]), int(args[1]))
        elif ev == "DONE":
            job.log("Anahtar malzemesi modül belleğinden silindi (wipe); düz veri çıkış borusuna yazıldı", "ok")
        elif ev == "ERR":
            job.log("WAMR: " + " ".join(args), "err")
    except (IndexError, ValueError, KeyError):
        pass


def wamr_decrypt(job: Job, box: dict, password: str) -> bytearray:
    """Yüklenen .wasm'ı ayrı bir WAMR sürecinde, aşamalı ve canlı günlükle çözer -> iç veri (_unwrap girdisi).

    Çözme işlemi modülün kendi doğrusal belleğinde yapılır (scrypt çalışma alanı dahil); şifreli veri doğrudan
    modül belleğine akar. Süreç bitince tüm bellek işletim sistemine döner, Python sürecinde sızıntı/artık kalmaz.
    """
    buf = box.pop("buf")
    t0 = time.perf_counter()
    info = parse_wasm(buf)
    names = ", ".join(f"{SECTION_NAMES.get(i, i)} ({fmt_size(sz)})" if i in (10, 11) else SECTION_NAMES.get(i, str(i))
                      for i, sz in info.sections)
    job.log(f"WASM modülü ayrıştırıldı: {len(info.sections)} bölüm — {names}")
    job.log(f"Kanonik doğrulama: başlık ve kod, derlenmiş çözücü sürüm {info.version} "
            f"({'memory64, 64-bit bellek' if info.version == 3 else 'wasm32'}) ile birebir eşleşti ✓ "
            f"(yalnızca bizim derlediğimiz kod çalışır)", "ok")
    if info.version == 1:
        job.log("Eski sürüm (v1) modül: veri bölümü çıkarılıp güncel çözücüyle çalıştırılacak (aynı algoritma)", "dim")
    job.log(f"Şifreli veri: {fmt_size(info.blob_len)} (salt 16 + nonce 12 + şifreli {fmt_size(info.blob_len - 44)} + etiket 16)")

    pw = password.encode("utf-8")
    if len(pw) > 64:                         # HMAC anahtarı >64 bayt ise zaten SHA-256 özeti kullanılır
        pw = hashlib.sha256(pw).digest()
        job.log("Parola 64 bayttan uzun: HMAC kuralı gereği SHA-256 özeti modüle verilecek (sonuç aynı)", "dim")
    wide = info.version == 3
    kind = "mem64" if wide else "fast"
    if wide:
        job.log("64-bit (Wasm 3.0 memory64) modül: WAMR'da memory64 yalnızca klasik yorumlayıcıda desteklenir; "
                "klasik yorumlayıcılı host kullanılacak (hızlı yorumlayıcıdan ≈ 2-3 kat yavaş)", "dim")
    ensure_host(kind, job.log)

    code_part = wd.built(3 if wide else 2).parts(info.blob_len)[0]   # v1 dosyalar da güncel v2 çözücüyle çalışır
    job.log(f"Modül WAMR'a hazırlanıyor ({fmt_size(len(code_part))} kod; veri bölümü stdin'den doğrudan belleğe akacak)")
    timeout = 600 + (info.blob_len / (1024 * 1024)) * (2.0 if wide else 1.0)
    try:
        proc = subprocess.Popen([str(HOSTS[kind])], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env={}, close_fds=True)
    except OSError as exc:
        app.logger.error("%s çalıştırılamadı: %s", HOSTS[kind].name, exc)
        raise EngineError("host çalıştırılamadı")
    st: dict = {"ver": 3 if wide else 2}

    def drain():
        for raw_line in proc.stderr:
            _host_event(job, raw_line.decode("utf-8", "replace").strip(), st, info.blob_len)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    killer = threading.Timer(timeout, proc.kill)
    killer.start()
    try:
        try:
            proc.stdin.write(struct.pack(">IIQI", len(pw), len(code_part), info.blob_len, 1 if wide else 0) + pw + code_part)
            mv = memoryview(buf)[info.blob_off:info.blob_off + info.blob_len]
            for i in range(0, info.blob_len, CHUNK):
                proc.stdin.write(mv[i:i + CHUNK])
            proc.stdin.close()
        except (BrokenPipeError, ValueError):
            pass                                          # host erken çıktı; durum aşağıda okunur
        finally:
            mv = None
            buf = None                                    # yüklenen verinin bellekteki kopyası bırakılır
        status = proc.stdout.read(1)
        if status != b"\x00":
            proc.wait()
            raise UserError("bad decrypt")
        (n,) = struct.unpack(">Q", proc.stdout.read(8))
        plain = bytearray(n)
        view, got = memoryview(plain), 0
        prog = Prog(job, "plain", "Düz veri WAMR belleğinden alınıyor")
        while got < n:
            r = proc.stdout.readinto(view[got:got + CHUNK])
            if not r:
                raise UserError("bad decrypt")
            got += r
            prog.tick(got, n)
        proc.wait()
        if proc.returncode != 0:
            raise UserError("bad decrypt")
        job.log(f"WAMR süreci sonlandı; tüm modül belleği işletim sistemine döndü ({fnum(time.perf_counter() - t0, 1)} sn toplam)", "ok")
        return plain
    finally:
        killer.cancel()
        if proc.poll() is None:
            proc.kill()
        reader.join(timeout=5)


def bytes_to_text(data: bytes) -> bytes:
    """Baytları büyük-endian işaretli 32-bit sayı listesine (metin) çevirir; parça parça, düşük bellek."""
    if len(data) % 4:
        raise ValueError("4 baytın katı olmalı")
    arr = array("i")
    arr.frombytes(data)
    if sys.byteorder == "little":
        arr.byteswap()
    out = BytesIO()
    step = 500_000
    for i in range(0, len(arr), step):
        if i:
            out.write(b",")
        out.write(",".join(map(str, arr[i:i + step])).encode("ascii"))
    return out.getvalue()


def text_to_bytes(body: bytes) -> bytes:
    """Sayı listesi metnini sıkı biçimde doğrulayarak baytlara çevirir."""
    arr = array("i")
    pos, n = 0, len(body)
    if n == 0:
        raise UserError("bad data")
    while pos < n:
        end = min(pos + 4_000_000, n)
        if end < n:
            end = body.find(b",", end)
            if end == -1:
                end = n
        chunk = body[pos:end]
        if not NUM_CHUNK_RE.fullmatch(chunk):
            raise UserError("bad data")
        try:
            arr.extend(int(x) for x in chunk.split(b","))
        except OverflowError:
            raise UserError("bad data")
        pos = end + 1
    if sys.byteorder == "little":
        arr.byteswap()
    return arr.tobytes()


def safe_filename(name) -> str:
    name = Path(str(name or "dosya.bin").replace("\\", "/")).name
    name = "".join(ch for ch in name if ch.isprintable())
    name = re.sub(r"[^A-Za-z0-9._() \-\u00C0-\u024F]", "_", name).strip(" .")
    if name.upper().split(".")[0] in RESERVED:
        name = "_" + name
    return name[:200] or "dosya.bin"


def parse_document(raw: bytes):
    """-> (başlık dict, sayı baytları). Hiçbir şey eval/regex-DOTALL ile işlenmez."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    raw = raw.strip()
    m = re.match(rb"const\s+map\s*=\s*", raw[:64])
    if not m or not raw.endswith(b"]};"):
        raise UserError("bad format")
    idx = raw.find(b'"data":[', m.end())
    if idx == -1 or idx - m.end() > MAX_HEAD:
        raise UserError("bad format")
    head = json.loads(raw[m.end():idx] + b'"data":[]}')
    if not isinstance(head, dict):
        raise UserError("bad format")
    body = raw[idx + len(b'"data":['):-3]
    return head, text_to_bytes(body)


def header_aad_v2(h: dict) -> bytes:
    keys = ("format", "version", "algorithm", "kdf", "kdf_n", "kdf_r", "kdf_p", "salt", "nonce")
    return json.dumps({k: h[k] for k in keys}, sort_keys=True, separators=(",", ":")).encode()


class heavy:
    """Aynı anda çalışan ağır (bellek tüketen) işlem sayısını sınırlar; doluysa iş sırada bekler."""

    def __init__(self, job: Job):
        self.job = job

    def __enter__(self):
        if not _heavy.acquire(blocking=False):
            self.job.log(f"Sırada bekleniyor: {HEAVY_SLOTS} ağır işlem zaten çalışıyor…", "warn")
            _heavy.acquire()
        self.job.set_state("running")

    def __exit__(self, *a):
        _heavy.release()


def file_buffer(f):
    """Yüklenen dosyanın bellekteki baytları (mümkünse kopyasız)."""
    try:
        return f.stream.getbuffer()
    except Exception:
        return memoryview(f.read())


def start_job(job: Job, target, *args):
    def run():
        try:
            target(job, *args)
        except Exception as exc:                       # son çare: işi hatayla kapat
            app.logger.error("İş beklenmedik şekilde bitti: %s", type(exc).__name__)
            job.fail("Beklenmeyen bir hata oluştu.")

    threading.Thread(target=run, daemon=True).start()


# ------------------------------------------------------------------ şifreleme işi
def encrypt_worker(job: Job, box: dict, filename: str, mimetype: str, password: str, memory: str = "auto"):
    try:
        buf = box.pop("buf")
        size = len(buf)
        t_all = time.perf_counter()
        name = safe_filename(filename)
        job.log(f"Yükleme alındı: {name} — {fmt_size(size)}")
        with heavy(job):
            meta = json.dumps({
                "filename": name,
                "mime_type": mimetype or "application/octet-stream",
                "original_size": size,
            }, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(meta) > MAX_META:
                raise UserError("Dosya adı çok uzun.")
            head = INNER_MAGIC + struct.pack(">I", len(meta)) + meta
            pad = -(len(head) + size) % PAD_BLOCK
            inner_len = len(head) + size + pad
            blob_len = 16 + 12 + inner_len + 16
            if blob_len > MAX_BLOB_V3:
                raise UserError("Dosya, AES-GCM'in tek mesaj tavanını aşıyor (en çok ≈ "
                                f"{fmt_size(MAX_BLOB_V3 - 44 - PAD_BLOCK)}).")
            # bellek modeli: otomatik = wasm32 sığıyorsa 32-bit (hızlı yorumlayıcı), sığmıyorsa 64-bit (memory64)
            ver = 3 if (memory == "64" or blob_len > MAX_BLOB_V2) else 2
            why = ("seçiminiz" if memory == "64" else f"veri 32-bit tavanı ({fmt_size(MAX_BLOB_V2)}) aşıyor") if ver == 3 \
                else f"veri 32-bit tavana sığıyor ({fmt_size(MAX_BLOB_V2)}); en hızlı çözme yolu"
            job.log(f"Bellek modeli: {'64-bit (Wasm 3.0 memory64, i64 adresleme)' if ver == 3 else '32-bit (wasm32)'} — {why}",
                    "info")
            job.log(f"Üstveri hazırlandı ({len(meta)} bayt): dosya adı, tür ve boyut şifreli verinin içine gömülecek")
            job.log(f"Doldurma: {pad} bayt (64 KiB katı) → iç veri {fmt_size(inner_len)}")

            # -- derleme
            job.log("Çözücü modül derleniyor (scrypt + AES-256-GCM, Python alt kümesi → WebAssembly)…")
            fresh = wd.make(ver)
            big = sorted(fresh.func_sizes.items(), key=lambda kv: -kv[1])[:3]
            job.log(f"  {fresh.n_funcs} işlev, {fresh.source_lines} satır kaynak → {fmt_size(sum(fresh.func_sizes.values()))} "
                    f"kod ({fnum(fresh.seconds * 1000, 0)} ms); en büyükler: " + ", ".join(f"{n} {s} B" for n, s in big), "ok")
            job.log("  dışa aktarımlar: " + ", ".join(fresh.export_names))
            pages = fresh.pages(blob_len)
            job.log(f"  bellek bölümü: {pages} sayfa ({fmt_size(pages * 65536)}) = 128 MiB scrypt alanı + "
                    f"{fmt_size(blob_len)} veri; {'64-bit indeks (bayrak 0x05)' if ver == 3 else '32-bit indeks'}, büyüme kapalı")
            cached = wd.built(ver)
            same = (fresh.types, fresh.funcs, fresh.exports, fresh.code) == (cached.types, cached.funcs, cached.exports, cached.code)
            job.log("  derleme çıktısı referans derlemeyle birebir aynı (deterministik) ✓" if same
                    else "  uyarı: derleme çıktısı referanstan farklı", "ok" if same else "warn")
            code_part, data_head = fresh.parts(blob_len)
            hdr = code_part + data_head

            # -- anahtar türetme
            job.log("scrypt ile anahtar türetiliyor (N=2^17, r=8, p=1, ~128 MiB)…")
            t = time.perf_counter()
            salt, nonce = os.urandom(16), os.urandom(12)
            key = derive_key(password, salt)
            job.log(f"Anahtar türetildi ({fnum(time.perf_counter() - t, 2)} sn); salt (16) ve nonce (12) rastgele üretildi", "ok")

            # -- şifreleme (akış): çıktı belleği baştan ayrılır, ek kopya yok
            out = bytearray(len(hdr) + blob_len)
            out[:len(hdr)] = hdr
            pos = len(hdr)
            out[pos:pos + 16] = salt
            out[pos + 16:pos + 28] = nonce
            pos += 28
            job.log(f"Çıktı belleği ayrıldı: {fmt_size(len(out))} (modül kodu {fmt_size(len(hdr))} + veri)")
            enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
            enc.authenticate_additional_data(AAD_V3)
            key = None
            prog = Prog(job, "enc", "AES-256-GCM şifreleniyor")

            def feed(piece):
                nonlocal pos
                ct = enc.update(piece)
                out[pos:pos + len(ct)] = ct
                pos += len(ct)

            feed(head)
            for i in range(0, size, CHUNK):
                feed(buf[i:i + CHUNK])
                prog.tick(min(i + CHUNK, size), size)
            if size == 0:
                prog.tick(0, 0)
            if pad:
                feed(bytes(pad))
            enc.finalize()
            out[pos:pos + 16] = enc.tag
            pos += 16
            if pos != len(out):
                raise RuntimeError("çıktı uzunluğu uyuşmuyor")
            buf = None
            job.log("GCM etiketi (16 bayt) hesaplandı ve veri bölümünün sonuna eklendi", "ok")

            # -- doğrulama
            info = parse_wasm(out)
            job.log(f"Modül yapısı doğrulandı: sürüm {info.version}, veri ofseti 0x{wd.BLOB:x}, {fmt_size(len(out))}", "ok")

        out_name = f"sifreli_{secrets.token_hex(4)}.encrypted.wasm"
        job.log(f"Hazır: {out_name} ({fmt_size(len(out))}) — toplam {fnum(time.perf_counter() - t_all, 1)} sn. İndirme başlıyor.", "ok")
        job.finish(memoryview(out), out_name, "application/wasm")
    except UserError as exc:
        job.fail(str(exc))
    except Exception as exc:
        app.logger.error("Encryption failed: %s", type(exc).__name__)
        job.fail("Şifreleme sırasında beklenmeyen bir hata oluştu.")


# ------------------------------------------------------------------ çözme işi
def decrypt_worker(job: Job, box: dict, password: str, ip: str):
    try:
        size = len(box["buf"])
        t_all = time.perf_counter()
        job.log(f"Yükleme alındı: {fmt_size(size)}")
        with heavy(job):
            head_bytes = bytes(box["buf"][:4])
            if head_bytes == WASM_MAGIC[:4]:
                job.log("Biçim: WebAssembly modülü (\\0asm, sürüm 1)")
                inner = wamr_decrypt(job, box, password)             # v4: çözme WAMR içinde
                original, fname, mime = _unwrap(inner)
            else:                                                    # eski TXT biçimleri
                raw = bytes(box.pop("buf"))
                job.log("Biçim: eski sayısal TXT (v1/v2/v3) — Python içinde çözülecek", "warn")
                original, fname, mime = _legacy_decrypt(job, raw, password)
                raw = None
        fname = safe_filename(fname)
        if not isinstance(mime, str) or not MIME_RE.match(mime) or mime.lower() in DANGEROUS_MIME:
            mime = "application/octet-stream"
        job.log(f"İç başlık: dosya adı {fname}, tür {mime}, boyut {fmt_size(len(original))}", "ok")
        record_success(ip)
        job.log(f"Hazır: {fname} ({fmt_size(len(original))}) — toplam {fnum(time.perf_counter() - t_all, 1)} sn. İndirme başlıyor.", "ok")
        job.finish(original, fname, mime)
    except EngineError:
        app.logger.error("WAMR host kullanılamıyor")
        job.fail("Çözme motoru (WAMR) kullanılamıyor. Ayrıntı için sunucu günlüğüne bakın.")
    except (UserError, InvalidTag, ValueError, KeyError, TypeError, struct.error, UnicodeError, RecursionError, MemoryError):
        record_fail(ip)
        job.fail(GENERIC_DECRYPT_ERROR)
    except Exception as exc:
        app.logger.error("Decryption failed: %s", type(exc).__name__)
        job.fail(GENERIC_DECRYPT_ERROR)


def _legacy_decrypt(job: Job, raw: bytes, password: str):
    head, packed = parse_document(raw)
    if set(head) == {"data"}:                                        # v3
        job.log("Eski v3 TXT: scrypt + AES-256-GCM çözülüyor (Python)…")
        if len(packed) < 28 + 16:
            raise UserError("bad format")
        salt, nonce, enc = packed[:16], packed[16:28], packed[28:]
        inner = AESGCM(derive_key(password, salt)).decrypt(nonce, enc, AAD_V3)
        return _unwrap(inner)
    if head.get("format") == MAGIC and head.get("version") == 2:     # v2
        job.log("Eski v2 TXT: scrypt + AES-256-GCM çözülüyor (Python)…")
        if (head.get("algorithm"), head.get("kdf")) != ("AES-256-GCM", "scrypt"):
            raise UserError("bad format")
        if (head.get("kdf_n"), head.get("kdf_r"), head.get("kdf_p")) != (KDF_N, KDF_R, KDF_P):
            raise UserError("bad kdf")
        salt, nonce = bytes.fromhex(head["salt"]), bytes.fromhex(head["nonce"])
        if len(salt) != 16 or len(nonce) != 12:
            raise UserError("bad header")
        inner = AESGCM(derive_key(password, salt)).decrypt(nonce, packed, header_aad_v2(head))
        return _unwrap(inner)
    if head.get("format") == MAGIC and head.get("version") == 1:     # v1
        job.log("Eski v1 TXT: scrypt + AES-256-GCM çözülüyor (Python)…")
        if (head.get("algorithm"), head.get("kdf")) != ("AES-256-GCM", "scrypt"):
            raise UserError("bad format")
        salt, nonce = bytes.fromhex(head["salt"]), bytes.fromhex(head["nonce"])
        enc_size = head["encrypted_size"]
        if len(salt) != 16 or len(nonce) != 12 or type(enc_size) is not int or not 0 <= enc_size <= len(packed):
            raise UserError("bad header")
        original = AESGCM(derive_key(password, salt, LEGACY_KDF_N)).decrypt(nonce, packed[:enc_size], None)
        if len(original) != head.get("original_size"):
            raise UserError("bad size")
        return original, head.get("filename"), head.get("mime_type")
    raise UserError("bad version")


def _unwrap(inner):
    if bytes(inner[:4]) != INNER_MAGIC:
        raise UserError("bad inner")
    (meta_len,) = struct.unpack(">I", bytes(inner[4:8]))
    if meta_len > MAX_META or 8 + meta_len > len(inner):
        raise UserError("bad inner")
    meta = json.loads(bytes(inner[8:8 + meta_len]).decode("utf-8"))
    size = meta["original_size"]
    if type(size) is not int or size < 0 or 8 + meta_len + size > len(inner):
        raise UserError("bad inner")
    return memoryview(inner)[8 + meta_len:8 + meta_len + size], meta.get("filename"), meta.get("mime_type")


# ------------------------------------------------------------------ rotalar
@app.get("/")
def index():
    return render_template("index.html")


@app.post("/encrypt")
def encrypt():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    if not uploaded or not uploaded.filename:
        return _err(400, "Lütfen bir dosya seçin.")
    if not password:
        return _err(400, "Şifre boş olamaz.")
    try:
        job = new_job("encrypt", request.remote_addr or "?")
    except UserError as exc:
        return _err(429, str(exc))
    memory = request.form.get("memory", "auto")
    if memory not in ("auto", "64"):
        memory = "auto"
    box = {"buf": file_buffer(uploaded)}
    start_job(job, encrypt_worker, box, uploaded.filename, uploaded.mimetype, password, memory)
    resp = jsonify(id=job.id)
    resp.status_code = 202
    return resp


@app.post("/decrypt")
def decrypt():
    uploaded = request.files.get("file")
    password = request.form.get("password", "")
    if not uploaded or not uploaded.filename:
        return _err(400, "Lütfen şifrelenmiş WASM dosyasını seçin.")
    if not password:
        return _err(400, "Şifre boş olamaz.")
    ip = request.remote_addr or "?"
    try:
        job = new_job("decrypt", ip)
    except UserError as exc:
        return _err(429, str(exc))
    box = {"buf": file_buffer(uploaded)}
    start_job(job, decrypt_worker, box, password, ip)
    resp = jsonify(id=job.id)
    resp.status_code = 202
    return resp


@app.get("/job/<jid>")
def job_status(jid):
    job = get_job(jid)
    if job is None:
        abort(404)
    sweep_jobs()
    after = request.args.get("after", default=0, type=int) or 0
    entries = job.entries_after(after)
    with job.lock:
        data = {"state": job.state, "logs": entries, "next": job.seq, "error": job.error,
                "name": job.name, "size": job.size}
    return jsonify(data)


@app.get("/job/<jid>/download")
def job_download(jid):
    job = get_job(jid)
    if job is None or job.state != "done" or job.result is None:
        abort(404)
    result, name, mime = job.result, job.name, job.mime
    total = len(result)
    step = 1024 * 1024

    def stream():
        for i in range(0, total, step):
            yield bytes(result[i:i + step])
        job.release("İndirme tamamlandı; sonuç sunucu belleğinden silindi")

    resp = Response(stream(), mimetype=mime)
    try:
        name.encode("ascii")
        parts = {"filename": name}
    except UnicodeEncodeError:                       # RFC 5987: ASCII yedek ad + UTF-8 ad
        fallback = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii") or "dosya"
        parts = {"filename": fallback, "filename*": f"UTF-8''{quote(name)}"}
    resp.headers.set("Content-Disposition", "attachment", **parts)
    resp.headers["Content-Length"] = str(total)
    return resp


def main():
    for kind in ("fast", "mem64"):
        try:
            ensure_host(kind)
        except EngineError:
            print(f"UYARI: wasm_host/{HOSTS[kind].name} derlenemedi; "
                  f"{'32-bit' if kind == 'fast' else '64-bit (memory64)'} WASM çözme çalışmayacak (cc gerekir).",
                  file=sys.stderr)
    host, port = "127.0.0.1", int(os.environ.get("PORT", "5000"))
    try:
        from waitress import serve
    except ImportError:  # geliştirme sunucusuna düş
        app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
        return
    huge = 1 << 44                                   # fiilen sınırsız; gövde/yanıt diske taşmasın
    serve(
        app, host=host, port=port, threads=8, ident="-",
        max_request_body_size=huge, inbuf_overflow=huge, outbuf_overflow=huge,
        connection_limit=50, channel_timeout=120, cleanup_interval=10,
        clear_untrusted_proxy_headers=True,
    )


if __name__ == "__main__":
    main()
