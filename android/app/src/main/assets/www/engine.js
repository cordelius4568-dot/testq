/* Sayısal Dosya Şifreleme - istemci motoru.
 *
 * Sunucudaki Python uygulamasıyla aynı WASM modül biçimini üretir ve çalıştırır (v1/v2: wasm32, v3: memory64):
 *   modül = MAGIC + tür + işlev + bellek(blob_len) + dışa aktarım + kod + veri başlığı(blob_len) + şifreli veri
 * Kod bölümü tools/export_wasm_parts.py ile (Python derleyicisinden) üretilen codeparts.json'dan gelir.
 * Çözme, modülü WebView/tarayıcının kendi WebAssembly motorunda (V8) çalıştırır; parola ve düz veri
 * sayfa belleğinde kalır ve işlem bitince serbest bırakılır. Ağ erişimi yoktur.
 */
(function (root) {
  "use strict";

  const MAGIC = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]);
  const PAGE = 65536;
  const CHUNK = 4 * 1024 * 1024;
  const PAD_BLOCK = 64 * 1024;
  const MAX_META = 4096;
  const AAD = new TextEncoder().encode("NFE3");
  const INNER_MAGIC = new Uint8Array([0x4e, 0x46, 0x45, 0x32]);         // "NFE2"
  const SECTION_NAMES = { 1: "tür", 3: "işlev", 5: "bellek", 7: "dışa aktarım", 10: "kod", 11: "veri" };
  const RESERVED = new Set(["CON", "PRN", "AUX", "NUL", ...Array.from({ length: 9 }, (_, i) => "COM" + (i + 1)), ...Array.from({ length: 9 }, (_, i) => "LPT" + (i + 1))]);
  const DANGEROUS_MIME = new Set(["text/html", "application/xhtml+xml", "image/svg+xml", "text/javascript",
    "application/javascript", "application/x-javascript", "text/xml", "application/xml"]);
  const MIME_RE = /^[A-Za-z0-9!#$&^_.+\-]{1,127}\/[A-Za-z0-9!#$&^_.+\-]{1,127}$/;
  const GENERIC = "Çözme başarısız. Dosya bozuk, biçimi desteklenmiyor veya şifre yanlış.";
  const nop = () => {};
  const tick = () => new Promise((r) => setTimeout(r, 0));
  const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

  let PARTS = null;                       // çözülmüş codeparts.json
  let MAX_BLOB_V2 = 0;
  const MAX_BLOB_V3 = Math.pow(2, 36) - 4096;

  // ------------------------------------------------------------ yardımcılar
  function fromB64(s) {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function concat(...arrs) {
    let n = 0;
    for (const a of arrs) n += a.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const a of arrs) { out.set(a, o); o += a.length; }
    return out;
  }
  function uleb(n) {                       // n < 2^53
    const o = [];
    do { let b = n % 128; n = Math.floor(n / 128); if (n > 0) b |= 0x80; o.push(b); } while (n > 0);
    return Uint8Array.from(o);
  }
  function sleb(n) {                       // yalnızca n >= 0 (sabit ofsetler)
    const o = [];
    for (;;) {
      const b = n % 128;
      n = Math.floor(n / 128);
      if (n === 0 && !(b & 0x40)) { o.push(b); return Uint8Array.from(o); }
      o.push(b | 0x80);
    }
  }
  function readUleb(buf, pos) {
    let result = 0, mul = 1;
    for (let i = 0; i < 8; i++) {
      if (pos >= buf.length) throw new Error("bad wasm");
      const b = buf[pos++];
      result += (b & 0x7f) * mul;
      mul *= 128;
      if (!(b & 0x80)) return [result, pos];
    }
    throw new Error("bad wasm");
  }
  function sec(id, payload) { return concat(Uint8Array.of(id), uleb(payload.length), payload); }
  function equalBytes(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
  }
  function fmtSize(n) {
    const units = ["bayt", "KiB", "MiB", "GiB"];
    let x = n, i = 0;
    while (x >= 1024 && i < 3) { x /= 1024; i++; }
    return i === 0 ? Math.floor(x) + " bayt" : x.toFixed(2).replace(".", ",") + " " + units[i];
  }
  const fnum = (x, d = 1) => x.toFixed(d).replace(".", ",");

  function safeFilename(name) {
    let n = String(name || "dosya.bin").replace(/\\/g, "/").split("/").filter(Boolean).pop() || "";
    n = Array.from(n).filter((ch) => !/[\p{C}\p{Zl}\p{Zp}]/u.test(ch) && (ch === " " || !/\p{Zs}/u.test(ch))).join("");
    n = n.replace(/[^A-Za-z0-9._() \-\u00C0-\u024F]/g, "_").replace(/^[ .]+|[ .]+$/g, "");
    if (RESERVED.has(n.toUpperCase().split(".")[0])) n = "_" + n;
    return n.slice(0, 200) || "dosya.bin";
  }
  function safeMime(m) {
    return typeof m === "string" && MIME_RE.test(m) && !DANGEROUS_MIME.has(m.toLowerCase()) ? m : "application/octet-stream";
  }

  function makeProg(log, key, label) {
    const t0 = now();
    let lastT = 0, lastPct = -1;
    return (done, total) => {
      const t = now();
      const pct = total === 0 ? 100 : Math.min(100, Math.floor((done * 100) / total));
      if (pct < 100 && (pct === lastPct || t - lastT < 200)) return;
      lastT = t; lastPct = pct;
      const rate = done / Math.max((t - t0) / 1000, 1e-6) / 1048576;
      const fill = Math.floor(pct / 5);
      log(`${label} ${"█".repeat(fill)}${"░".repeat(20 - fill)} ${String(pct).padStart(3)}%  ${fmtSize(done)} / ${fmtSize(total)}  ${fnum(rate)} MiB/sn`,
        pct === 100 ? "ok" : "prog", key);
    };
  }

  // ------------------------------------------------------------ modül birleştirme
  function init(partsJson) {
    PARTS = { blob: partsJson.blob, page: partsJson.page, key: partsJson.key, pw: partsJson.pw, versions: {} };
    for (const [v, p] of Object.entries(partsJson.versions)) {
      PARTS.versions[v] = {
        types: fromB64(p.types), funcs: fromB64(p.funcs), exports: fromB64(p.exports), code: fromB64(p.code),
        mem64: p.mem64, n_funcs: p.n_funcs, code_bytes: p.code_bytes, exports_list: p.exports_list,
      };
    }
    MAX_BLOB_V2 = (65535 - Math.floor(PARTS.blob / PAGE)) * PAGE;
  }

  /** Veri uzunluğuna bağlı bölümler: python tarafındaki Built.parts ile birebir aynı baytları üretir. */
  function parts(ver, blobLen) {
    const P = PARTS.versions[String(ver)];
    const pages = Math.floor(PARTS.blob / PAGE) + Math.max(1, Math.ceil(blobLen / PAGE));
    const wide = ver === 3;
    const mem = concat(Uint8Array.of(1, wide ? 5 : 1), uleb(pages), uleb(pages));
    const dataPrefix = concat(Uint8Array.of(1, 0, wide ? 0x42 : 0x41), sleb(PARTS.blob), Uint8Array.of(0x0b), uleb(blobLen));
    const code = concat(MAGIC, sec(1, P.types), sec(3, P.funcs), sec(5, mem), sec(7, P.exports), sec(10, P.code));
    const dataHead = concat(Uint8Array.of(11), uleb(dataPrefix.length + blobLen), dataPrefix);
    return { code, dataHead, pages };
  }

  function supportsMemory64() {
    try { return WebAssembly.validate(Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 5, 3, 1, 4, 1)); } catch (e) { return false; }
  }

  /** Yalnızca bizim ürettiğimiz kanonik modülü (v1/v2/v3) kabul eder; başlık birebir yeniden üretilip karşılaştırılır. */
  function parseWasm(raw) {
    const bad = () => new Error("bad wasm");
    if (raw.length < 8 || !equalBytes(raw.subarray(0, 8), MAGIC)) throw bad();
    let pos = 8;
    const secs = [];
    for (let n = 0; n < 8; n++) {
      if (pos >= raw.length) break;
      const id = raw[pos];
      const [size, p] = readUleb(raw, pos + 1);
      secs.push([id, size]);
      if (id === 11) {
        if (p + size !== raw.length || raw[p] !== 1 || raw[p + 1] !== 0 || (raw[p + 2] !== 0x41 && raw[p + 2] !== 0x42)) throw bad();
        const wide = raw[p + 2] === 0x42;
        let q = readUleb(raw, p + 3)[1] + 1;
        const [blobLen, q2] = readUleb(raw, q);
        q = q2;
        if (q + blobLen !== raw.length || blobLen < 44 || blobLen > MAX_BLOB_V3) throw bad();
        const head = raw.subarray(0, q);
        for (const ver of wide ? [3] : [2, 1]) {
          if (ver < 3 && blobLen > MAX_BLOB_V2) continue;
          const t = parts(ver, blobLen);
          if (equalBytes(head, concat(t.code, t.dataHead))) return { version: ver, blobLen, blobOff: q, sections: secs };
        }
        throw bad();
      }
      pos = p + size;
    }
    throw bad();
  }

  async function pwBytes(password, log) {
    let pw = new TextEncoder().encode(password);
    if (pw.length > 64) {                                   // HMAC anahtarı >64 bayt ise zaten SHA-256 özeti kullanılır
      pw = new Uint8Array(await crypto.subtle.digest("SHA-256", pw));
      log("Parola 64 bayttan uzun: HMAC kuralı gereği SHA-256 özeti kullanılacak (sonuç aynı)", "dim");
    }
    return pw;
  }

  /** scrypt anahtarını modülün kendi kdf() işleviyle türetir (aynı kod; ayrı bir JS scrypt gerekmez). */
  async function scryptKey(pw, salt) {
    const { code } = parts(2, 44);
    const ex = (await WebAssembly.instantiate(code, {})).instance.exports;
    const mem = new Uint8Array(ex.memory.buffer);
    mem.set(salt, ex.blob());
    mem.set(pw, ex.pw());
    if (ex.kdf(pw.length) !== 0) throw new Error("kdf");
    const key = mem.slice(PARTS.key, PARTS.key + 32);
    ex.wipe();
    mem.fill(0, ex.pw(), ex.pw() + 64);
    return key;
  }

  // ------------------------------------------------------------ şifreleme
  async function encrypt(o) {
    if (!PARTS) throw new Error("motor başlatılmadı");
    const log = o.log || nop;
    const t0 = now();
    const data = o.data;
    const size = data.length;
    const name = safeFilename(o.name);
    log(`Dosya: ${name} — ${fmtSize(size)}`);

    const meta = new TextEncoder().encode(JSON.stringify({ filename: name, mime_type: o.mime || "application/octet-stream", original_size: size }));
    if (meta.length > MAX_META) throw new Error("Dosya adı çok uzun.");
    const headLen = 8 + meta.length;
    const pad = (PAD_BLOCK - ((headLen + size) % PAD_BLOCK)) % PAD_BLOCK;
    const innerLen = headLen + size + pad;
    const blobLen = 16 + 12 + innerLen + 16;
    if (blobLen > MAX_BLOB_V3) throw new Error("Dosya, AES-GCM'in tek mesaj tavanını aşıyor.");
    log(`Üstveri hazırlandı (${meta.length} bayt): dosya adı, tür ve boyut şifreli verinin içine gömülecek`);
    log(`Doldurma: ${pad} bayt (64 KiB katı) → iç veri ${fmtSize(innerLen)}`);

    const ver = (o.memory === "64" || blobLen > MAX_BLOB_V2) ? 3 : 2;
    log(`Bellek modeli: ${ver === 3 ? "64-bit (Wasm 3.0 memory64, i64 adresleme)" : "32-bit (wasm32)"} — ` +
      (ver === 3 ? (o.memory === "64" ? "seçiminiz" : `veri 32-bit tavanı (${fmtSize(MAX_BLOB_V2)}) aşıyor`) : `veri 32-bit tavana sığıyor (${fmtSize(MAX_BLOB_V2)})`));
    if (ver === 3 && !supportsMemory64()) log("Uyarı: bu cihazın WebView'ı memory64 desteklemiyor; bu modülü burada çözemezsiniz", "warn");

    // modül
    const P = PARTS.versions[String(ver)];
    log("Çözücü modül birleştiriliyor (önceden derlenmiş scrypt + AES-256-GCM kodu + bellek/veri bölümleri)…");
    const { code, dataHead, pages } = parts(ver, blobLen);
    log(`  ${P.n_funcs} işlev, ${fmtSize(P.code_bytes)} kod; dışa aktarımlar: ${P.exports_list.join(", ")}`, "ok");
    log(`  bellek bölümü: ${pages} sayfa (${fmtSize(pages * PAGE)}) = 128 MiB scrypt alanı + ${fmtSize(blobLen)} veri; ` +
      `${ver === 3 ? "64-bit indeks (bayrak 0x05)" : "32-bit indeks"}, büyüme kapalı`);
    if (ver === 2) log(`  WebAssembly.validate(kod modülü): ${WebAssembly.validate(code) ? "geçerli ✓" : "GEÇERSİZ"}`, WebAssembly.validate(code) ? "ok" : "err");
    await tick();

    // anahtar
    log("scrypt ile anahtar türetiliyor (N=2^17, r=8, p=1, ~128 MiB) — modülün kendi kdf() işleviyle…");
    await tick();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    let t = now();
    const pw = await pwBytes(o.password, log);
    const key = await scryptKey(pw, salt);
    log(`Anahtar türetildi (${fnum((now() - t) / 1000, 2)} sn); salt (16) ve nonce (12) rastgele üretildi`, "ok");

    // şifreleme
    const inner = new Uint8Array(innerLen);
    inner.set(INNER_MAGIC, 0);
    new DataView(inner.buffer).setUint32(4, meta.length, false);
    inner.set(meta, 8);
    inner.set(data, headLen);
    const ck = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
    key.fill(0);
    log(`AES-256-GCM şifreleniyor (${fmtSize(innerLen)})…`);
    await tick();
    t = now();
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: AAD, tagLength: 128 }, ck, inner));
    if (ct.length !== innerLen + 16) throw new Error("beklenmeyen şifreli veri uzunluğu");
    log(`AES-256-GCM tamam (${fnum(innerLen / Math.max((now() - t) / 1000, 1e-6) / 1048576)} MiB/sn); GCM etiketi (16 bayt) veri bölümünün sonuna eklendi`, "ok");

    const blob = new Blob([code, dataHead, salt, nonce, ct], { type: "application/wasm" });
    const outName = "sifreli_" + Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => b.toString(16).padStart(2, "0")).join("") + ".encrypted.wasm";
    log(`Hazır: ${outName} (${fmtSize(blob.size)}) — toplam ${fnum((now() - t0) / 1000)} sn`, "ok");
    return { blob, name: outName, mime: "application/wasm", size: blob.size, version: ver };
  }

  // ------------------------------------------------------------ çözme
  function unwrap(inner) {
    if (inner.length < 8 || !equalBytes(inner.subarray(0, 4), INNER_MAGIC)) throw new Error("bad inner");
    const metaLen = new DataView(inner.buffer, inner.byteOffset, inner.byteLength).getUint32(4, false);
    if (metaLen > MAX_META || 8 + metaLen > inner.length) throw new Error("bad inner");
    const meta = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(inner.subarray(8, 8 + metaLen)));
    const size = meta.original_size;
    if (!Number.isInteger(size) || size < 0 || 8 + metaLen + size > inner.length) throw new Error("bad inner");
    return { data: inner.subarray(8 + metaLen, 8 + metaLen + size), name: safeFilename(meta.filename), mime: safeMime(meta.mime_type) };
  }

  async function decrypt(o) {
    if (!PARTS) throw new Error("motor başlatılmadı");
    const log = o.log || nop;
    const t0 = now();
    const raw = o.raw;
    log(`Yükleme alındı: ${fmtSize(raw.length)}`);
    if (raw.length < 8 || raw[0] !== 0 || raw[1] !== 0x61 || raw[2] !== 0x73 || raw[3] !== 0x6d) {
      throw new Error("Bu bir WASM dosyası değil (eski TXT biçimi bu uygulamada desteklenmez).");
    }
    log("Biçim: WebAssembly modülü (\\0asm, sürüm 1)");
    const info = parseWasm(raw);
    const wide = info.version === 3;
    const names = info.sections.map(([i, s]) => (i === 10 || i === 11) ? `${SECTION_NAMES[i]} (${fmtSize(s)})` : (SECTION_NAMES[i] || String(i))).join(", ");
    log(`WASM modülü ayrıştırıldı: ${info.sections.length} bölüm — ${names}`);
    log(`Kanonik doğrulama: başlık ve kod, derlenmiş çözücü sürüm ${info.version} (${wide ? "memory64, 64-bit bellek" : "wasm32"}) ile birebir eşleşti ✓ (yalnızca bizim derlediğimiz kod çalışır)`, "ok");
    if (info.version === 1) log("Eski sürüm (v1) modül: veri bölümü çıkarılıp güncel çözücüyle çalıştırılacak (aynı algoritma)", "dim");
    log(`Şifreli veri: ${fmtSize(info.blobLen)} (salt 16 + nonce 12 + şifreli ${fmtSize(info.blobLen - 44)} + etiket 16)`);
    if (wide && !supportsMemory64()) {
      throw new Error("Bu 64-bit (memory64) modül, cihazın WebView sürümünde çalışmıyor. Android System WebView / Chrome'u güncelleyin.");
    }

    const pw = await pwBytes(o.password, log);
    const { code } = parts(wide ? 3 : 2, info.blobLen);
    log("WebAssembly motoru (WebView/V8) modülü derliyor ve belleği ayırıyor…");
    await tick();
    let inst = (await WebAssembly.instantiate(code, {})).instance;
    let ex = inst.exports;
    let mem = new Uint8Array(ex.memory.buffer);
    const blobOff = Number(ex.blob());
    log(`Örnek oluşturuldu: ${wide ? "64" : "32"}-bit doğrusal bellek ${fmtSize(mem.length)}, şifreli veri ofseti 0x${blobOff.toString(16)}`, "ok");
    mem.set(raw.subarray(info.blobOff, info.blobOff + info.blobLen), blobOff);
    mem.set(pw, ex.pw());
    log("Şifreli veri modül belleğine aktarıldı; parola modül belleğine yazıldı", "ok");

    const num = (v) => (wide ? BigInt(v) : v);
    log("scrypt (N=2^17, r=8, p=1) WASM içinde çalışıyor — 128 MiB modül belleği kullanılıyor…");
    await tick();
    let t = now();
    if (ex.kdf(pw.length) !== 0) throw new Error(GENERIC);
    log(`Anahtar türetildi (${fnum((now() - t) / 1000)} sn); AES-256 anahtar çizelgesi ve GHASH tablosu hazır`, "ok");

    const ctlen = info.blobLen - 44;
    const full = ctlen - (ctlen % 16);
    let prog = makeProg(log, "ghash", "GCM etiketi doğrulanıyor (GHASH)");
    for (let off = 0; off < full; off += CHUNK) {
      const n = Math.min(CHUNK, full - off);
      ex.ghash(num(off), num(n));
      prog(off + n, full);
      await tick();
    }
    if (ex.verify(num(ctlen)) !== 0) {
      log("GCM etiketi eşleşmedi; düz veri üretilmedi, anahtar belleği silindi", "err");
      throw new Error(GENERIC);
    }
    log("GCM etiketi eşleşti — veri bütünlüğü ve parola doğrulandı", "ok");

    prog = makeProg(log, "ctr", "AES-256-CTR ile çözülüyor");
    for (let off = 0; off < ctlen; off += CHUNK) {
      const n = Math.min(CHUNK, ctlen - off);
      ex.ctr(num(off), num(n));
      prog(off + n, ctlen);
      await tick();
    }
    ex.wipe();
    log("Anahtar malzemesi modül belleğinden silindi (wipe)", "ok");

    const { data, name, mime } = unwrap(mem.subarray(blobOff + 28, blobOff + 28 + ctlen));
    log(`İç başlık: dosya adı ${name}, tür ${mime}, boyut ${fmtSize(data.length)}`, "ok");
    const blob = new Blob([data], { type: mime });          // düz veri kopyalanır; modül belleği hemen bırakılır
    mem = null; ex = null; inst = null;
    pw.fill(0);
    log(`Hazır: ${name} (${fmtSize(blob.size)}) — toplam ${fnum((now() - t0) / 1000)} sn; modül belleği serbest bırakıldı`, "ok");
    return { blob, name, mime, size: blob.size };
  }

  const Engine = { init, encrypt, decrypt, parseWasm, parts, supportsMemory64, fmtSize, safeFilename, GENERIC };
  if (typeof module !== "undefined" && module.exports) module.exports = Engine;
  root.Engine = Engine;
})(typeof window !== "undefined" ? window : globalThis);
