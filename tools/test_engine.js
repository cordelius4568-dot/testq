// JS motorunun Python tarafıyla birlikte çalıştığını doğrular (tools/interop_test.py çağırır).
// Kullanım: node tools/test_engine.js <fixtures-dizini>
const fs = require("fs");
const path = require("path");
const Engine = require("../android/app/src/main/assets/www/engine.js");

const dir = process.argv[2];
const manifest = JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
Engine.init(JSON.parse(fs.readFileSync(path.join(__dirname, "../android/app/src/main/assets/www/codeparts.json"), "utf8")));

let failed = 0;
const ok = (cond, msg) => { console.log((cond ? "  ✓ " : "  ✗ ") + msg); if (!cond) failed++; };
const hex = (u8) => Buffer.from(u8).toString("hex");

(async () => {
  console.log("1) Başlık eşitliği (JS birleştirme == Python derlemesi)");
  for (const h of manifest.headers) {
    const t = Engine.parts(h.version, h.blob_len);
    ok(hex(Buffer.concat([t.code, t.dataHead])) === h.hex, `v${h.version}, blob ${h.blob_len}`);
  }

  console.log("2) Python'un ürettiği modülleri JS ile çöz");
  for (const f of manifest.fixtures) {
    const raw = new Uint8Array(fs.readFileSync(path.join(dir, f.file)));
    if (f.version === 3 && !Engine.supportsMemory64()) { console.log(`  - ${f.file}: memory64 desteklenmiyor, atlandı`); continue; }
    try {
      const r = await Engine.decrypt({ raw, password: f.password });
      const got = Buffer.from(await r.blob.arrayBuffer());
      ok(got.equals(fs.readFileSync(path.join(dir, f.plain))) && r.name === f.name, `${f.file} (v${f.version}, ${raw.length} bayt) → ${r.name}`);
    } catch (e) { ok(false, `${f.file}: ${e.message}`); }
  }
  console.log("3) Yanlış parola / kurcalama reddedilmeli");
  {
    const f = manifest.fixtures[0];
    const raw = new Uint8Array(fs.readFileSync(path.join(dir, f.file)));
    let threw = false;
    try { await Engine.decrypt({ raw, password: "yanlis" }); } catch (e) { threw = e.message === Engine.GENERIC; }
    ok(threw, "yanlış parola → genel hata");
    const bad = raw.slice(); bad[bad.length - 5] ^= 1;
    threw = false;
    try { await Engine.decrypt({ raw: bad, password: f.password }); } catch (e) { threw = true; }
    ok(threw, "veri kurcalandı → hata");
    const bad2 = raw.slice(); bad2[300] ^= 1;
    threw = false;
    try { await Engine.decrypt({ raw: bad2, password: f.password }); } catch (e) { threw = e.message === "bad wasm"; }
    ok(threw, "kod kurcalandı → kanonik doğrulama reddetti");
  }

  console.log("4) JS ile şifrele (Python doğrulayacak) + JS ile geri çöz");
  const out = [];
  const cases = [
    { name: "ünlü dosya (1).txt", mime: "text/plain", size: 1000, memory: "auto", password: "p4rola" },
    { name: "bos.bin", mime: "application/octet-stream", size: 0, memory: "auto", password: "x" },
    { name: "foto.jpg", mime: "image/jpeg", size: 300001, memory: "64", password: "ç".repeat(50) },
    { name: "uzun.bin", mime: "application/octet-stream", size: 5000, memory: "auto", password: "a".repeat(100) },
  ];
  for (const c of cases) {
    const data = new Uint8Array(c.size);
    for (let i = 0; i < c.size; i++) data[i] = (i * 31 + 7) & 255;
    const enc = await Engine.encrypt({ data, name: c.name, mime: c.mime, password: c.password, memory: c.memory });
    const file = `js_${out.length}.wasm`;
    fs.writeFileSync(path.join(dir, file), Buffer.from(await enc.blob.arrayBuffer()));
    out.push({ file, password: c.password, name: Engine.safeFilename(c.name), mime: c.mime, size: c.size, version: enc.version });
    if (enc.version === 3 && !Engine.supportsMemory64()) { ok(true, `${c.name}: üretildi (memory64 çözme atlandı)`); continue; }
    const back = await Engine.decrypt({ raw: new Uint8Array(fs.readFileSync(path.join(dir, file))), password: c.password });
    ok(Buffer.from(await back.blob.arrayBuffer()).equals(Buffer.from(data)) && back.name === Engine.safeFilename(c.name), `${c.name} v${enc.version} JS→JS`);
  }
  fs.writeFileSync(path.join(dir, "js_out.json"), JSON.stringify(out));
  console.log(failed ? `\nBAŞARISIZ: ${failed}` : "\nTüm JS testleri geçti");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
