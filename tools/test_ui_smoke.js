// app.js akışını sahte DOM + sahte Android köprüsüyle uçtan uca dener (tarayıcı gerekmez).
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const WWW = path.join(__dirname, "../android/app/src/main/assets/www");

class El {
  constructor(tag) { this.tag = tag; this.children = []; this.listeners = {}; this.className = ""; this._text = ""; this.classList = { add() {}, remove() {} }; this.scrollHeight = 0; this.scrollTop = 0; this.clientHeight = 0; this.files = []; this.value = ""; this.disabled = false; }
  set textContent(v) { this._text = v; if (v === "") this.children = []; }
  get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join("\n") : this._text; }
  appendChild(c) { this.children.push(c); return c; }
  remove() {}
  get firstChild() { return this.children[0]; }
  get lastChild() { return this.children[this.children.length - 1]; }
  addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
  querySelector(sel) { return sel.includes("submit") ? this.button : null; }
  reset() { this.resetCalled = true; }
  click() {}
}
const els = {};
const getEl = (id) => (els[id] = els[id] || new El(id));
for (const id of ["status", "log", "logEmpty", "engineInfo", "logClear", "logCopy", "encryptForm", "decryptForm", "encryptFile", "encryptPassword", "encryptMemory", "decryptFile", "decryptPassword"]) getEl(id);
const buttons = [new El("btn"), new El("btn")];
buttons[0].textContent = "Şifrele"; buttons[1].textContent = "Çöz";
els.encryptForm.button = buttons[0]; els.decryptForm.button = buttons[1];
els.logEmpty.remove = () => {};

const saved = [];                                         // sahte Android köprüsü: kaydedilen dosyalar
let cur = null, awake = [];
const Android = {
  beginSave(name, mime) { cur = { name, mime, chunks: [] }; return true; },
  writeChunk(b64) { cur.chunks.push(Buffer.from(b64, "base64")); return true; },
  endSave() { saved.push({ ...cur, data: Buffer.concat(cur.chunks) }); return "İndirilenler/SayisalSifre/" + cur.name; },
  keepAwake(on) { awake.push(on); },
};
class FileReaderStub { readAsDataURL(blob) { blob.arrayBuffer().then((ab) => { this.result = "data:application/octet-stream;base64," + Buffer.from(ab).toString("base64"); this.onload(); }); } }

const sandbox = {
  console, performance, setTimeout, clearTimeout, TextEncoder, TextDecoder, crypto: globalThis.crypto, atob, btoa, Blob, URL, WebAssembly, Uint8Array, DataView, Math, JSON, Promise, Array, Number, Error, String, Set, Map, BigInt, Date,
  FileReader: FileReaderStub, navigator: {},
  fetch: async (u) => ({ json: async () => JSON.parse(fs.readFileSync(path.join(WWW, u), "utf8")) }),
  document: { getElementById: getEl, createElement: (t) => new El(t), querySelectorAll: () => buttons, body: new El("body") },
};
sandbox.window = sandbox; sandbox.globalThis = sandbox; sandbox.Android = Android;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(WWW, "engine.js"), "utf8") + "\n;window.Engine = Engine;", sandbox, { filename: "engine.js" });
vm.runInContext(fs.readFileSync(path.join(WWW, "app.js"), "utf8"), sandbox, { filename: "app.js" });

const mkFile = (name, type, buf) => ({ name, type, size: buf.length, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) });
const submit = async (form) => { for (const fn of form.listeners.submit) fn({ preventDefault() {}, target: form }); };
const waitIdle = async () => { for (let i = 0; i < 600; i++) { await new Promise((r) => setTimeout(r, 100)); if (!buttons[0].disabled && !buttons[1].disabled) return; } throw new Error("zaman aşımı"); };
let failed = 0;
const ok = (c, m) => { console.log((c ? "  ✓ " : "  ✗ ") + m); if (!c) failed++; };

(async () => {
  await new Promise((r) => setTimeout(r, 300));
  ok(/32-bit/.test(els.engineInfo.textContent), "açılış: motor bilgisi → " + els.engineInfo.textContent);

  const plain = Buffer.alloc(200000); for (let i = 0; i < plain.length; i++) plain[i] = (i * 13 + 5) & 255;
  els.encryptFile.files = [mkFile("Rapor (1).pdf", "application/pdf", plain)];
  els.encryptPassword.value = "gizli-123"; els.encryptMemory.value = "auto";
  await submit(els.encryptForm); await waitIdle();
  ok(saved.length === 1 && saved[0].name.endsWith(".encrypted.wasm") && saved[0].mime === "application/wasm", "şifreleme → köprüye kaydedildi: " + (saved[0] && saved[0].name));
  ok(/kaydedildi/.test(els.status.textContent) && els.encryptForm.resetCalled, "durum mesajı: " + els.status.textContent);
  ok(awake[0] === true && awake[awake.length - 1] === false, "ekran açık tutma açılıp kapandı");

  els.decryptFile.files = [mkFile("x.wasm", "", saved[0].data)];
  els.decryptPassword.value = "gizli-123";
  await submit(els.decryptForm); await waitIdle();
  ok(saved.length === 2 && saved[1].name === "Rapor (1).pdf" && saved[1].data.equals(plain), "çözme → orijinal dosya birebir: " + (saved[1] && saved[1].name));

  els.decryptFile.files = [mkFile("x.wasm", "", saved[0].data)]; els.decryptPassword.value = "yanlis";
  await submit(els.decryptForm); await waitIdle();
  ok(saved.length === 2 && /Çözme başarısız/.test(els.status.textContent), "yanlış parola → hata: " + els.status.textContent);

  const lines = els.log.children.map((c) => c.textContent);
  ok(lines.some((l) => /GCM etiketi eşleşmedi/.test(l)), "günlükte etiket hatası görünüyor");
  console.log(failed ? "\nBAŞARISIZ " + failed : "\nArayüz duman testi geçti");
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
