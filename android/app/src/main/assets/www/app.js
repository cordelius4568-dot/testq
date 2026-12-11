"use strict";
const $ = (id) => document.getElementById(id);
const statusBox = $("status");
const logBox = $("log");
const lineByKey = new Map();
let busy = false;
let t0 = performance.now();

function showStatus(message, type) {
  statusBox.className = "alert alert-" + type;
  statusBox.textContent = message;
}

// ---------- canlı günlük
function addLog(msg, lvl, key) {
  const empty = $("logEmpty");
  if (empty) empty.remove();
  const stick = logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight < 40;
  let row = key ? lineByKey.get(key) : null;
  if (!row) {
    row = document.createElement("div");
    row.appendChild(document.createElement("span")).className = "lt";
    row.appendChild(document.createElement("span")).className = "lm";
    logBox.appendChild(row);
    if (key) lineByKey.set(key, row);
  }
  row.className = "ll ll-" + (lvl || "info");
  row.firstChild.textContent = ((performance.now() - t0) / 1000).toFixed(2);
  row.lastChild.textContent = msg;
  if (stick) logBox.scrollTop = logBox.scrollHeight;
}

$("logClear").addEventListener("click", () => { logBox.textContent = ""; lineByKey.clear(); });
$("logCopy").addEventListener("click", () => {
  const text = Array.from(logBox.children).map((r) => r.textContent).join("\n");
  if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {});
});

// ---------- kaydetme: Android köprüsü (İndirilenler/SayisalSifre) veya tarayıcıda indirme bağlantısı
function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result.slice(r.result.indexOf(",") + 1));
    r.onerror = () => reject(new Error("Dosya okunamadı."));
    r.readAsDataURL(blob);
  });
}

async function save(res) {
  if (window.Android && window.Android.beginSave) {
    if (!window.Android.beginSave(res.name, res.mime)) throw new Error("Kayıt dosyası oluşturulamadı (depolama izni/alan).");
    const step = 1024 * 1024;
    let lastLog = 0;
    for (let off = 0; off < res.size; off += step) {
      const b64 = await blobToBase64(res.blob.slice(off, Math.min(off + step, res.size)));
      if (!window.Android.writeChunk(b64)) throw new Error("Dosya yazılamadı.");
      const now = performance.now();
      if (now - lastLog > 300 || off + step >= res.size) {
        lastLog = now;
        const done = Math.min(off + step, res.size);
        const pct = Math.floor((done * 100) / res.size);
        const fill = Math.floor(pct / 5);
        addLog(`Cihaza kaydediliyor ${"█".repeat(fill)}${"░".repeat(20 - fill)} ${String(pct).padStart(3)}%  ${Engine.fmtSize(done)} / ${Engine.fmtSize(res.size)}`, pct === 100 ? "ok" : "prog", "save");
      }
    }
    const where = window.Android.endSave();
    addLog("Kaydedildi: " + where, "ok");
    return where;
  }
  const a = document.createElement("a");                  // masaüstü tarayıcıda geliştirme için
  a.href = URL.createObjectURL(res.blob);
  a.download = res.name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  addLog("İndirme başlatıldı: " + res.name, "ok");
  return res.name;
}

// ---------- işlem akışı
async function run(form, label, work, successMessage) {
  if (busy) return;
  busy = true;
  const buttons = document.querySelectorAll('button[type="submit"]');
  const mine = form.querySelector('button[type="submit"]');
  const originalText = mine.textContent;
  buttons.forEach((b) => (b.disabled = true));
  mine.textContent = "İşleniyor...";
  statusBox.classList.add("d-none");
  logBox.textContent = "";
  lineByKey.clear();
  t0 = performance.now();
  if (window.Android && window.Android.keepAwake) window.Android.keepAwake(true);
  let ok = false;
  try {
    addLog(label + " başlatıldı", "cli");
    const where = await work();
    showStatus(successMessage + " (" + where + ")", "success");
    ok = true;
  } catch (error) {
    const raw = error && error.message;
    const msg = (raw === "bad wasm" || raw === "bad inner") ? Engine.GENERIC : (raw || "Bir hata oluştu.");
    addLog(msg, "err");
    showStatus(msg, "danger");
  } finally {
    if (window.Android && window.Android.keepAwake) window.Android.keepAwake(false);
    busy = false;
    buttons.forEach((b) => (b.disabled = false));
    mine.textContent = originalText;
    if (ok) form.reset();
  }
}

async function readFile(file) {
  addLog(`Dosya cihaz belleğine okunuyor: ${file.name} (${Engine.fmtSize(file.size)})…`, "cli");
  const buf = await file.arrayBuffer();
  addLog("Okuma tamam", "ok");
  return new Uint8Array(buf);
}

$("encryptForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const file = $("encryptFile").files[0];
  const password = $("encryptPassword").value;
  const memory = $("encryptMemory").value;
  if (!file || !password) return;
  run(e.target, "Şifreleme (derleme)", async () => {
    const data = await readFile(file);
    const res = await Engine.encrypt({ data, name: file.name, mime: file.type, password, memory, log: addLog });
    return save(res);
  }, "Dosya şifrelendi ve .wasm olarak kaydedildi");
});

$("decryptForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const file = $("decryptFile").files[0];
  const password = $("decryptPassword").value;
  if (!file || !password) return;
  run(e.target, "Çözme (WebAssembly)", async () => {
    const raw = await readFile(file);
    const res = await Engine.decrypt({ raw, password, log: addLog });
    return save(res);
  }, "Dosya çözüldü ve kaydedildi");
});

// ---------- açılış
(async function boot() {
  try {
    const parts = await (await fetch("codeparts.json", { cache: "no-store" })).json();
    Engine.init(parts);
    const m64 = Engine.supportsMemory64();
    $("engineInfo").textContent = "WASM: 32-bit" + (m64 ? " + 64-bit" : "");
    addLog("Motor hazır: çözücü modül parçaları yüklendi (sürüm 1, 2, 3)", "ok");
    addLog(m64 ? "WebView memory64 destekliyor: 64-bit modüller de çözülür" : "WebView memory64 desteklemiyor: yalnızca 32-bit modüller çözülür", m64 ? "ok" : "warn");
    addLog("Şifreleme/çözme için dosya ve şifre seçin.", "dim");
  } catch (e) {
    $("engineInfo").textContent = "motor hatası";
    showStatus("Motor yüklenemedi: " + e.message, "danger");
  }
})();
