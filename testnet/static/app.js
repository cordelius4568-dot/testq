const statusBox = document.getElementById("status");
const logBox = document.getElementById("log");
const logEmpty = document.getElementById("logEmpty");
const lineByKey = new Map();
let busy = false;

function showStatus(message, type) {
  statusBox.className = "alert alert-" + type;
  statusBox.textContent = message;
}

// ---------- canlı günlük
function addLog(e) {
  if (logEmpty) logEmpty.remove();
  const stick = logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight < 40;
  let row = e.k ? lineByKey.get(e.k) : null;
  if (!row) {
    row = document.createElement("div");
    row.appendChild(document.createElement("span")).className = "lt";
    row.appendChild(document.createElement("span")).className = "lm";
    logBox.appendChild(row);
    if (e.k) lineByKey.set(e.k, row);
  }
  row.className = "ll ll-" + e.l;
  row.firstChild.textContent = (e.t / 1000).toFixed(2);
  row.lastChild.textContent = e.m;
  if (stick) logBox.scrollTop = logBox.scrollHeight;
}

function clientLog(msg, lvl, key, t0) {
  addLog({ t: performance.now() - t0, l: lvl || "cli", m: msg, k: key || null });
}

document.getElementById("logClear").addEventListener("click", function () {
  logBox.textContent = "";
  lineByKey.clear();
});
document.getElementById("logCopy").addEventListener("click", function () {
  const text = Array.from(logBox.children).map((r) => r.textContent).join("\n");
  if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {});
});

// ---------- işlem akışı: yükle -> işi izle -> indir
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startJob(form, endpoint, t0) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", endpoint);
    xhr.setRequestHeader("X-Requested-With", "fetch");
    xhr.responseType = "json";
    let last = 0;
    xhr.upload.onprogress = (ev) => {
      const now = performance.now();
      if (!ev.lengthComputable || (now - last < 200 && ev.loaded < ev.total)) return;
      last = now;
      const pct = Math.floor((ev.loaded * 100) / ev.total);
      const fill = Math.floor(pct / 5);
      const mib = (n) => (n / 1048576).toFixed(1);
      clientLog("Tarayıcıdan sunucuya yükleniyor " + "█".repeat(fill) + "░".repeat(20 - fill) + " " + pct + "%  " + mib(ev.loaded) + " / " + mib(ev.total) + " MiB", "cli", "upload", t0);
    };
    xhr.onload = () => {
      const d = xhr.response;
      if (xhr.status === 202 && d && d.id) resolve(d.id);
      else reject(new Error((d && d.error) || "İşlem başlatılamadı."));
    };
    xhr.onerror = () => reject(new Error("Sunucuya ulaşılamadı."));
    xhr.send(new FormData(form));
  });
}

async function poll(id, after) {
  const r = await fetch("/job/" + id + "?after=" + after, { headers: { "X-Requested-With": "fetch" }, credentials: "same-origin", cache: "no-store", referrerPolicy: "no-referrer" });
  if (r.status === 404) throw new Error("İşlem bulunamadı (süresi dolmuş olabilir).");
  if (!r.ok) throw new Error("Durum alınamadı.");
  return r.json();
}

async function follow(id) {
  let after = 0;
  for (;;) {
    const d = await poll(id, after);
    d.logs.forEach(addLog);
    after = d.next;
    if (d.state === "done") return { d, after };
    if (d.state === "error") throw new Error(d.error || "İşlem başarısız.");
    await sleep(d.state === "queued" ? 700 : 300);
  }
}

async function watchRelease(id, after) {
  for (let i = 0; i < 600; i++) {
    await sleep(1000);
    try {
      const d = await poll(id, after);
      d.logs.forEach(addLog);
      after = d.next;
      if (d.state === "released" || d.state === "error") return;
    } catch (_) { return; }
  }
}

function triggerDownload(id, name) {
  const a = document.createElement("a");
  a.href = "/job/" + id + "/download";
  a.download = name || "";
  document.body.appendChild(a);
  a.click();
  a.remove();
}

async function run(form, endpoint, label, successMessage) {
  if (busy) return;
  busy = true;
  const buttons = document.querySelectorAll('button[type="submit"]');
  const mine = form.querySelector('button[type="submit"]');
  const originalText = mine.textContent;
  buttons.forEach((b) => (b.disabled = true));
  mine.textContent = "İşleniyor...";
  statusBox.classList.add("d-none");
  const t0 = performance.now();
  logBox.textContent = "";
  lineByKey.clear();
  const file = form.querySelector('input[type="file"]').files[0];
  clientLog(label + " başlatıldı" + (file ? ": " + file.name + " (" + (file.size / 1048576).toFixed(2) + " MiB)" : ""), "cli", null, t0);
  try {
    const id = await startJob(form, endpoint, t0);
    const { d, after } = await follow(id);
    triggerDownload(id, d.name);
    showStatus(successMessage, "success");
    form.reset();
    watchRelease(id, after);
  } catch (error) {
    clientLog(error.message || "Bir hata oluştu.", "err", null, t0);
    showStatus(error.message || "Bir hata oluştu.", "danger");
  } finally {
    busy = false;
    buttons.forEach((b) => (b.disabled = false));
    mine.textContent = originalText;
  }
}

document.getElementById("encryptForm").addEventListener("submit", function (event) {
  event.preventDefault();
  run(this, "/encrypt", "Şifreleme (derleme)", "Dosya şifrelendi ve WASM olarak indirildi.");
});

document.getElementById("decryptForm").addEventListener("submit", function (event) {
  event.preventDefault();
  run(this, "/decrypt", "Çözme (WAMR)", "Dosya çözüldü ve indirildi.");
});

// Navbar alt menüsü
(function () {
  const sub = document.getElementById("sub");
  const drop = document.getElementById("drop");
  const chev = document.getElementById("chev");
  if (!sub || !drop || !chev) return;
  chev.addEventListener("click", function () {
    const open = sub.classList.toggle("open");
    drop.classList.toggle("show", open);
    chev.setAttribute("aria-expanded", open ? "true" : "false");
  });
})();
