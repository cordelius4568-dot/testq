# Sayısal Dosya Şifreleme

Python Flask + HTML/CSS/JavaScript + Bootstrap 4.5.2 ile hazırlanmış örnek uygulama.

## Özellikler
- Ses, müzik, fotoğraf ve diğer dosyaları şifreler.
- Şifreli veriyi her istekte sunucuda anında derlenen bir `.wasm` ikili modülüne gömer.
- `.wasm` dosyasını aynı arayüzden yükleyip doğru parola ile geri çözer. Çözme, modülün kendi içindeki scrypt + AES-256-GCM kodunun [WAMR](https://github.com/bytecodealliance/wasm-micro-runtime) (WebAssembly Micro Runtime) içinde çalıştırılmasıyla yapılır; her çözme ayrı bir süreçte olur ve bitince tüm bellek işletim sistemine döner (Python tarafında sızıntı/artık kalmaz). Eski `.txt` dosyalar da çözülür.
- AES-256-GCM kimlik doğrulamalı şifreleme ve scrypt anahtar türetme kullanır.
- Dosyalar yalnızca bellekte işlenir, diske yazılmaz.
- Yükleme boyutu sınırı yoktur. Modül belleği iki modelde üretilir: **32-bit** (wasm32, ≈ 3,87 GiB'a kadar veri, her WASM çalışma zamanında açılır, hızlı çözme) ve **64-bit** (Wasm 3.0 `memory64`, 4 GiB'ın ötesi; tavan AES-GCM'in kendi sınırı ≈ 64 GiB). Formdaki "WASM bellek modeli" seçimi varsayılan *Otomatik*tir (sığarsa 32-bit, sığmazsa 64-bit); 64-bit istenirse zorlanabilir. Gerçek sınır sunucunun RAM'idir: dosya, çıktı ve çözme sırasında modül belleği RAM'de tutulur.
- Şifreleme ve çözme arka plan işi olarak çalışır; arayüzde **canlı günlük** (derleme adımları, scrypt, GHASH/CTR ilerlemesi, WAMR olayları) akar. Günlükte parola/anahtar yoktur.

## Kurulum

Python 3.10 veya üzeri ve Linux (x86_64/aarch64) önerilir. WASM çözme motoru için `cc`/`gcc` gerekir (cmake gerekmez); ilk çalıştırmada `wasm_host/wamr_host` (32-bit, hızlı yorumlayıcı) ve `wasm_host/wamr_host64` (64-bit/memory64, klasik yorumlayıcı) yoksa otomatik derlenir. Elle: `sh wasm_host/build.sh` (`fast`, `mem64` veya `all`).

```bash
python -m venv venv
```

Windows:
```bash
venv\Scripts\activate
```

macOS / Linux:
```bash
source venv/bin/activate
```

Bağımlılıkları yükleyin:
```bash
pip install -r requirements.txt
```

Uygulamayı başlatın:
```bash
python app.py
```

Tarayıcıda açın: http://127.0.0.1:5000

## Kullanım
1. Şifreleme bölümünde herhangi bir dosya ve bir parola (uzunluk sınırı yok) seçin.
2. `Şifrele ve WASM indir` düğmesine basın.
3. İndirilen `.encrypted.wasm` dosyasını saklayın.
4. Çözme bölümünde `.wasm` dosyasını ve aynı parolayı seçin.
5. `Çöz ve orijinal dosyayı indir` düğmesine basın.

## WASM formatı (v4) ve WAMR ile çözme
Modül sürümleri: **v1** (tek çağrılı çözme), **v2** (+ aşamalı API), **v3** (v2'nin `memory64` karşılığı: `(memory i64 N N)`, veri ofseti `i64.const`, `blob()` ve ofset/uzunluk argümanları `i64`). Hepsi çözülür; yeni şifrelemeler v2 veya v3 üretir.

Her şifrelemede sunucu, harici derleyici kullanmadan geçerli bir WebAssembly modülünü üretir:

```wat
(module
  (memory (export "memory") N)                       ;; 128 MiB scrypt alanı + şifreli veri (büyüme kapalı)
  (func (export "pw")   (result i32))                ;; parola tamponunun ofseti
  (func (export "blob") (result i32))                ;; şifreli verinin ofseti
  (func (export "decrypt") (param i32 i32) (result i32))   ;; tek çağrıda çöz: düz uzunluk veya <0
  ;; aşamalı API (canlı ilerleme için): kdf, ghash, verify, ctr, wipe
  (data (i32.const 0x8010000) "<salt16 + nonce12 + AES-GCM çıktısı>"))
```

- Çözücü kod `wasm_decryptor.py` içinde, `wasmc.py` ile (Python alt kümesinden WASM'a küçük bir derleyici) derlenir; clang/emcc/wabt gerekmez. Her şifreleme bu derlemeyi yeniden yapar ve referans derlemeyle birebir aynı olduğunu günlükte doğrular.
- Çözme için WAMR 2.4 (`third_party/wamr`) ayrı süreç olarak çalıştırılır: 32-bit modüller `wasm_host/wamr_host` (hızlı yorumlayıcı), 64-bit modüller `wasm_host/wamr_host64` (klasik yorumlayıcı; WAMR belgelerine göre `memory64` yalnızca klasik yorumlayıcı ve AOT'de desteklenir). Parola, modülün kod kısmı ve şifreli veri stdin ile verilir; **şifreli veri doğrudan modül belleğine akar** (ek kopya yok), ilerleme olayları stderr'den canlı günlüğe, düz veri stdout'tan geri döner. Ağ/dosya/WASI erişimi yoktur. Bellek tavanı yükleme sınırı değil, kaçak koruması olarak veri boyutuna göre hesaplanır.
- Çözme aşamaları: `kdf` (scrypt, 128 MiB) → `ghash` (etiket, 4 MiB adımlarla) → `verify` (etiket eşleşmezse düz veri üretilmez) → `ctr` (AES-256-CTR, 4 MiB adımlarla) → `wipe`.
- Yüklenen modül çalıştırılmadan önce `parse_wasm` ile kanonik biçime karşı doğrulanır (başlık, kod dahil birebir yeniden üretilip karşılaştırılır). WAMR'da yalnızca bizim derlediğimiz kod çalışır. Eski (v1) modüller de tanınır; veri bölümü çıkarılıp güncel çözücüyle çalıştırılır.
- >64 bayt parolalar HMAC anahtarı kuralı gereği SHA-256 özetiyle verilir (sonuç aynıdır, uzunluk sınırı yoktur).
- Hız (yorumlayıcı): **32-bit:** scrypt ≈ 4 sn sabit, ardından veri için kabaca 6-8 MiB/sn (120 MB için toplam ≈ 21 sn). **64-bit:** klasik yorumlayıcı nedeniyle ≈ 2-3 kat yavaş (scrypt ≈ 11 sn, veri ≈ 2-3 MiB/sn; 60 MB için toplam ≈ 40 sn). Şifreleme yerel `cryptography` ile çok hızlıdır (120 MB ≈ 0,7 sn).
- Modül herhangi bir WASM çalışma zamanında da çözülebilir: `pw()` ofsetine parolayı yazın, `decrypt(parola_uzunluğu, veri_uzunluğu)` çağırın, düz veri `blob()+28` ofsetinde bulunur.

## İş akışı ve canlı günlük
`POST /encrypt` ve `POST /decrypt` işi başlatıp `{"id": ...}` döner (202). Tarayıcı `GET /job/<id>?after=<sıra>` ile günlüğü yoklar, bitince `GET /job/<id>/download` ile sonucu indirir. Sonuç indirme bitince veya 5 dakika sonra bellekten silinir. IP başına en çok 4 açık iş vardır; ağır işlemler (2 slot) doluysa iş sırada bekler.

Eski v1/v2/v3 TXT dosyaları çözülmeye devam eder (Python içinde).

## Güvenlik önlemleri
- **Şifreleme:** AES-256-GCM, scrypt (n=2^17, ~128 MiB). Parola uzunluk sınırı yok (yalnızca boş olamaz).
- **Biçim (v4):** WASM modülünde salt/nonce/dosya adı/tür/boyut açık alan değildir. Veri 64 KiB katlarına doldurulur. Yüklenen WASM çalıştırılmaz, katı kanonik ayrıştırmadan geçer. v1/v2/v3 TXT dosyalar yalnızca çözülebilir.
- **Çözme izolasyonu:** WASM çözme ayrı WAMR sürecinde yapılır; süreç ölünce bellek tamamen serbest kalır. Veri boyutuna göre bellek tavanı ve zaman aşımı vardır.
- **Diske yazma yok:** Yüklemeler `BytesIO` ile bellekte tutulur; waitress gövde/yanıt tamponları diske taşmaz.
- **Girdi doğrulama:** WASM ve eski TXT katı biçimde ayrıştırılır (eval/DOTALL regex yok), sayılar parça parça doğrulanır, aralık dışı/biçimsiz veri reddedilir.
- **CSRF/DNS rebinding:** `Origin`, `Sec-Fetch-Site`, `X-Requested-With` kontrolü ve `TRUSTED_HOSTS`. Başka bir alan adıyla çalıştırmak için `ALLOWED_HOSTS=ornek.com` ortam değişkenini kullanın.
- **Kaba kuvvet / DoS:** IP başına dakikada 12 istek; 10 dakikada 5 hatalı çözmeden sonra 10 dakika kilit; aynı anda en fazla 2 ağır işlem (fazlası sırada bekler); IP başına en çok 4 açık iş. Yükleme boyutu sınırı yoktur; bu bilinçli bir tercihtir: çok büyük yüklemeler sunucu RAM'ini doldurabilir, internete açacaksanız ters vekilde (nginx vb.) sınır koyun.
- **Başlıklar:** sıkı CSP (inline script/stil yok, harici kaynak yok), nosniff, X-Frame-Options, COOP/CORP, Permissions-Policy, no-store, HSTS (HTTPS'te).
- **Çıktı:** Dosya adı temizlenir (kontrol karakteri, Windows ayrılmış adları); html/svg/js/xml türleri `application/octet-stream` olarak indirilir.
- **Hata mesajları:** Ayrıntı sızdırmaz; parola, dosya adı veya içerik loglanmaz. Çerez/oturum kullanılmaz.
- **Harici istek yok:** Bootstrap ve logo yerelden sunulur; Google Fonts kaldırıldı (Ubuntu yazı tipi yoksa sistem yazı tipi kullanılır).

## Hâlâ sizin sorumluluğunuzda
- İnternete açarsanız HTTPS (reverse proxy) ve erişim kontrolü ekleyin; `127.0.0.1`'e bağlı çalışır.
- Zayıf/kısa parola kaba kuvvetle kırılabilir (dosya çevrimdışı kopyalanırsa hız sınırı koruma sağlamaz).
- Dosya yaklaşık boyutu (64 KiB'a yuvarlanmış) görünür kalır.
