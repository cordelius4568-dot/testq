# Sayısal Dosya Şifreleme

İki parça, aynı WASM modül biçimini kullanır ve birbirinin dosyasını çözer:

| Klasör | Ne | Çalıştığı yer |
|---|---|---|
| `testnet/` | Flask web uygulaması (şifrele/çöz, canlı günlük, WAMR ile çözme) | sunucu / Termux |
| `android/` | Android uygulaması (WebView + WebAssembly, tamamen çevrimdışı) | telefon |
| `tools/` | Çözücü WASM parçalarını dışa aktarma ve uyumluluk testleri | CI / geliştirme |

## Android APK'sını GitHub'da derleme (workflow_dispatch)

1. Bu klasörün içeriğini GitHub deponuza yükleyin (`.github/workflows/android-apk.yml` depo kökünde olmalı).
2. GitHub'da **Actions → Android APK → Run workflow** deyin. İsteğe bağlı: *Derleme türü* (`debug`/`release`) ve *Sürüm adı*.
3. İş bitince (yaklaşık 5-10 dk) çalıştırma sayfasının altındaki **Artifacts** bölümünden `SayisalSifreleme-apk` dosyasını indirin (zip içinde `.apk` vardır).
4. APK'yı telefonda açın; "bilinmeyen kaynaklardan yükleme" izni isteyebilir.

Her derlemenin `versionCode` değeri çalıştırma numarasıdır; debug ve release aynı anahtarla imzalandığı için yeni APK eskisinin üzerine **güncelleme olarak** kurulur.

Workflow adımları: çözücüyü Python derleyicisiyle WebAssembly'ye derle → (isteğe bağlı) JS↔Python uyumluluk testleri → JDK 17 + Android SDK 34 + Gradle 8.9 → APK → imza doğrulama → artifact.

## Android uygulaması nasıl çalışır?

- Arayüz ve motor `android/app/src/main/assets/www/` içindeki HTML/JS'tir; uygulama bunu WebView'da (Chrome/V8) çalıştırır.
- Modül, `tools/export_wasm_parts.py`'nin ürettiği `codeparts.json`'dan (testnet'teki Python derleyicisinin çıktısı) JavaScript ile birleştirilir; **sunucudaki biçimin aynısıdır** (v1/v2: wasm32, v3: Wasm 3.0 memory64). Telefonda şifrelediğiniz dosyayı sunucuda WAMR ile, sunucuda şifrelediğinizi telefonda çözebilirsiniz.
- scrypt ve AES-GCM çözme, modülün kendi WASM kodudur ve WebView'ın WebAssembly motorunda (JIT) çalışır; sunucudaki yorumlayıcıdan çok daha hızlıdır. Parola ve düz veri sayfa belleğinde kalır, işlem bitince bırakılır.
- Uygulamada **INTERNET izni yoktur**: ağa çıkamaz. Yüklenen modül çalıştırılmadan önce kanonik biçime karşı doğrulanır (yalnızca kendi derlediğimiz kod çalışır).
- Sonuçlar **İndirilenler/SayisalSifre** klasörüne yazılır (Android 10+, ek izin gerekmez).
- Canlı günlük (derleme, scrypt, GHASH/CTR ilerlemesi) uygulamada da akar.

### Sınırlar
- Android 10 (API 29) ve üzeri.
- Dosya cihaz belleğine okunur; çok büyük dosyalar telefon RAM'i ile sınırlıdır (WebView'ın tek ArrayBuffer sınırı pratikte ~1-2 GiB).
- 64-bit (memory64) modülleri çözmek için güncel **Android System WebView / Chrome (≥ 133)** gerekir; yoksa uygulama açıkça uyarır. Şifreleme "Otomatik" modda 32-bit modül üretir.
- Eski `.txt` (v1-v3 TXT) biçimi Android uygulamasında desteklenmez; yalnızca `.wasm`.
- İmza anahtarı (`android/app/app-signing.keystore`, şifre `android`) depoda herkese açıktır: kişisel/yan yükleme için yeterlidir; mağaza dağıtımı için kendi anahtarınızı kullanın.
- Derleme GitHub'da yapıldığı için yerel Android Studio gerekmez; ancak bu proje yazıldığı ortamda gerçek cihazda/CI'da çalıştırılamadı: JS motoru ve arayüz akışı Node'da testle doğrulandı, Gradle/Java kısmı ilk CI çalıştırmasında doğrulanacaktır. Hata olursa Actions günlüğünü paylaşın.

## Yerel testler
```sh
pip install cryptography
python3 tools/export_wasm_parts.py     # codeparts.json'u yeniden üretir
python3 tools/interop_test.py          # JS <-> Python (32/64-bit, kurcalama, >4 GiB başlık)
node tools/test_ui_smoke.js            # arayüz akışı (sahte DOM + sahte Android köprüsü)
```
Web uygulaması için `testnet/README.md`'ye bakın.
