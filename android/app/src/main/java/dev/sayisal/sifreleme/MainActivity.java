package dev.sayisal.sifreleme;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ContentValues;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import androidx.webkit.WebViewAssetLoader;

import java.io.IOException;
import java.io.OutputStream;

/**
 * Tüm arayüz ve şifreleme motoru assets/www içindeki HTML/JS'tir ve cihazdaki WebView'da (V8) çalışır.
 * Bu sınıf yalnızca: WebView'ı güvenli biçimde kurar, dosya seçiciyi açar ve sonucu İndirilenler'e yazar.
 * Uygulamanın INTERNET izni yoktur; sayfa https://appassets.androidplatform.net sanal adresinden yerel olarak sunulur.
 */
public class MainActivity extends Activity {

    private static final int REQ_PICK_FILE = 1001;
    private static final String HOST = "appassets.androidplatform.net";
    private static final String SAVE_DIR = "SayisalSifre";

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;

    // Devam eden kayıt (köprü çağrıları sırayla, arka plan iş parçacığından gelir)
    private final Object saveLock = new Object();
    private Uri saveUri;
    private OutputStream saveStream;
    private String saveName;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        webView = new WebView(this);
        setContentView(webView);

        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(false);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);          // dosya seçiciden gelen content:// dosyalarını okumak için
        s.setSupportMultipleWindows(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setBuiltInZoomControls(false);

        final WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .setDomain(HOST)
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(this))
                .build();

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return assetLoader.shouldInterceptRequest(request.getUrl());
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                // yalnızca kendi sanal adresimiz; başka her şey engellenir
                return !HOST.equals(request.getUrl().getHost());
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (filePathCallback != null) {
                    filePathCallback.onReceiveValue(null);
                }
                filePathCallback = callback;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                try {
                    startActivityForResult(intent, REQ_PICK_FILE);
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
                return true;
            }
        });

        webView.addJavascriptInterface(new Bridge(), "Android");
        webView.loadUrl("https://" + HOST + "/assets/www/index.html");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_PICK_FILE) {
            if (filePathCallback != null) {
                filePathCallback.onReceiveValue(
                        WebChromeClient.FileChooserParams.parseResult(resultCode, data));
                filePathCallback = null;
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    @Override
    protected void onDestroy() {
        synchronized (saveLock) {
            abortSaveLocked();
        }
        if (webView != null) {
            webView.removeJavascriptInterface("Android");
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    /** Yarım kalan kaydı kapatır ve silinmesi için işaretli dosyayı kaldırır. */
    private void abortSaveLocked() {
        if (saveStream != null) {
            try {
                saveStream.close();
            } catch (IOException ignored) {
                // kapatma hatası önemsiz
            }
            saveStream = null;
        }
        if (saveUri != null) {
            try {
                getContentResolver().delete(saveUri, null, null);
            } catch (Exception ignored) {
                // silinemediyse IS_PENDING dosyası sistem tarafından temizlenir
            }
            saveUri = null;
        }
        saveName = null;
    }

    /** JavaScript'in çağırdığı köprü: sonucu İndirilenler/SayisalSifre klasörüne parça parça yazar. */
    public class Bridge {

        @JavascriptInterface
        public boolean beginSave(String name, String mime) {
            synchronized (saveLock) {
                abortSaveLocked();
                try {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                    values.put(MediaStore.MediaColumns.MIME_TYPE,
                            (mime == null || mime.isEmpty()) ? "application/octet-stream" : mime);
                    values.put(MediaStore.MediaColumns.RELATIVE_PATH,
                            Environment.DIRECTORY_DOWNLOADS + "/" + SAVE_DIR);
                    values.put(MediaStore.MediaColumns.IS_PENDING, 1);
                    Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (uri == null) {
                        return false;
                    }
                    OutputStream out = getContentResolver().openOutputStream(uri);
                    if (out == null) {
                        getContentResolver().delete(uri, null, null);
                        return false;
                    }
                    saveUri = uri;
                    saveStream = out;
                    saveName = name;
                    return true;
                } catch (Exception e) {
                    abortSaveLocked();
                    return false;
                }
            }
        }

        @JavascriptInterface
        public boolean writeChunk(String base64) {
            synchronized (saveLock) {
                if (saveStream == null) {
                    return false;
                }
                try {
                    saveStream.write(Base64.decode(base64, Base64.DEFAULT));
                    return true;
                } catch (Exception e) {
                    abortSaveLocked();
                    return false;
                }
            }
        }

        @JavascriptInterface
        public String endSave() {
            synchronized (saveLock) {
                if (saveStream == null || saveUri == null) {
                    return "";
                }
                try {
                    saveStream.close();
                    saveStream = null;
                    ContentValues done = new ContentValues();
                    done.put(MediaStore.MediaColumns.IS_PENDING, 0);
                    getContentResolver().update(saveUri, done, null, null);
                    String shown = saveName;
                    try (Cursor c = getContentResolver().query(saveUri,
                            new String[]{MediaStore.MediaColumns.DISPLAY_NAME}, null, null, null)) {
                        if (c != null && c.moveToFirst()) {
                            shown = c.getString(0);     // aynı ad varsa sistem "(1)" ekleyebilir
                        }
                    }
                    saveUri = null;
                    saveName = null;
                    return "İndirilenler/" + SAVE_DIR + "/" + shown;
                } catch (Exception e) {
                    abortSaveLocked();
                    return "";
                }
            }
        }

        @JavascriptInterface
        public void abortSave() {
            synchronized (saveLock) {
                abortSaveLocked();
            }
        }

        /** İşlem sürerken ekranın kapanmasını engeller (uzun scrypt/çözme için). */
        @JavascriptInterface
        public void keepAwake(final boolean on) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    if (on) {
                        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    } else {
                        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    }
                }
            });
        }
    }
}
