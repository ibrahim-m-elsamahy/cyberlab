package com.ibrahim.cyberlab;

import android.app.Activity;
import android.content.ContentValues;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Base64;
import android.view.ViewGroup;
import android.webkit.JavascriptInterface;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

import android.content.SharedPreferences;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class MainActivity extends Activity {

    private static final int FILE_CHOOSER_REQUEST = 1001;

    /* --- Live sync: the web UI updates itself from the public repo ---
       Ibrahim talks to Rafai in chat, Rafai pushes a new web version to
       GitHub, and the app downloads it on next open. No reinstall.
       Only files from this exact repo are ever fetched, the previous
       version is kept until the new one validates, and user data
       (localStorage) is migrated once and then untouched. */
    /* jsDelivr first: raw.githubusercontent's CDN served a stale
       update.json to Ibrahim's phone (2026-12-19). Raw stays as
       fallback. Rafai purges jsDelivr after each push. */
    private static final String[] UPDATE_BASES = {
            "https://cdn.jsdelivr.net/gh/ibrahim-m-elsamahy/cyberlab@main/",
            "https://raw.githubusercontent.com/ibrahim-m-elsamahy/cyberlab/main/"
    };
    private static final String BUNDLED_WEB_VERSION = "1.5.1";
    private static final String[] WEB_FILES = {
            "index.html", "css/styles.css", "js/logic.js",
            "js/app.js", "icon.svg", "manifest.json"
    };

    private WebView webView;
    private boolean migrationPending = false;
    private boolean updateCheckRunning = false;
    private ValueCallback<Uri[]> fileChooserCallback;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().setStatusBarColor(Color.parseColor("#06110B"));
        getWindow().setNavigationBarColor(Color.parseColor("#06110B"));

        webView = new WebView(this);
        webView.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        webView.setBackgroundColor(Color.parseColor("#06110B"));

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setDatabaseEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setLoadWithOverviewMode(true);
        settings.setUseWideViewPort(true);
        settings.setMediaPlaybackRequiresUserGesture(true);

        webView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                if (migrationPending && url != null
                        && url.startsWith("file:///android_asset/")) {
                    migrationPending = false;
                    view.evaluateJavascript(
                            "(function(){try{return localStorage.getItem('cyberLabPhone.v1')||'';}"
                                    + "catch(e){return '';}})()",
                            new ValueCallback<String>() {
                                @Override
                                public void onReceiveValue(String value) {
                                    saveMigratedData(value);
                                    loadWebUi();
                                }
                            });
                }
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(request.getUrl());
            }

            @Override
            @SuppressWarnings("deprecation")
            public boolean shouldOverrideUrlLoading(WebView view, String url) {
                return handleUrl(Uri.parse(url));
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view,
                                             ValueCallback<Uri[]> filePathCallback,
                                             FileChooserParams fileChooserParams) {
                if (fileChooserCallback != null) {
                    fileChooserCallback.onReceiveValue(null);
                }
                fileChooserCallback = filePathCallback;

                Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                intent.putExtra(Intent.EXTRA_MIME_TYPES,
                        new String[]{"text/xml", "application/json", "text/plain", "*/*"});
                try {
                    startActivityForResult(
                            Intent.createChooser(intent, "اختر ملف الفحص أو النسخة الاحتياطية"),
                            FILE_CHOOSER_REQUEST);
                } catch (Exception e) {
                    fileChooserCallback = null;
                    return false;
                }
                return true;
            }
        });

        setContentView(webView);
        ensureWebUi();
        SharedPreferences prefs = getSharedPreferences("cyberlab", MODE_PRIVATE);
        if (!prefs.getBoolean("data_migrated", false)) {
            // One-time: read the old origin's localStorage, then switch
            // to the updatable web folder. Data itself never leaves
            // the phone.
            migrationPending = true;
            webView.loadUrl("file:///android_asset/index.html");
        } else if (savedInstanceState != null) {
            webView.restoreState(savedInstanceState);
        } else {
            loadWebUi();
        }
        checkForWebUpdate(false);
    }

    private boolean handleUrl(Uri uri) {
        if (uri == null) {
            return false;
        }
        String url = uri.toString();
        if (url.startsWith("file://")) {
            return false;
        }
        String scheme = uri.getScheme();
        if ("http".equals(scheme) || "https".equals(scheme)
                || "mailto".equals(scheme) || "tel".equals(scheme)) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, uri));
            } catch (Exception e) {
                Toast.makeText(this, "مش قادر أفتح اللينك ده", Toast.LENGTH_SHORT).show();
            }
            return true;
        }
        return false;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == FILE_CHOOSER_REQUEST && fileChooserCallback != null) {
            Uri[] results = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                results = new Uri[]{data.getData()};
            }
            fileChooserCallback.onReceiveValue(results);
            fileChooserCallback = null;
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (webView != null) {
            webView.saveState(outState);
        }
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (webView == null) {
            super.onBackPressed();
            return;
        }
        webView.evaluateJavascript(
                "(function(){return window.__clBack ? window.__clBack() : false;})()",
                new ValueCallback<String>() {
                    @Override
                    public void onReceiveValue(String value) {
                        if (!"true".equals(value)) {
                            MainActivity.super.onBackPressed();
                        }
                    }
                });
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    /**
     * Bridge between the page and Android: saving reports/backups to
     * Downloads, plus the vault's AES-256-GCM encryption with a
     * PBKDF2-HMAC-SHA256 derived key (150k iterations). The password
     * is only ever used in memory here and is never stored.
     */
    /* ---------- live sync engine ---------- */

    private File webDir() {
        return new File(getFilesDir(), "web");
    }

    private void ensureWebUi() {
        File index = new File(webDir(), "index.html");
        if (index.exists()) {
            return;
        }
        for (String name : WEB_FILES) {
            try {
                InputStream in = getAssets().open(name);
                File out = new File(webDir(), name);
                if (out.getParentFile() != null) {
                    out.getParentFile().mkdirs();
                }
                FileOutputStream fos = new FileOutputStream(out);
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) {
                    fos.write(buf, 0, n);
                }
                fos.close();
                in.close();
            } catch (Exception ignored) {
                // Bundled copy is best-effort; update check can refill.
            }
        }
        getSharedPreferences("cyberlab", MODE_PRIVATE).edit()
                .putString("web_version", BUNDLED_WEB_VERSION).apply();
    }

    private void loadWebUi() {
        File index = new File(webDir(), "index.html");
        if (index.exists()) {
            webView.loadUrl("file://" + index.getAbsolutePath());
        } else {
            webView.loadUrl("file:///android_asset/index.html");
        }
    }

    private void saveMigratedData(String jsValue) {
        try {
            String data = "";
            if (jsValue != null && jsValue.length() > 2
                    && !"null".equals(jsValue)) {
                // evaluateJavascript returns a JSON-quoted string.
                data = new org.json.JSONTokener(jsValue).nextValue().toString();
            }
            File out = new File(getFilesDir(), "migrated-data.json");
            FileOutputStream fos = new FileOutputStream(out);
            fos.write(data.getBytes(StandardCharsets.UTF_8));
            fos.close();
        } catch (Exception ignored) {
            // No old data: fresh start is fine.
        }
        getSharedPreferences("cyberlab", MODE_PRIVATE).edit()
                .putBoolean("data_migrated", true).apply();
    }

    private String[] resolveUpdateBases() {
        try {
            String json = fetchText(
                    "https://api.github.com/repos/ibrahim-m-elsamahy/"
                            + "cyberlab/commits/main");
            java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("\"sha\"\\s*:\\s*\"([0-9a-f]{40})\"")
                    .matcher(json);
            if (m.find()) {
                return new String[]{
                        "https://raw.githubusercontent.com/"
                                + "ibrahim-m-elsamahy/cyberlab/"
                                + m.group(1) + "/",
                        UPDATE_BASES[0], UPDATE_BASES[1]
                };
            }
        } catch (Exception ignored) {
            // API unavailable/rate-limited: mirrors below still work.
        }
        return UPDATE_BASES;
    }

    private String fetchFromBases(String[] bases, String path) throws Exception {
        Exception last = null;
        for (String base : bases) {
            try {
                return fetchText(base + path + "?t="
                        + System.currentTimeMillis());
            } catch (Exception e) {
                last = e;
            }
        }
        throw last != null ? last : new Exception("no update source");
    }

    private String fetchText(String url) throws Exception {
        HttpURLConnection conn =
                (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(10000);
        conn.setReadTimeout(30000);
        conn.setRequestProperty("Cache-Control", "no-cache");
            conn.setRequestProperty("User-Agent", "CyberLab-Android");
        try {
            if (conn.getResponseCode() != 200) {
                throw new Exception("HTTP " + conn.getResponseCode());
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(
                    conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
            }
            reader.close();
            return sb.toString();
        } finally {
            conn.disconnect();
        }
    }

    private void writeText(File file, String text) throws Exception {
        if (file.getParentFile() != null) {
            file.getParentFile().mkdirs();
        }
        FileOutputStream fos = new FileOutputStream(file);
        fos.write(text.getBytes(StandardCharsets.UTF_8));
        fos.close();
    }

    private void deleteRecursive(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        File[] kids = file.listFiles();
        if (kids != null) {
            for (File kid : kids) {
                deleteRecursive(kid);
            }
        }
        file.delete();
    }

    /** Check GitHub for a newer web UI; swap it in atomically. */
    private void checkForWebUpdate(final boolean manual) {
        if (updateCheckRunning) {
            return;
        }
        updateCheckRunning = true;
        new Thread(new Runnable() {
            @Override
            public void run() {
                String message = null;
                boolean updated = false;
                try {
                    String[] bases = resolveUpdateBases();
                    String manifest = fetchFromBases(bases, "update.json");
                    JSONObject info = new JSONObject(manifest);
                    String remote = info.optString("version", "");
                    String notes = info.optString("notes", "");
                    SharedPreferences prefs =
                            getSharedPreferences("cyberlab", MODE_PRIVATE);
                    String current = prefs.getString(
                            "web_version", BUNDLED_WEB_VERSION);
                    if (remote.isEmpty() || remote.equals(current)) {
                        if (manual) {
                            message = "انت على آخر نسخة (" + current + ") ✅";
                        }
                    } else {
                        File staging = new File(getFilesDir(), "web_new");
                        deleteRecursive(staging);
                        for (String name : WEB_FILES) {
                            String body = fetchFromBases(bases, name);
                            if (body.length() < 50) {
                                throw new Exception("short file " + name);
                            }
                            writeText(new File(staging, name), body);
                        }
                        BufferedReader idxReader = new BufferedReader(
                                new InputStreamReader(new FileInputStream(
                                        new File(staging, "index.html")),
                                        StandardCharsets.UTF_8));
                        StringBuilder idxSb = new StringBuilder();
                        String idxLine;
                        while ((idxLine = idxReader.readLine()) != null) {
                            idxSb.append(idxLine);
                        }
                        idxReader.close();
                        if (!idxSb.toString().contains("CyberLab")) {
                            throw new Exception("bad index");
                        }
                        File old = new File(getFilesDir(), "web_old");
                        deleteRecursive(old);
                        webDir().renameTo(old);
                        if (!staging.renameTo(webDir())) {
                            old.renameTo(webDir());
                            throw new Exception("swap failed");
                        }
                        deleteRecursive(old);
                        prefs.edit().putString("web_version", remote).apply();
                        updated = true;
                        message = "وصل تحديث جديد من رفاعي 🎉 نسخة " + remote
                                + (notes.isEmpty() ? "" : "\n" + notes);
                    }
                } catch (Exception e) {
                    if (manual) {
                        message = "مش قادر أوصل لـ GitHub دلوقت، "
                                + "اتأكد من النت وجرّب تاني";
                    }
                }
                updateCheckRunning = false;
                final String fMessage = message;
                final boolean fUpdated = updated;
                if (fMessage != null) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            Toast.makeText(MainActivity.this, fMessage,
                                    Toast.LENGTH_LONG).show();
                            if (fUpdated) {
                                loadWebUi();
                            }
                        }
                    });
                }
            }
        }).start();
    }


    public class AndroidBridge {

        @JavascriptInterface
        public void saveFile(String filename, String content) {
            final String safeName = sanitizeFilename(filename);
            final String text = content == null ? "" : content;
            new Thread(new Runnable() {
                @Override
                public void run() {
                    final boolean ok = writeToDownloads(safeName, text);
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            Toast.makeText(
                                    MainActivity.this,
                                    ok ? "اتحفظ في Downloads: " + safeName
                                       : "معرفتش أحفظ الملف، جرّب تاني",
                                    Toast.LENGTH_LONG).show();
                        }
                    });
                }
            }).start();
        }

        @JavascriptInterface
        public String vaultEncrypt(String password, String plaintext) {
            try {
                SecureRandom random = new SecureRandom();
                byte[] salt = new byte[16];
                byte[] iv = new byte[12];
                random.nextBytes(salt);
                random.nextBytes(iv);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, deriveKey(password, salt),
                        new GCMParameterSpec(128, iv));
                byte[] data = cipher.doFinal(
                        (plaintext == null ? "" : plaintext).getBytes(StandardCharsets.UTF_8));
                JSONObject out = new JSONObject();
                out.put("salt", Base64.encodeToString(salt, Base64.NO_WRAP));
                out.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
                out.put("data", Base64.encodeToString(data, Base64.NO_WRAP));
                return out.toString();
            } catch (Exception e) {
                return "";
            }
        }

        @JavascriptInterface
        public String vaultDecrypt(String password, String saltB64, String ivB64, String dataB64) {
            try {
                byte[] salt = Base64.decode(saltB64, Base64.NO_WRAP);
                byte[] iv = Base64.decode(ivB64, Base64.NO_WRAP);
                byte[] data = Base64.decode(dataB64, Base64.NO_WRAP);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, deriveKey(password, salt),
                        new GCMParameterSpec(128, iv));
                return new String(cipher.doFinal(data), StandardCharsets.UTF_8);
            } catch (Exception e) {
                return "";
            }
        }

        /**
         * HTTP request for the laptop link (CyberLab Link on the same
         * Wi-Fi). Runs on a background thread; the result comes back
         * through window.__clHttp(id, status, body). Status 0 means
         * the laptop could not be reached at all.
         */
        @JavascriptInterface
        public void httpRequest(final String id, final String url,
                                final String method, final String token,
                                final String body) {
            new Thread(new Runnable() {
                @Override
                public void run() {
                    int status = 0;
                    String text = "";
                    HttpURLConnection conn = null;
                    try {
                        conn = (HttpURLConnection) new URL(url).openConnection();
                        conn.setRequestMethod(method == null ? "GET" : method);
                        conn.setConnectTimeout(8000);
                        conn.setReadTimeout(660000);
                        if (token != null && !token.isEmpty()) {
                            conn.setRequestProperty("X-CyberLab-Token", token);
                        }
                        if (body != null && !body.isEmpty()) {
                            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                            conn.setDoOutput(true);
                            conn.setRequestProperty("Content-Type", "application/json");
                            conn.setRequestProperty("Content-Length",
                                    String.valueOf(bytes.length));
                            OutputStream out = conn.getOutputStream();
                            out.write(bytes);
                            out.close();
                        }
                        status = conn.getResponseCode();
                        InputStream in = status >= 400
                                ? conn.getErrorStream() : conn.getInputStream();
                        if (in != null) {
                            BufferedReader reader = new BufferedReader(
                                    new InputStreamReader(in, StandardCharsets.UTF_8));
                            StringBuilder sb = new StringBuilder();
                            String line;
                            while ((line = reader.readLine()) != null) {
                                sb.append(line).append('\n');
                            }
                            reader.close();
                            text = sb.toString();
                        }
                    } catch (Exception e) {
                        status = 0;
                        text = e.getClass().getSimpleName();
                    } finally {
                        if (conn != null) {
                            conn.disconnect();
                        }
                    }
                    final int fStatus = status;
                    final String js = "window.__clHttp && window.__clHttp("
                            + JSONObject.quote(id == null ? "" : id) + ","
                            + fStatus + ","
                            + JSONObject.quote(text) + ")";
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (webView != null) {
                                webView.evaluateJavascript(js, null);
                            }
                        }
                    });
                }
            }).start();
        }


        @JavascriptInterface
        public String getWebVersion() {
            return getSharedPreferences("cyberlab", MODE_PRIVATE)
                    .getString("web_version", BUNDLED_WEB_VERSION);
        }

        @JavascriptInterface
        public void checkForUpdates() {
            checkForWebUpdate(true);
        }

        @JavascriptInterface
        public String getMigratedData() {
            try {
                File in = new File(getFilesDir(), "migrated-data.json");
                if (!in.exists()) {
                    return "";
                }
                BufferedReader reader = new BufferedReader(new InputStreamReader(
                        new FileInputStream(in), StandardCharsets.UTF_8));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = reader.readLine()) != null) {
                    sb.append(line);
                }
                reader.close();
                return sb.toString();
            } catch (Exception e) {
                return "";
            }
        }

        private SecretKeySpec deriveKey(String password, byte[] salt) throws Exception {
            PBEKeySpec spec = new PBEKeySpec(
                    (password == null ? "" : password).toCharArray(), salt, 150000, 256);
            byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            return new SecretKeySpec(key, "AES");
        }

        private String sanitizeFilename(String filename) {
            String name = filename == null ? "" : filename.trim();
            name = name.replaceAll("[^A-Za-z0-9._-]", "_");
            name = name.replaceAll("^\\.+", "");
            if (name.isEmpty()) {
                name = "cyberlab-file.txt";
            }
            if (name.length() > 100) {
                name = name.substring(0, 100);
            }
            return name;
        }

        private boolean writeToDownloads(String name, String text) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            String mime = name.endsWith(".json") ? "application/json"
                    : name.endsWith(".md") ? "text/markdown" : "text/plain";
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    ContentValues values = new ContentValues();
                    values.put(MediaStore.Downloads.DISPLAY_NAME, name);
                    values.put(MediaStore.Downloads.MIME_TYPE, mime);
                    values.put(MediaStore.Downloads.RELATIVE_PATH,
                            Environment.DIRECTORY_DOWNLOADS);
                    values.put(MediaStore.Downloads.IS_PENDING, 1);
                    Uri uri = getContentResolver().insert(
                            MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                    if (uri == null) {
                        return false;
                    }
                    try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                        if (out == null) {
                            return false;
                        }
                        out.write(bytes);
                    }
                    values.clear();
                    values.put(MediaStore.Downloads.IS_PENDING, 0);
                    getContentResolver().update(uri, values, null, null);
                    return true;
                } else {
                    File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
                    if (dir == null) {
                        return false;
                    }
                    if (!dir.exists()) {
                        dir.mkdirs();
                    }
                    try (FileOutputStream out = new FileOutputStream(new File(dir, name))) {
                        out.write(bytes);
                    }
                    return true;
                }
            } catch (Exception e) {
                return false;
            }
        }
    }
}
