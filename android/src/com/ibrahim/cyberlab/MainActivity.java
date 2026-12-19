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
import android.webkit.CookieManager;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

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
    private static final String BUNDLED_WEB_VERSION = "2.15.1";
    /* ECDSA P-256 public key for signed web sync updates. The private
       key lives outside the public repo; GitHub/CDN compromise alone
       cannot forge an update this APK will install. */
    private static final String UPDATE_PUBLIC_KEY_B64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAElf8e8pD4lnhXa1hm/xrZAxZwrSgo+oyFL33D8TpXWDzEuOs5B5nEDzV7IFNH91Ln3i8y4rGZtb6jClqQHmi0RA==";
    private static final String SUPABASE_URL =
            "https://ielgxaigvvcvnefszllo.supabase.co";
    private static final String SUPABASE_PUBLISHABLE_KEY =
            "sb_publishable_MOwSWw5ovTqybEUHVtVXRQ_ld1GsMKG";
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
        settings.setDatabaseEnabled(false);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSafeBrowsingEnabled(true);
        CookieManager.getInstance().setAcceptCookie(false);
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
            return true;
        }
        String url = uri.toString();
        String scheme = uri.getScheme();
        if ("file".equals(scheme)) {
            String path = uri.getPath() == null ? "" : uri.getPath();
            boolean ownWeb = path.startsWith(webDir().getAbsolutePath() + "/");
            boolean bundled = url.startsWith("file:///android_asset/");
            return !(ownWeb || bundled);
        }
        if ("https".equals(scheme) || "mailto".equals(scheme)
                || "tel".equals(scheme)) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, uri));
            } catch (Exception e) {
                Toast.makeText(this, "مش قادر أفتح اللينك ده", Toast.LENGTH_SHORT).show();
            }
            return true;
        }
        return true; // Block http and unknown schemes inside the WebView.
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

    private int compareVersions(String a, String b) {
        String[] pa = String.valueOf(a).split("\\.");
        String[] pb = String.valueOf(b).split("\\.");
        for (int i = 0; i < 3; i++) {
            int va = i < pa.length ? parseVersionPart(pa[i]) : 0;
            int vb = i < pb.length ? parseVersionPart(pb[i]) : 0;
            if (va != vb) return va < vb ? -1 : 1;
        }
        return 0;
    }

    private int parseVersionPart(String part) {
        try {
            return Math.max(0, Integer.parseInt(part.replaceAll("[^0-9].*$", "")));
        } catch (Exception e) {
            return 0;
        }
    }

    private void copyBundledWebUi() {
        File staging = new File(getFilesDir(), "web_bundled");
        deleteRecursive(staging);
        try {
            for (String name : WEB_FILES) {
                InputStream in = getAssets().open(name);
                File out = new File(staging, name);
                if (out.getParentFile() != null) out.getParentFile().mkdirs();
                FileOutputStream fos = new FileOutputStream(out);
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) fos.write(buf, 0, n);
                fos.close();
                in.close();
            }
            File old = new File(getFilesDir(), "web_old");
            deleteRecursive(old);
            if (webDir().exists() && !webDir().renameTo(old)) {
                throw new Exception("cannot stage bundled UI");
            }
            if (!staging.renameTo(webDir())) {
                if (old.exists()) old.renameTo(webDir());
                throw new Exception("cannot install bundled UI");
            }
            deleteRecursive(old);
            getSharedPreferences("cyberlab", MODE_PRIVATE).edit()
                    .putString("web_version", BUNDLED_WEB_VERSION).commit();
        } catch (Exception ignored) {
            deleteRecursive(staging);
        }
    }

    private void ensureWebUi() {
        SharedPreferences prefs = getSharedPreferences("cyberlab", MODE_PRIVATE);
        String current = prefs.getString("web_version", "");
        boolean complete = true;
        for (String name : WEB_FILES) {
            File f = new File(webDir(), name);
            if (!f.exists() || f.length() < 20) complete = false;
        }
        if (!complete || compareVersions(BUNDLED_WEB_VERSION, current) > 0) {
            copyBundledWebUi();
        }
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
                data = new org.json.JSONTokener(jsValue).nextValue().toString();
            }
            if (data.length() > 5000000) data = "";
            File out = new File(getFilesDir(), "migrated-data.json");
            FileOutputStream fos = new FileOutputStream(out);
            fos.write(data.getBytes(StandardCharsets.UTF_8));
            fos.close();
        } catch (Exception ignored) {
        }
        getSharedPreferences("cyberlab", MODE_PRIVATE).edit()
                .putBoolean("data_migrated", true).commit();
    }

    private String[] resolveUpdateBases() {
        try {
            String json = fetchText(
                    "https://api.github.com/repos/ibrahim-m-elsamahy/"
                            + "cyberlab/commits/main", 262144);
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
        }
        return UPDATE_BASES;
    }

    private byte[] fetchBytes(String url, int maxBytes) throws Exception {
        HttpURLConnection conn =
                (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(10000);
        conn.setReadTimeout(30000);
        conn.setInstanceFollowRedirects(false);
        conn.setRequestProperty("Cache-Control", "no-cache");
        conn.setRequestProperty("User-Agent", "CyberLab-Android");
        try {
            if (conn.getResponseCode() != 200) {
                throw new Exception("HTTP " + conn.getResponseCode());
            }
            InputStream in = conn.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                if (out.size() + n > maxBytes) {
                    throw new Exception("update file too large");
                }
                out.write(buf, 0, n);
            }
            in.close();
            return out.toByteArray();
        } finally {
            conn.disconnect();
        }
    }

    private String fetchText(String url, int maxBytes) throws Exception {
        return new String(fetchBytes(url, maxBytes), StandardCharsets.UTF_8);
    }

    private String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private boolean verifyUpdateSignature(JSONObject info, String version)
            throws Exception {
        JSONObject files = info.optJSONObject("files");
        String signatureB64 = info.optString("signature", "");
        if (files == null || signatureB64.isEmpty()) return false;
        List<String> names = Arrays.asList(WEB_FILES);
        Collections.sort(names);
        StringBuilder canonical = new StringBuilder(version).append('\n');
        for (String name : names) {
            String hash = files.optString(name, "");
            if (!hash.matches("[0-9a-f]{64}")) return false;
            canonical.append(name).append(':').append(hash).append('\n');
        }
        PublicKey key = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Base64.decode(
                        UPDATE_PUBLIC_KEY_B64, Base64.DEFAULT)));
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(key);
        verifier.update(canonical.toString().getBytes(StandardCharsets.UTF_8));
        return verifier.verify(Base64.decode(signatureB64, Base64.DEFAULT));
    }

    private void writeBytes(File file, byte[] data) throws Exception {
        if (file.getParentFile() != null) file.getParentFile().mkdirs();
        FileOutputStream fos = new FileOutputStream(file);
        fos.write(data);
        fos.close();
    }

    private void deleteRecursive(File file) {
        if (file == null || !file.exists()) return;
        File[] kids = file.listFiles();
        if (kids != null) {
            for (File kid : kids) deleteRecursive(kid);
        }
        file.delete();
    }

    /** Download only a newer, signed, hash-verified web bundle. All
        files in one attempt come from the same base; a stale or mixed
        CDN response can never partially install. */
    private void checkForWebUpdate(final boolean manual) {
        if (updateCheckRunning) return;
        updateCheckRunning = true;
        new Thread(new Runnable() {
            @Override
            public void run() {
                String message = null;
                boolean updated = false;
                try {
                    SharedPreferences prefs =
                            getSharedPreferences("cyberlab", MODE_PRIVATE);
                    String current = prefs.getString(
                            "web_version", BUNDLED_WEB_VERSION);
                    Exception last = null;
                    boolean sawCurrent = false;
                    for (String base : resolveUpdateBases()) {
                        try {
                            String manifest = fetchText(
                                    base + "update.json?t="
                                            + System.currentTimeMillis(),
                                    262144);
                            JSONObject info = new JSONObject(manifest);
                            String remote = info.optString("version", "");
                            String notes = info.optString("notes", "");
                            if (!remote.matches("[0-9]+\\.[0-9]+\\.[0-9]+")) {
                                throw new Exception("bad version");
                            }
                            if (compareVersions(remote, current) <= 0) {
                                sawCurrent = true;
                                continue;
                            }
                            if (!verifyUpdateSignature(info, remote)) {
                                throw new Exception("bad update signature");
                            }
                            JSONObject hashes = info.getJSONObject("files");
                            File staging = new File(getFilesDir(), "web_new");
                            deleteRecursive(staging);
                            int total = 0;
                            for (String name : WEB_FILES) {
                                byte[] body = fetchBytes(
                                        base + name + "?t="
                                                + System.currentTimeMillis(),
                                        2097152);
                                total += body.length;
                                if (body.length < 20 || total > 6291456) {
                                    throw new Exception("bad update size");
                                }
                                if (!sha256Hex(body).equals(
                                        hashes.optString(name, ""))) {
                                    throw new Exception("hash mismatch " + name);
                                }
                                writeBytes(new File(staging, name), body);
                            }
                            byte[] indexBytes = new byte[(int) Math.min(
                                    262144, new File(staging, "index.html")
                                            .length())];
                            FileInputStream idxIn = new FileInputStream(
                                    new File(staging, "index.html"));
                            int idxRead = idxIn.read(indexBytes);
                            idxIn.close();
                            String index = new String(indexBytes, 0,
                                    Math.max(0, idxRead),
                                    StandardCharsets.UTF_8);
                            if (!index.contains("CyberLab")) {
                                throw new Exception("bad index");
                            }
                            File old = new File(getFilesDir(), "web_old");
                            deleteRecursive(old);
                            if (webDir().exists()
                                    && !webDir().renameTo(old)) {
                                throw new Exception("swap failed");
                            }
                            if (!staging.renameTo(webDir())) {
                                if (old.exists()) old.renameTo(webDir());
                                throw new Exception("swap failed");
                            }
                            deleteRecursive(old);
                            prefs.edit().putString("web_version", remote)
                                    .commit();
                            updated = true;
                            message = "وصل تحديث موقّع ومتحقق منه 🎉 نسخة "
                                    + remote
                                    + (notes.isEmpty() ? "" : "\n" + notes);
                            break;
                        } catch (Exception e) {
                            last = e;
                        }
                    }
                    if (!updated && manual) {
                        message = sawCurrent
                            ? "انت على آخر نسخة (" + current + ") ✅"
                            : "التحديث ما عدّاش التحقق أو الشبكة مش متاحة، ونسختك الحالية زي ما هي";
                    }
                    if (!updated && !sawCurrent && last != null && manual) {
                        // Message above already explains without leaking detail.
                    }
                } catch (Exception e) {
                    if (manual) {
                        message = "التحديث ما عدّاش التحقق، ونسختك الحالية زي ما هي";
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
                            if (fUpdated) loadWebUi();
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
            if (text.length() > 5000000) {
                Toast.makeText(MainActivity.this, "الملف كبير قوي للحفظ الآمن",
                        Toast.LENGTH_LONG).show();
                return;
            }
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
            return vaultEncryptV2(password, plaintext, 150000);
        }

        @JavascriptInterface
        public String vaultEncryptV2(String password, String plaintext,
                                     int iterations) {
            try {
                int rounds = Math.min(2000000, Math.max(100000, iterations));
                SecureRandom random = new SecureRandom();
                byte[] salt = new byte[16];
                byte[] iv = new byte[12];
                random.nextBytes(salt);
                random.nextBytes(iv);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE,
                        deriveKey(password, salt, rounds),
                        new GCMParameterSpec(128, iv));
                byte[] data = cipher.doFinal(
                        (plaintext == null ? "" : plaintext)
                                .getBytes(StandardCharsets.UTF_8));
                JSONObject out = new JSONObject();
                out.put("salt", Base64.encodeToString(salt, Base64.NO_WRAP));
                out.put("iv", Base64.encodeToString(iv, Base64.NO_WRAP));
                out.put("data", Base64.encodeToString(data, Base64.NO_WRAP));
                out.put("iterations", rounds);
                return out.toString();
            } catch (Exception e) {
                return "";
            }
        }

        @JavascriptInterface
        public String vaultDecrypt(String password, String saltB64,
                                   String ivB64, String dataB64) {
            return vaultDecryptV2(password, saltB64, ivB64, dataB64, 150000);
        }

        @JavascriptInterface
        public String vaultDecryptV2(String password, String saltB64,
                                     String ivB64, String dataB64,
                                     int iterations) {
            try {
                int rounds = Math.min(2000000, Math.max(100000, iterations));
                byte[] salt = Base64.decode(saltB64, Base64.NO_WRAP);
                byte[] iv = Base64.decode(ivB64, Base64.NO_WRAP);
                byte[] data = Base64.decode(dataB64, Base64.NO_WRAP);
                if (salt.length < 12 || salt.length > 64 || iv.length != 12
                        || data.length > 5000000) return "";
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE,
                        deriveKey(password, salt, rounds),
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
                        URL target = new URL(url);
                        String path = target.getPath();
                        String verb = method == null ? "GET" : method;
                        if (!"http".equals(target.getProtocol())
                                || !isPrivateHost(target.getHost())
                                || target.getPort() < 1
                                || target.getPort() > 65535
                                || !("/ping".equals(path)
                                    || "/scan".equals(path)
                                    || "/last".equals(path))
                                || !("GET".equals(verb)
                                    || "POST".equals(verb))
                                || (body != null && body.length() > 16384)
                                || (token != null && token.length() > 128)) {
                            throw new Exception("blocked laptop request");
                        }
                        conn = (HttpURLConnection) target.openConnection();
                        conn.setRequestMethod(verb);
                        conn.setConnectTimeout(8000);
                        conn.setReadTimeout(330000);
                        conn.setInstanceFollowRedirects(false);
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
                            ByteArrayOutputStream out = new ByteArrayOutputStream();
                            byte[] buf = new byte[8192];
                            int n;
                            while ((n = in.read(buf)) > 0) {
                                if (out.size() + n > 10485760) {
                                    throw new Exception("response too large");
                                }
                                out.write(buf, 0, n);
                            }
                            in.close();
                            text = new String(out.toByteArray(),
                                    StandardCharsets.UTF_8);
                        }
                    } catch (Exception e) {
                        status = 0;
                        text = e.getClass().getSimpleName();
                    } finally {
                        if (conn != null) conn.disconnect();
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

        private boolean isPrivateHost(String host) {
            if (host == null || host.isEmpty()) return false;
            if (host.endsWith(".local")) return true;
            String[] parts = host.split("\\.");
            if (parts.length != 4) return false;
            int[] o = new int[4];
            try {
                for (int i = 0; i < 4; i++) {
                    o[i] = Integer.parseInt(parts[i]);
                    if (o[i] < 0 || o[i] > 255) return false;
                }
            } catch (Exception e) {
                return false;
            }
            return o[0] == 10 || o[0] == 127
                    || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
                    || (o[0] == 192 && o[1] == 168)
                    || (o[0] == 169 && o[1] == 254)
                    || (o[0] == 100 && o[1] >= 64 && o[1] <= 127);
        }

        @JavascriptInterface
        public void ackMigratedData() {
            File in = new File(getFilesDir(), "migrated-data.json");
            if (in.exists()) in.delete();
        }

        /* Refresh token stays native: encrypted with an Android
           Keystore AES-GCM key, never returned to JavaScript. Native
           refresh calls only the hard-coded Supabase host and returns
           the short-lived access token + public user fields. */
        @JavascriptInterface
        public void secureSetSession(String refreshToken, String userJson) {
            try {
                if (refreshToken == null || refreshToken.isEmpty()
                        || refreshToken.length() > 4096) return;
                JSONObject user = new JSONObject(userJson == null ? "{}" : userJson);
                JSONObject cleanUser = new JSONObject();
                cleanUser.put("id", user.optString("id", ""));
                cleanUser.put("email", user.optString("email", ""));
                if (cleanUser.getString("id").isEmpty()
                        || cleanUser.getString("email").isEmpty()) return;
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, sessionKey());
                byte[] iv = cipher.getIV();
                byte[] data = cipher.doFinal(
                        refreshToken.getBytes(StandardCharsets.UTF_8));
                getSharedPreferences("cyberlab_secure", MODE_PRIVATE).edit()
                        .putString("iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                        .putString("refresh", Base64.encodeToString(data, Base64.NO_WRAP))
                        .putString("user", cleanUser.toString())
                        .commit();
            } catch (Exception ignored) {
            }
        }

        @JavascriptInterface
        public String secureSessionUser() {
            SharedPreferences prefs =
                    getSharedPreferences("cyberlab_secure", MODE_PRIVATE);
            if (!prefs.contains("refresh")) return "null";
            return prefs.getString("user", "null");
        }

        @JavascriptInterface
        public void secureClearSession() {
            getSharedPreferences("cyberlab_secure", MODE_PRIVATE)
                    .edit().clear().commit();
        }

        @JavascriptInterface
        public void secureRefresh() {
            new Thread(new Runnable() {
                @Override
                public void run() {
                    String result = "null";
                    HttpURLConnection conn = null;
                    try {
                        SharedPreferences prefs = getSharedPreferences(
                                "cyberlab_secure", MODE_PRIVATE);
                        byte[] iv = Base64.decode(
                                prefs.getString("iv", ""), Base64.NO_WRAP);
                        byte[] data = Base64.decode(
                                prefs.getString("refresh", ""), Base64.NO_WRAP);
                        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                        cipher.init(Cipher.DECRYPT_MODE, sessionKey(),
                                new GCMParameterSpec(128, iv));
                        String refresh = new String(cipher.doFinal(data),
                                StandardCharsets.UTF_8);
                        JSONObject payload = new JSONObject();
                        payload.put("refresh_token", refresh);
                        conn = (HttpURLConnection) new URL(SUPABASE_URL
                                + "/auth/v1/token?grant_type=refresh_token")
                                .openConnection();
                        conn.setRequestMethod("POST");
                        conn.setConnectTimeout(10000);
                        conn.setReadTimeout(30000);
                        conn.setInstanceFollowRedirects(false);
                        conn.setRequestProperty("apikey",
                                SUPABASE_PUBLISHABLE_KEY);
                        conn.setRequestProperty("Content-Type",
                                "application/json");
                        conn.setDoOutput(true);
                        OutputStream out = conn.getOutputStream();
                        out.write(payload.toString()
                                .getBytes(StandardCharsets.UTF_8));
                        out.close();
                        if (conn.getResponseCode() != 200) {
                            throw new Exception("refresh rejected");
                        }
                        ByteArrayOutputStream body = new ByteArrayOutputStream();
                        InputStream in = conn.getInputStream();
                        byte[] buf = new byte[8192];
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            if (body.size() + n > 262144) {
                                throw new Exception("refresh too large");
                            }
                            body.write(buf, 0, n);
                        }
                        in.close();
                        JSONObject response = new JSONObject(
                                new String(body.toByteArray(),
                                        StandardCharsets.UTF_8));
                        String newRefresh = response.optString(
                                "refresh_token", "");
                        JSONObject user = response.optJSONObject("user");
                        if (newRefresh.isEmpty() || user == null) {
                            throw new Exception("bad refresh response");
                        }
                        secureSetSession(newRefresh, user.toString());
                        JSONObject clean = new JSONObject();
                        clean.put("access_token",
                                response.optString("access_token", ""));
                        clean.put("expires_in",
                                response.optInt("expires_in", 3600));
                        JSONObject cleanUser = new JSONObject();
                        cleanUser.put("id", user.optString("id", ""));
                        cleanUser.put("email", user.optString("email", ""));
                        clean.put("user", cleanUser);
                        result = clean.toString();
                    } catch (Exception ignored) {
                        result = "null";
                    } finally {
                        if (conn != null) conn.disconnect();
                    }
                    final String js = "window.__clSecureRefresh && "
                            + "window.__clSecureRefresh("
                            + JSONObject.quote(result) + ")";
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

        private javax.crypto.SecretKey sessionKey() throws Exception {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            String alias = "cyberlab_session_key";
            if (store.containsAlias(alias)) {
                return ((KeyStore.SecretKeyEntry) store.getEntry(alias, null))
                        .getSecretKey();
            }
            javax.crypto.KeyGenerator generator =
                    javax.crypto.KeyGenerator.getInstance(
                            KeyProperties.KEY_ALGORITHM_AES,
                            "AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(alias,
                    KeyProperties.PURPOSE_ENCRYPT
                            | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(
                            KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            return generator.generateKey();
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

        private SecretKeySpec deriveKey(String password, byte[] salt,
                                        int iterations) throws Exception {
            PBEKeySpec spec = new PBEKeySpec(
                    (password == null ? "" : password).toCharArray(), salt,
                    iterations, 256);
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
            String lower = name.toLowerCase(java.util.Locale.US);
            if (!(lower.endsWith(".json") || lower.endsWith(".md")
                    || lower.endsWith(".txt"))) {
                name = name + ".txt";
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
