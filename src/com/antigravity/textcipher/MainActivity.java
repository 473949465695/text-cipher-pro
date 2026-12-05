package com.antigravity.textcipher;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private static final String PREFS_NAME = "text_cipher_pro_prefs";
    private static final String KEY_HISTORY = "history_json";
    private static final String KEY_READ_ANNOUNCEMENTS = "read_announcements_json";
    private static final String KEY_SETTINGS = "settings_json";
    private static final String BG_FILE_NAME = "custom_bg.jpg";
    private static final int REQ_EXPORT_DOCUMENT = 4001;
    private static final int REQ_PICK_BACKGROUND = 4002;

    private WebView webView;
    private SharedPreferences prefs;
    private String pendingExportContent = null;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Window window = getWindow();
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        window.setStatusBarColor(Color.parseColor("#0B0F19"));
        window.setNavigationBarColor(Color.parseColor("#0B0F19"));

        prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE);

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0B0F19"));
        webView.setOverScrollMode(View.OVER_SCROLL_NEVER);

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(false);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setDisplayZoomControls(false);
        settings.setTextZoom(100);

        webView.setWebViewClient(new WebViewClient());
        webView.setWebChromeClient(new WebChromeClient());
        webView.addJavascriptInterface(new AndroidBridge(), "AndroidBridge");

        setContentView(webView);
        webView.loadUrl("file:///android_asset/index.html");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_EXPORT_DOCUMENT) {
            String content = pendingExportContent;
            pendingExportContent = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null && content != null) {
                Uri uri = data.getData();
                try (OutputStream os = getContentResolver().openOutputStream(uri)) {
                    if (os == null) throw new Exception("Cannot open output stream");
                    os.write(content.getBytes(StandardCharsets.UTF_8));
                    os.flush();
                    notifyExportCallback("ok");
                } catch (Exception e) {
                    notifyExportCallback("error");
                }
            } else {
                notifyExportCallback("cancelled");
            }
        } else if (requestCode == REQ_PICK_BACKGROUND) {
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                final Uri uri = data.getData();
                new Thread(() -> {
                    boolean saved = saveScaledBackgroundFromUri(uri);
                    notifyBgCallback(saved ? "ok" : "error");
                }).start();
            } else {
                notifyBgCallback("cancelled");
            }
        }
    }

    private boolean saveScaledBackgroundFromUri(Uri uri) {
        try {
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            try (InputStream is = getContentResolver().openInputStream(uri)) {
                if (is == null) return false;
                BitmapFactory.decodeStream(is, null, bounds);
            }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return false;

            int maxDim = 1440;
            int sample = 1;
            int w = bounds.outWidth, h = bounds.outHeight;
            while (w / sample > maxDim * 2 || h / sample > maxDim * 2) {
                sample *= 2;
            }

            BitmapFactory.Options opts = new BitmapFactory.Options();
            opts.inSampleSize = sample;
            Bitmap decoded;
            try (InputStream is = getContentResolver().openInputStream(uri)) {
                if (is == null) return false;
                decoded = BitmapFactory.decodeStream(is, null, opts);
            }
            if (decoded == null) return false;

            int dw = decoded.getWidth(), dh = decoded.getHeight();
            Bitmap finalBmp = decoded;
            if (dw > maxDim || dh > maxDim) {
                float scale = Math.min((float) maxDim / dw, (float) maxDim / dh);
                finalBmp = Bitmap.createScaledBitmap(decoded, Math.max(1, Math.round(dw * scale)), Math.max(1, Math.round(dh * scale)), true);
                if (finalBmp != decoded) decoded.recycle();
            }

            File bgFile = new File(getFilesDir(), BG_FILE_NAME);
            try (FileOutputStream fos = new FileOutputStream(bgFile)) {
                finalBmp.compress(Bitmap.CompressFormat.JPEG, 84, fos);
                fos.flush();
            } finally {
                finalBmp.recycle();
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void notifyBgCallback(final String status) {
        runOnUiThread(() -> {
            if (webView != null) {
                webView.evaluateJavascript("window.__onNativeBgResult && window.__onNativeBgResult('" + status + "')", null);
            }
        });
    }

    private void notifyExportCallback(final String status) {
        runOnUiThread(() -> {
            if (webView != null) {
                webView.evaluateJavascript("window.__onNativeExportResult && window.__onNativeExportResult('" + status + "')", null);
            }
        });
    }

    @Override
    public void onBackPressed() {
        if (webView != null) {
            webView.evaluateJavascript("window.__handleAndroidBack && window.__handleAndroidBack()", value -> {
                if ("\"exit\"".equals(value)) {
                    finish();
                }
            });
        } else {
            super.onBackPressed();
        }
    }

    private final class AndroidBridge {
        @JavascriptInterface
        public String processCrypto(String action, String algo, String text, String carrier, String password, String mode, boolean wrapCarrier) {
            JSONObject obj = new JSONObject();
            try {
                AesCryptoEngine.CryptoResult res = "decrypt".equals(action)
                        ? AesCryptoEngine.decryptWithAlgo(algo, text, carrier, password, wrapCarrier)
                        : AesCryptoEngine.encryptWithAlgo(algo, text, carrier, password, mode, wrapCarrier);
                obj.put("ok", true);
                obj.put("result", res.text);
                obj.put("algo", res.algo);
                obj.put("mode", res.mode);
                obj.put("visibleCount", res.visibleCount);
                obj.put("totalCodePoints", res.totalCodePoints);
                obj.put("byteLength", res.byteLength);
                obj.put("ivHex", res.ivHex);
                obj.put("engine", "Android Native Multi-Cipher");
            } catch (Exception e) {
                try {
                    obj.put("ok", false);
                    obj.put("error", e.getMessage() != null ? e.getMessage() : "操作失败");
                    obj.put("errorCode", classifyError(e.getMessage()));
                } catch (Exception ignored) {}
            }
            return obj.toString();
        }

        @JavascriptInterface
        public String encrypt(String plainText, String carrier, String password, String mode) {
            return processCrypto("encrypt", "aes", plainText, carrier, password, mode, true);
        }

        @JavascriptInterface
        public String decrypt(String cipherText, String carrier, String password) {
            return processCrypto("decrypt", "auto", cipherText, carrier, password, "stego", true);
        }

        private String classifyError(String msg) {
            if (msg == null) return "ERR_UNKNOWN";
            if (msg.contains("Base64")) return "ERR_BAD_BASE64";
            if (msg.contains("URL")) return "ERR_BAD_URL";
            if (msg.contains("二进制")) return "ERR_BAD_BIN";
            if (msg.contains("八进制")) return "ERR_BAD_OCT";
            if (msg.contains("十进制")) return "ERR_BAD_DEC";
            if (msg.contains("Hex") || msg.contains("十六进制")) return "ERR_BAD_HEX";
            if (msg.contains("认证失败")) return "ERR_AUTH";
            if (msg.contains("隐写字符")) return "ERR_STEGO_BROKEN";
            if (msg.contains("载体文本以外") || msg.contains("不符的字符")) return "ERR_CHAR_MISMATCH";
            if (msg.contains("不完整")) return "ERR_INCOMPLETE";
            if (msg.contains("协议版本") || msg.contains("结构无效") || msg.contains("不匹配")) return "ERR_INVALID_FORMAT";
            if (msg.contains("载体")) return "ERR_NO_CARRIER";
            if (msg.contains("输入") || msg.contains("粘贴") || msg.contains("待解密")) return "ERR_NO_INPUT";
            return "ERR_UNKNOWN";
        }

        @JavascriptInterface
        public void setSystemTheme(final boolean isLight) {
            runOnUiThread(() -> {
                Window window = getWindow();
                int bgColor = Color.parseColor(isLight ? "#F3F6FC" : "#0B0F19");
                window.setStatusBarColor(bgColor);
                window.setNavigationBarColor(bgColor);
                if (webView != null) {
                    webView.setBackgroundColor(bgColor);
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    android.view.WindowInsetsController ctrl = window.getInsetsController();
                    if (ctrl != null) {
                        int mask = android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                        ctrl.setSystemBarsAppearance(isLight ? mask : 0, mask);
                    }
                } else {
                    View decor = window.getDecorView();
                    int oldFlags = decor.getSystemUiVisibility();
                    int flags = oldFlags;
                    if (isLight) {
                        flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                        }
                    } else {
                        flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            flags &= ~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
                        }
                    }
                    if (flags != oldFlags) {
                        decor.setSystemUiVisibility(flags);
                    }
                }
            });
        }

        @JavascriptInterface
        public boolean copyToClipboard(String text) {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("CipherText", text));
                    return true;
                }
            } catch (Exception ignored) {}
            return false;
        }

        @JavascriptInterface
        public String readClipboard() {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null && cm.getPrimaryClip().getItemCount() > 0) {
                    CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(MainActivity.this);
                    return cs != null ? cs.toString() : "";
                }
            } catch (Exception ignored) {}
            return "";
        }

        @JavascriptInterface
        public void saveHistory(String json) {
            prefs.edit().putString(KEY_HISTORY, json).apply();
        }

        @JavascriptInterface
        public String loadHistory() {
            return prefs.getString(KEY_HISTORY, "[]");
        }

        @JavascriptInterface
        public void saveReadAnnouncements(String json) {
            prefs.edit().putString(KEY_READ_ANNOUNCEMENTS, json).apply();
        }

        @JavascriptInterface
        public String loadReadAnnouncements() {
            return prefs.getString(KEY_READ_ANNOUNCEMENTS, "[]");
        }

        @JavascriptInterface
        public void saveSettings(String json) {
            prefs.edit().putString(KEY_SETTINGS, json).apply();
        }

        @JavascriptInterface
        public String loadSettings() {
            return prefs.getString(KEY_SETTINGS, "{}");
        }

        @JavascriptInterface
        public void haptic() {
            runOnUiThread(() -> {
                if (webView != null) {
                    webView.performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY);
                }
            });
        }

        @JavascriptInterface
        public void exitApp() {
            runOnUiThread(() -> finishAffinity());
        }

        @JavascriptInterface
        public boolean shareText(final String chooserTitle, final String text) {
            if (text == null || text.isEmpty()) return false;
            runOnUiThread(() -> {
                try {
                    Intent sendIntent = new Intent(Intent.ACTION_SEND);
                    sendIntent.setType("text/plain");
                    sendIntent.putExtra(Intent.EXTRA_TEXT, text);
                    Intent chooser = Intent.createChooser(sendIntent, chooserTitle != null ? chooserTitle : "Share");
                    startActivity(chooser);
                } catch (Exception ignored) {}
            });
            return true;
        }

        @JavascriptInterface
        public boolean shareFile(final String chooserTitle, final String fileName, final String mimeType, final String content) {
            if (content == null || content.isEmpty()) return false;
            try {
                String safeName = (fileName != null && fileName.matches("^[A-Za-z0-9._-]+$"))
                        ? fileName
                        : "TextCipher_History.txt";
                File exportDir = new File(getCacheDir(), "exports");
                if (!exportDir.exists()) exportDir.mkdirs();
                // 清理旧的缓存分享文件，保持轻量
                File[] oldFiles = exportDir.listFiles();
                if (oldFiles != null) {
                    for (File f : oldFiles) {
                        if (!f.getName().equals(safeName)) f.delete();
                    }
                }
                File outFile = new File(exportDir, safeName);
                try (FileOutputStream fos = new FileOutputStream(outFile)) {
                    fos.write(content.getBytes(StandardCharsets.UTF_8));
                    fos.flush();
                }

                final Uri contentUri = new Uri.Builder()
                        .scheme("content")
                        .authority(ShareFileProvider.AUTHORITY)
                        .appendPath(safeName)
                        .build();
                final String mime = (mimeType != null && !mimeType.isEmpty()) ? mimeType : "text/plain";

                runOnUiThread(() -> {
                    try {
                        Intent sendIntent = new Intent(Intent.ACTION_SEND);
                        sendIntent.setType(mime);
                        sendIntent.putExtra(Intent.EXTRA_STREAM, contentUri);
                        sendIntent.setClipData(ClipData.newRawUri(safeName, contentUri));
                        sendIntent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        Intent chooser = Intent.createChooser(sendIntent, chooserTitle != null ? chooserTitle : "Share");
                        startActivity(chooser);
                    } catch (Exception ignored) {}
                });
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public boolean exportFile(final String fileName, final String mimeType, final String content) {
            if (content == null) return false;
            pendingExportContent = content;
            final String safeName = (fileName != null && !fileName.isEmpty()) ? fileName : "TextCipher_History.txt";
            final String mime = (mimeType != null && !mimeType.isEmpty()) ? mimeType : "text/plain";
            runOnUiThread(() -> {
                try {
                    Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType(mime);
                    intent.putExtra(Intent.EXTRA_TITLE, safeName);
                    startActivityForResult(intent, REQ_EXPORT_DOCUMENT);
                } catch (Exception e) {
                    pendingExportContent = null;
                    notifyExportCallback("error");
                }
            });
            return true;
        }

        @JavascriptInterface
        public boolean pickBackgroundImage() {
            runOnUiThread(() -> {
                try {
                    Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("image/*");
                    startActivityForResult(intent, REQ_PICK_BACKGROUND);
                } catch (Exception e) {
                    notifyBgCallback("error");
                }
            });
            return true;
        }

        @JavascriptInterface
        public String loadCustomBackground() {
            try {
                File bgFile = new File(getFilesDir(), BG_FILE_NAME);
                if (!bgFile.exists() || !bgFile.isFile()) return "";
                ByteArrayOutputStream bos = new ByteArrayOutputStream((int) bgFile.length());
                try (FileInputStream fis = new FileInputStream(bgFile)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = fis.read(buf)) != -1) bos.write(buf, 0, n);
                }
                return "data:image/jpeg;base64," + Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP);
            } catch (Exception e) {
                return "";
            }
        }

        @JavascriptInterface
        public boolean clearCustomBackground() {
            try {
                File bgFile = new File(getFilesDir(), BG_FILE_NAME);
                return !bgFile.exists() || bgFile.delete();
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public String getAppInfo() {
            JSONObject obj = new JSONObject();
            try {
                obj.put("version", "1.8.0");
                obj.put("engine", "Android Native Multi-Cipher & Custom Wallpaper");
                obj.put("androidSdk", Build.VERSION.SDK_INT);
                obj.put("androidRelease", Build.VERSION.RELEASE);
            } catch (Exception ignored) {}
            return obj.toString();
        }
    }
}
