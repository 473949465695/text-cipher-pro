package com.antigravity.textcipher;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import org.json.JSONObject;

public class MainActivity extends Activity {
    private static final String PREFS_NAME = "text_cipher_pro_prefs";
    private static final String KEY_HISTORY = "history_json";
    private static final String KEY_READ_ANNOUNCEMENTS = "read_announcements_json";
    private static final String KEY_SETTINGS = "settings_json";

    private WebView webView;
    private SharedPreferences prefs;

    @SuppressLint("SetJavaScriptEnabled")
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Window window = getWindow();
        window.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        window.setStatusBarColor(Color.parseColor("#0B0F19"));
        window.setNavigationBarColor(Color.parseColor("#111726"));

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
        public String encrypt(String plainText, String carrier, String password, String mode) {
            JSONObject obj = new JSONObject();
            try {
                AesCryptoEngine.CryptoResult res = AesCryptoEngine.encrypt(plainText, carrier, password, mode);
                obj.put("ok", true);
                obj.put("result", res.text);
                obj.put("mode", res.mode);
                obj.put("visibleCount", res.visibleCount);
                obj.put("totalCodePoints", res.totalCodePoints);
                obj.put("byteLength", res.byteLength);
                obj.put("ivHex", res.ivHex);
                obj.put("engine", "Android Native AES-256-GCM");
            } catch (Exception e) {
                try {
                    obj.put("ok", false);
                    obj.put("error", e.getMessage() != null ? e.getMessage() : "加密失败");
                    obj.put("errorCode", classifyError(e.getMessage()));
                } catch (Exception ignored) {}
            }
            return obj.toString();
        }

        @JavascriptInterface
        public String decrypt(String cipherText, String carrier, String password) {
            JSONObject obj = new JSONObject();
            try {
                AesCryptoEngine.CryptoResult res = AesCryptoEngine.decrypt(cipherText, carrier, password);
                obj.put("ok", true);
                obj.put("result", res.text);
                obj.put("mode", res.mode);
                obj.put("byteLength", res.byteLength);
                obj.put("ivHex", res.ivHex);
                obj.put("engine", "Android Native AES-256-GCM");
            } catch (Exception e) {
                try {
                    obj.put("ok", false);
                    obj.put("error", e.getMessage() != null ? e.getMessage() : "解密失败");
                    obj.put("errorCode", classifyError(e.getMessage()));
                } catch (Exception ignored) {}
            }
            return obj.toString();
        }

        private String classifyError(String msg) {
            if (msg == null) return "ERR_UNKNOWN";
            if (msg.contains("认证失败")) return "ERR_AUTH";
            if (msg.contains("隐写字符")) return "ERR_STEGO_BROKEN";
            if (msg.contains("载体文本以外")) return "ERR_CHAR_MISMATCH";
            if (msg.contains("不完整")) return "ERR_INCOMPLETE";
            if (msg.contains("协议版本") || msg.contains("结构无效")) return "ERR_INVALID_FORMAT";
            if (msg.contains("载体")) return "ERR_NO_CARRIER";
            if (msg.contains("输入") || msg.contains("粘贴") || msg.contains("待解密")) return "ERR_NO_INPUT";
            return "ERR_UNKNOWN";
        }

        @JavascriptInterface
        public void setSystemTheme(final boolean isLight) {
            runOnUiThread(() -> {
                Window window = getWindow();
                int statusColor = Color.parseColor(isLight ? "#F3F6FC" : "#0B0F19");
                int navColor = Color.parseColor(isLight ? "#FFFFFF" : "#111726");
                window.setStatusBarColor(statusColor);
                window.setNavigationBarColor(navColor);
                if (webView != null) {
                    webView.setBackgroundColor(statusColor);
                }
                View decor = window.getDecorView();
                int flags = decor.getSystemUiVisibility();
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
                decor.setSystemUiVisibility(flags);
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
        public String getAppInfo() {
            JSONObject obj = new JSONObject();
            try {
                obj.put("version", "1.1.0");
                obj.put("engine", "Android Native AES-256-GCM + PBKDF2-SHA256");
                obj.put("androidSdk", Build.VERSION.SDK_INT);
                obj.put("androidRelease", Build.VERSION.RELEASE);
            } catch (Exception ignored) {}
            return obj.toString();
        }
    }
}
