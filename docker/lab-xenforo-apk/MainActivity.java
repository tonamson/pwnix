package com.pwnix.lab.xenforo;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

/**
 * Owner-built Pwnix V4 lab WebView client for the XenForo-style fixture.
 *
 * LAB ONLY: loads only loopback/emulator-lab URLs and exposes no native
 * JavaScript bridge. JavaScript is deliberately enabled so the fixture can
 * exercise the stored-XSS/WebView lab path against the owner-built forum.
 */
public final class MainActivity extends Activity {
    private static final String LAB_BASE_URL = "http://127.0.0.1:18091";
    private static final String DEFAULT_URL = LAB_BASE_URL + "/thread/thread-1";
    private static final String DEEPLINK_SCHEME = "pwnixxf";
    private static final String DEEPLINK_HOST = "forum";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        WebView webView = new WebView(this);
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setDomStorageEnabled(false);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !isLabUrl(request.getUrl());
            }
        });
        setContentView(webView);
        webView.loadUrl(resolveTargetUrl(getIntent()));
    }

    private static String resolveTargetUrl(Intent intent) {
        if (intent != null && Intent.ACTION_VIEW.equals(intent.getAction()) && intent.getData() != null) {
            Uri data = intent.getData();
            if (DEEPLINK_SCHEME.equals(data.getScheme()) && DEEPLINK_HOST.equals(data.getHost())) {
                String path = data.getPath();
                if (path != null && (path.startsWith("/thread/") || path.startsWith("/admin"))) {
                    return LAB_BASE_URL + path;
                }
            }
        }
        return DEFAULT_URL;
    }

    private static boolean isLabUrl(Uri uri) {
        if (uri == null) {
            return false;
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            return false;
        }
        // 127.0.0.1/localhost after `adb reverse tcp:18091 tcp:18091`; 10.0.2.2
        // is the Android emulator alias for the host loopback interface.
        return "127.0.0.1".equals(host) || "localhost".equals(host) || "10.0.2.2".equals(host);
    }
}
