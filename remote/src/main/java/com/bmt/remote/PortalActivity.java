package com.bmt.remote;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.CookieManager;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

public class PortalActivity extends Activity {
    private WebView webView;

    private boolean isLocal(Uri uri) {
        String host = uri.getHost();
        return host != null && ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host));
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(Color.rgb(7, 28, 44));
        String url = getIntent().getStringExtra("portal_url");
        Uri uri = Uri.parse(url == null ? "" : url);
        if (!"http".equalsIgnoreCase(uri.getScheme()) || !isLocal(uri) ||
                uri.getPort() < 1 || uri.getPort() > 65535) {
            Toast.makeText(this, "نشانی پورتال محلی معتبر نیست.", Toast.LENGTH_LONG).show();
            finish();
            return;
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.WHITE);
        webView.getSettings().setJavaScriptEnabled(true);
        webView.getSettings().setDomStorageEnabled(true);
        webView.getSettings().setAllowFileAccess(false);
        webView.getSettings().setAllowContentAccess(false);
        webView.getSettings().setMixedContentMode(android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptCookie(true);
        cookies.setAcceptThirdPartyCookies(webView, false);
        webView.setWebChromeClient(new WebChromeClient());
        webView.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri target = request.getUrl();
                if (isLocal(target) && "http".equalsIgnoreCase(target.getScheme())) return false;
                if ("https".equalsIgnoreCase(target.getScheme())) {
                    try { startActivity(new Intent(Intent.ACTION_VIEW, target)); }
                    catch (Exception ignored) { }
                }
                return true;
            }
        });
        setContentView(webView);
        // Load the one-time launch URL in this WebView: it sets the localhost session cookie
        // which subsequent portal requests automatically reuse.
        webView.loadUrl(uri.toString());
    }

    @Override public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else super.onBackPressed();
    }

    @Override protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }
}
