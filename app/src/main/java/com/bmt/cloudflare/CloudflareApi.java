package com.bmt.cloudflare;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class CloudflareApi {
    static final String API_BASE = "https://api.cloudflare.com/client/v4";
    static final String USER_AGENT = "BMT-Cloudflare-Android/1.0.0";
    static final String COMPATIBILITY_DATE = "2025-06-01";

    static final class ApiException extends Exception {
        final int status;
        ApiException(String message, int status) {
            super(message);
            this.status = status;
        }
    }

    static final class Account {
        final String id;
        final String name;
        Account(String id, String name) {
            this.id = id;
            this.name = name;
        }
    }

    private final String apiToken;
    private final String accountId;

    CloudflareApi(String apiToken, String accountId) {
        this.apiToken = apiToken == null ? "" : apiToken.trim();
        this.accountId = accountId == null ? "" : accountId.trim();
    }

    private Object request(String method, String path, JSONObject payload) throws Exception {
        HttpURLConnection connection = null;
        try {
            URL url = new URL(API_BASE + path);
            connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod(method);
            connection.setConnectTimeout(20000);
            connection.setReadTimeout(45000);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("User-Agent", USER_AGENT);
            if (!apiToken.isEmpty()) {
                connection.setRequestProperty("Authorization", "Bearer " + apiToken);
            }

            if (payload != null) {
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                byte[] body = payload.toString().getBytes(StandardCharsets.UTF_8);
                connection.setFixedLengthStreamingMode(body.length);
                try (OutputStream output = connection.getOutputStream()) {
                    output.write(body);
                }
            }

            int status = connection.getResponseCode();
            InputStream stream = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            byte[] raw = stream == null ? new byte[0] : readAll(stream);
            JSONObject root;
            try {
                root = raw.length == 0 ? new JSONObject() :
                        new JSONObject(new String(raw, StandardCharsets.UTF_8));
            } catch (Exception parseError) {
                throw new ApiException("پاسخ Cloudflare قابل‌خواندن نیست (HTTP " + status + ").", status);
            }

            if (status < 200 || status >= 300 || !root.optBoolean("success", false)) {
                JSONArray errors = root.optJSONArray("errors");
                StringBuilder message = new StringBuilder();
                if (errors != null) {
                    for (int i = 0; i < Math.min(errors.length(), 5); i++) {
                        JSONObject error = errors.optJSONObject(i);
                        if (error == null) continue;
                        if (message.length() > 0) message.append(" | ");
                        Object code = error.opt("code");
                        String detail = error.optString("message", "خطای Cloudflare");
                        if (code != null && !JSONObject.NULL.equals(code)) {
                            message.append(code).append(": ");
                        }
                        message.append(detail);
                    }
                }
                if (message.length() == 0) message.append("درخواست Cloudflare ناموفق بود.");
                throw new ApiException(message.toString(), status);
            }
            return root.opt("result");
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private static byte[] readAll(InputStream input) throws Exception {
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = in.read(buffer)) != -1) out.write(buffer, 0, count);
            return out.toByteArray();
        }
    }

    private JSONObject objectRequest(String method, String path, JSONObject payload) throws Exception {
        Object result = request(method, path, payload);
        return result instanceof JSONObject ? (JSONObject) result : new JSONObject();
    }

    List<Account> listAccounts() throws Exception {
        Map<String, Account> accounts = new LinkedHashMap<>();
        for (int page = 1; page <= 20; page++) {
            Object value = request("GET",
                    "/memberships?status=accepted&per_page=50&page=" + page, null);
            if (!(value instanceof JSONArray)) break;
            JSONArray memberships = (JSONArray) value;
            for (int i = 0; i < memberships.length(); i++) {
                JSONObject membership = memberships.optJSONObject(i);
                JSONObject account = membership == null ? null : membership.optJSONObject("account");
                if (account == null) continue;
                String id = account.optString("id", "").trim();
                if (id.matches("(?i)[0-9a-f]{32}")) {
                    String name = account.optString("name", "Cloudflare Account").trim();
                    accounts.put(id, new Account(id, name.isEmpty() ? "Cloudflare Account" : name));
                }
            }
            if (memberships.length() < 50) break;
        }
        List<Account> result = new ArrayList<>(accounts.values());
        result.sort((a, b) -> a.name.compareToIgnoreCase(b.name));
        return result;
    }

    JSONObject getAccountSubdomain() throws Exception {
        return objectRequest("GET", "/accounts/" + accountId + "/workers/subdomain", null);
    }

    JSONObject createAccountSubdomain(String subdomain) throws Exception {
        JSONObject body = new JSONObject().put("subdomain", subdomain);
        return objectRequest("PUT", "/accounts/" + accountId + "/workers/subdomain", body);
    }

    JSONObject getWorker(String workerName) throws Exception {
        String encoded = URLEncoder.encode(workerName, "UTF-8").replace("+", "%20");
        return objectRequest("GET",
                "/accounts/" + accountId + "/workers/workers/" + encoded, null);
    }

    JSONObject createWorker(String workerName) throws Exception {
        JSONObject subdomain = new JSONObject()
                .put("enabled", false)
                .put("previews_enabled", false);
        JSONObject observability = new JSONObject().put("enabled", false);
        JSONObject body = new JSONObject()
                .put("name", workerName)
                .put("subdomain", subdomain)
                .put("logpush", false)
                .put("observability", observability)
                .put("tags", new JSONArray().put("bmt").put("bmt-relay"))
                .put("tail_consumers", new JSONArray());
        return objectRequest("POST", "/accounts/" + accountId + "/workers/workers", body);
    }

    JSONObject setWorkerSubdomain(String workerId, boolean enabled) throws Exception {
        String encoded = URLEncoder.encode(workerId, "UTF-8").replace("+", "%20");
        JSONObject subdomain = new JSONObject()
                .put("enabled", enabled)
                .put("previews_enabled", false);
        return objectRequest("PATCH",
                "/accounts/" + accountId + "/workers/workers/" + encoded,
                new JSONObject().put("subdomain", subdomain));
    }

    JSONObject createVersion(String workerId, byte[] workerJs, String enrollKey,
                              boolean includeRoom, boolean applyMigration) throws Exception {
        String encoded = URLEncoder.encode(workerId, "UTF-8").replace("+", "%20");

        JSONObject module = new JSONObject()
                .put("name", "relay_worker.js")
                .put("content_type", "application/javascript+module")
                .put("content_base64", Base64.encodeToString(workerJs, Base64.NO_WRAP));

        JSONArray bindings = new JSONArray();
        if (includeRoom) {
            bindings.put(new JSONObject()
                    .put("type", "durable_object_namespace")
                    .put("name", "ROOM")
                    .put("class_name", "Room"));
        }
        if (enrollKey != null && !enrollKey.isEmpty()) {
            bindings.put(new JSONObject()
                    .put("type", "secret_text")
                    .put("name", "ENROLL_KEY")
                    .put("text", enrollKey));
        }

        JSONObject body = new JSONObject()
                .put("main_module", "relay_worker.js")
                .put("compatibility_date", COMPATIBILITY_DATE)
                .put("bindings", bindings)
                .put("modules", new JSONArray().put(module))
                .put("annotations", new JSONObject()
                        .put("workers/message", "BMT Relay deployment by BMT Android Installer")
                        .put("workers/tag", "bmt-android-installer-1.0.0"));

        if (applyMigration) {
            body.put("migrations", new JSONObject()
                    .put("new_tag", "v1")
                    .put("new_sqlite_classes", new JSONArray().put("Room")));
        }
        return objectRequest("POST",
                "/accounts/" + accountId + "/workers/workers/" + encoded + "/versions", body);
    }

    JSONObject deployVersion(String workerName, String versionId) throws Exception {
        String encoded = URLEncoder.encode(workerName, "UTF-8").replace("+", "%20");
        JSONArray versions = new JSONArray().put(new JSONObject()
                .put("percentage", 100)
                .put("version_id", versionId));
        JSONObject body = new JSONObject()
                .put("strategy", "percentage")
                .put("versions", versions)
                .put("annotations", new JSONObject().put("workers/message", "Deploy BMT Relay 100%"))
                .put("code_update_strategy", new JSONObject().put("mode", "immediate"));
        return objectRequest("POST",
                "/accounts/" + accountId + "/workers/scripts/" + encoded + "/deployments", body);
    }

    static JSONObject checkHealth(String url) throws Exception {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setRequestMethod("GET");
            connection.setConnectTimeout(18000);
            connection.setReadTimeout(18000);
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("User-Agent", USER_AGENT);
            int status = connection.getResponseCode();
            InputStream stream = status >= 400 ? connection.getErrorStream() : connection.getInputStream();
            byte[] raw = stream == null ? new byte[0] : readAll(stream);
            if (status < 200 || status >= 300) {
                throw new java.io.IOException("HTTP " + status + " از /health");
            }
            return new JSONObject(new String(raw, StandardCharsets.UTF_8));
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}
