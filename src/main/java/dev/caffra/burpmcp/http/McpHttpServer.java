package dev.caffra.burpmcp.http;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import dev.caffra.burpmcp.config.Config;
import dev.caffra.burpmcp.mcp.McpProtocol;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.BurpMcpLogger;
import dev.caffra.burpmcp.util.Json;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.concurrent.Executors;

/**
 * JDK HttpServer that speaks MCP's streamable-HTTP transport (POST /mcp with
 * a JSON-RPC body, responding application/json; GET /healthz for liveness).
 *
 * <p>Deny-by-default bearer auth guards every path except /healthz. The token
 * compare runs on SHA-256 digests with {@link MessageDigest#isEqual} so
 * neither length nor contents leak through timing.
 *
 * <p>The HTTP body is capped at 2 MiB — tool-call arguments are tiny; any
 * larger payload is almost certainly a mistake or an abuser.
 */
public final class McpHttpServer {

    private static final int MAX_BODY_BYTES = 2 * 1024 * 1024;

    private final Config config;
    private final byte[] tokenDigest;
    private final String tokenPrefix;
    private final int tokenLength;
    private final McpProtocol protocol;
    private final BurpMcpLogger log;
    private final SSLContext tlsContext;

    private HttpServer server;

    public McpHttpServer(Config config, String token, ToolRegistry registry,
                         BurpMcpLogger log, SSLContext tlsContext) {
        this.config = config;
        this.tokenDigest = sha256(token);
        this.tokenPrefix = token == null || token.length() < 4 ? "****" : token.substring(0, 4);
        this.tokenLength = token == null ? 0 : token.length();
        this.protocol = new McpProtocol(registry, log);
        this.log = log;
        this.tlsContext = tlsContext;
    }

    public String bindHost() { return config.host(); }

    public void start() throws IOException {
        InetSocketAddress addr = new InetSocketAddress(config.host(), config.port());
        if (config.tlsEnabled()) {
            if (tlsContext == null) {
                throw new IOException("TLS enabled in config but no SSLContext supplied");
            }
            HttpsServer https = HttpsServer.create(addr, 32);
            https.setHttpsConfigurator(new HttpsConfigurator(tlsContext));
            server = https;
        } else {
            server = HttpServer.create(addr, 32);
        }
        server.createContext("/healthz", this::healthz);
        server.createContext("/mcp", this::mcp);
        server.setExecutor(Executors.newFixedThreadPool(8, r -> {
            Thread t = new Thread(r, "burp-mcp-http");
            t.setDaemon(true);
            return t;
        }));
        server.start();
    }

    public void stop() {
        if (server != null) server.stop(0);
    }

    // --- handlers -----------------------------------------------------------

    private void healthz(HttpExchange ex) throws IOException {
        try {
            byte[] body = "ok\n".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(body); }
        } finally {
            ex.close();
        }
    }

    private void mcp(HttpExchange ex) throws IOException {
        try {
            if (config.authRequired()) {
                AuthResult auth = checkAuth(ex);
                if (!auth.ok) {
                    log.authFail(auth.reason, remote(ex), auth.tokenPrefix, auth.expectedPrefix);
                    // Include the reason in the body so a misconfigured client sees
                    // the exact problem ("bad token" vs "no Authorization header").
                    sendJson(ex, 401, errorJson("unauthorized: " + auth.reason));
                    return;
                }
            }
            String method = ex.getRequestMethod();
            if ("POST".equalsIgnoreCase(method)) {
                handlePost(ex);
            } else if ("GET".equalsIgnoreCase(method)) {
                // Some hosts open a GET /mcp expecting an SSE stream. We do
                // not need server-initiated messages, so decline cleanly.
                sendJson(ex, 405, errorJson("GET /mcp not supported; use POST"));
            } else if ("DELETE".equalsIgnoreCase(method)) {
                // Session teardown per the spec — we are stateless, so ok.
                ex.sendResponseHeaders(204, -1);
                ex.close();
            } else {
                sendJson(ex, 405, errorJson("method not allowed"));
            }
        } catch (Exception e) {
            log.logToError("[Burp-MCP] /mcp handler crashed: " + e);
            try { sendJson(ex, 500, errorJson("internal error")); } catch (Exception ignored) {}
        } finally {
            ex.close();
        }
    }

    private void handlePost(HttpExchange ex) throws IOException {
        byte[] body = readBody(ex);
        if (body.length == 0) {
            sendJson(ex, 400, errorJson("empty body"));
            return;
        }
        String raw = new String(body, StandardCharsets.UTF_8);
        JsonElement parsed;
        try {
            parsed = JsonParser.parseString(raw);
        } catch (Exception e) {
            sendJson(ex, 400, errorJson("invalid JSON: " + e.getMessage()));
            return;
        }

        if (parsed.isJsonArray()) {
            com.google.gson.JsonArray out = new com.google.gson.JsonArray();
            for (JsonElement el : parsed.getAsJsonArray()) {
                if (!el.isJsonObject()) continue;
                JsonObject resp = protocol.handle(el.getAsJsonObject());
                if (resp != null) out.add(resp);
            }
            if (out.isEmpty()) {
                ex.sendResponseHeaders(202, -1);
            } else {
                sendJson(ex, 200, Json.toString(out));
            }
            return;
        }
        if (!parsed.isJsonObject()) {
            sendJson(ex, 400, errorJson("expected a JSON object or array"));
            return;
        }
        JsonObject resp = protocol.handle(parsed.getAsJsonObject());
        if (resp == null) {
            // notification — spec wants 202 Accepted, no body.
            ex.sendResponseHeaders(202, -1);
            return;
        }
        sendJson(ex, 200, Json.toString(resp));
    }

    // --- auth ---------------------------------------------------------------

    private AuthResult checkAuth(HttpExchange ex) {
        List<String> headers = ex.getRequestHeaders().get("Authorization");
        if (headers == null || headers.isEmpty()) {
            return new AuthResult(false, "no Authorization header", "-", tokenPrefix);
        }
        String header = headers.get(0);
        // Accept any case of "Bearer " and strip that prefix.
        int space = header.indexOf(' ');
        if (space < 0 || !"bearer".equalsIgnoreCase(header.substring(0, space))) {
            return new AuthResult(false, "non-bearer Authorization scheme", "-", tokenPrefix);
        }
        String presented = header.substring(space + 1).trim();
        if (presented.isEmpty()) {
            return new AuthResult(false, "empty bearer token", "-", tokenPrefix);
        }
        String prefix = presented.length() >= 4 ? presented.substring(0, 4) : "****";
        if (MessageDigest.isEqual(sha256(presented), tokenDigest)) {
            return new AuthResult(true, "ok", prefix, tokenPrefix);
        }
        // Token did not match. Keep the reason succinct; the log will carry
        // both the presented and expected prefixes so the operator can tell
        // "wrong token entirely" from "copy-paste mangled it".
        String reason = "bad token (len=" + presented.length()
                + ", expected len=" + tokenLength + ")";
        return new AuthResult(false, reason, prefix, tokenPrefix);
    }

    private static String remote(HttpExchange ex) {
        try {
            java.net.InetSocketAddress a = ex.getRemoteAddress();
            // InetSocketAddress.toString() prepends "/" for an unresolved hostname
            // (e.g. "/127.0.0.1:54234"); strip it for cleaner logs.
            return a.getAddress().getHostAddress() + ":" + a.getPort();
        } catch (Exception e) {
            return "unknown";
        }
    }

    private record AuthResult(boolean ok, String reason, String tokenPrefix, String expectedPrefix) {}

    private static byte[] sha256(String s) {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest(s.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    // --- io helpers ---------------------------------------------------------

    private byte[] readBody(HttpExchange ex) throws IOException {
        try (java.io.InputStream in = ex.getRequestBody();
             java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                if (out.size() + n > MAX_BODY_BYTES) {
                    throw new IOException("body too large");
                }
                out.write(buf, 0, n);
            }
            return out.toByteArray();
        }
    }

    private void sendJson(HttpExchange ex, int code, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(code, bytes.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    }

    private String errorJson(String msg) {
        JsonObject o = new JsonObject();
        o.addProperty("ok", false);
        o.addProperty("error", msg);
        return Json.toString(o);
    }
}
