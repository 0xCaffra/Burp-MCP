package dev.caffra.burpmcp.config;

import burp.api.montoya.logging.Logging;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Runtime configuration loaded from $HOME/.burp-mcp/config.json.
 *
 * <p>A missing config file is fine -- the server falls back to localhost:8900
 * with no scope enforcement. A malformed file is loud (logged) and falls
 * closed to the defaults; it never crashes extension load.
 */
public final class Config {

    public enum ScopeMode { BURP, LIST }

    private final String host;
    private final int port;
    private final boolean serverEnabled;
    private final boolean authRequired;
    private final boolean tlsEnabled;
    private final boolean enforceScope;
    private final ScopeMode scopeMode;
    private final List<String> scope;

    public Config(String host, int port, boolean serverEnabled, boolean authRequired,
                  boolean tlsEnabled, boolean enforceScope, ScopeMode scopeMode,
                  List<String> scope) {
        this.host = host;
        this.port = port;
        this.serverEnabled = serverEnabled;
        this.authRequired = authRequired;
        this.tlsEnabled = tlsEnabled;
        this.enforceScope = enforceScope;
        this.scopeMode = scopeMode;
        this.scope = List.copyOf(scope);
    }

    public static Config defaults() {
        return new Config("127.0.0.1", 8900, true, true, false, false, ScopeMode.BURP, List.of());
    }

    public static Config loadOrCreate(Path home, Logging log) {
        Path file = home.resolve("config.json");
        if (!Files.isRegularFile(file)) {
            return defaults();
        }
        try {
            String raw = Files.readString(file);
            JsonElement root = JsonParser.parseString(raw);
            if (!root.isJsonObject()) {
                log.logToError("[Burp-MCP] config.json is not an object; using defaults");
                return defaults();
            }
            JsonObject obj = root.getAsJsonObject();
            String host = obj.has("host") ? obj.get("host").getAsString() : "127.0.0.1";
            int port = obj.has("port") ? obj.get("port").getAsInt() : 8900;
            boolean authRequired = !obj.has("auth_required") || obj.get("auth_required").getAsBoolean();
            boolean serverEnabled = !obj.has("server_enabled") || obj.get("server_enabled").getAsBoolean();
            // tls defaults to FALSE for backwards compat; opt-in is deliberate so
            // existing clients don't break on an unannounced scheme flip.
            boolean tlsEnabled = obj.has("tls") && obj.get("tls").getAsBoolean();
            boolean enforce = obj.has("enforce_scope") && obj.get("enforce_scope").getAsBoolean();

            ScopeMode mode = ScopeMode.BURP;
            if (obj.has("scope_mode")) {
                String m = obj.get("scope_mode").getAsString().toLowerCase();
                mode = switch (m) {
                    case "list" -> ScopeMode.LIST;
                    case "burp" -> ScopeMode.BURP;
                    default -> {
                        log.logToError("[Burp-MCP] unknown scope_mode=" + m + "; defaulting to burp");
                        yield ScopeMode.BURP;
                    }
                };
            }

            List<String> entries = new ArrayList<>();
            if (obj.has("scope") && obj.get("scope").isJsonArray()) {
                JsonArray arr = obj.getAsJsonArray("scope");
                for (JsonElement el : arr) {
                    entries.add(el.getAsString().trim());
                }
            }

            if (port <= 0 || port > 65535) {
                log.logToError("[Burp-MCP] invalid port=" + port + "; using 8900");
                port = 8900;
            }
            return new Config(host, port, serverEnabled, authRequired, tlsEnabled,
                    enforce, mode, entries);
        } catch (Exception e) {
            log.logToError("[Burp-MCP] config.json malformed (" + e + "); using defaults");
            return defaults();
        }
    }

    public String host() { return host; }
    public int port() { return port; }
    public boolean serverEnabled() { return serverEnabled; }
    public boolean authRequired() { return authRequired; }
    public boolean tlsEnabled() { return tlsEnabled; }
    public boolean enforceScope() { return enforceScope; }
    public ScopeMode scopeMode() { return scopeMode; }
    public List<String> scope() { return scope; }

    public String scheme() { return tlsEnabled ? "https" : "http"; }

    public String endpoint() {
        return scheme() + "://" + host + ":" + port + "/mcp";
    }

    // --- immutable updates --------------------------------------------------

    public Config withHost(String newHost) {
        return new Config(newHost, port, serverEnabled, authRequired, tlsEnabled, enforceScope, scopeMode, scope);
    }

    public Config withPort(int newPort) {
        return new Config(host, newPort, serverEnabled, authRequired, tlsEnabled, enforceScope, scopeMode, scope);
    }

    public Config withAuthRequired(boolean newAuthRequired) {
        return new Config(host, port, serverEnabled, newAuthRequired, tlsEnabled, enforceScope, scopeMode, scope);
    }

    public Config withServerEnabled(boolean newServerEnabled) {
        return new Config(host, port, newServerEnabled, authRequired, tlsEnabled, enforceScope, scopeMode, scope);
    }

    public Config withTlsEnabled(boolean newTlsEnabled) {
        return new Config(host, port, serverEnabled, authRequired, newTlsEnabled, enforceScope, scopeMode, scope);
    }

    // --- persistence --------------------------------------------------------

    public void save(Path home, Logging log) {
        try {
            Files.createDirectories(home);
            Path file = home.resolve("config.json");
            Path tmp = home.resolve("config.json.tmp");

            JsonObject obj = new JsonObject();
            obj.addProperty("version", "1.0.0");
            obj.addProperty("host", host);
            obj.addProperty("port", port);
            obj.addProperty("endpoint", endpoint());
            obj.addProperty("server_enabled", serverEnabled);
            obj.addProperty("auth_required", authRequired);
            obj.addProperty("tls", tlsEnabled);
            obj.addProperty("enforce_scope", enforceScope);
            obj.addProperty("scope_mode", scopeMode.name().toLowerCase());
            JsonArray arr = new JsonArray();
            for (String s : scope) arr.add(s);
            obj.add("scope", arr);

            Files.writeString(tmp, obj.toString() + "\n");
            try {
                Files.setPosixFilePermissions(tmp, java.util.Set.of(
                        java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                        java.nio.file.attribute.PosixFilePermission.OWNER_WRITE));
            } catch (UnsupportedOperationException ignored) {
                // Windows: user profile ACL already constrains access.
            }
            Files.move(tmp, file,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            log.logToError("[Burp-MCP] failed to save config.json: " + e);
            throw new RuntimeException(e);
        }
    }
}
