package dev.caffra.burpmcp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.logging.Logging;
import dev.caffra.burpmcp.config.Config;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.http.McpHttpServer;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.tools.AnnotationTools;
import dev.caffra.burpmcp.tools.CollaboratorTools;
import dev.caffra.burpmcp.tools.ExportTools;
import dev.caffra.burpmcp.tools.HttpTools;
import dev.caffra.burpmcp.tools.InfoTools;
import dev.caffra.burpmcp.tools.ProxyTools;
import dev.caffra.burpmcp.tools.RepeaterIntruderTools;
import dev.caffra.burpmcp.tools.ScannerTools;
import dev.caffra.burpmcp.tools.ScopeTools;
import dev.caffra.burpmcp.tools.SequencerTools;
import dev.caffra.burpmcp.tools.SitemapTools;
import dev.caffra.burpmcp.ui.McpTab;
import dev.caffra.burpmcp.util.BurpMcpLogger;
import dev.caffra.burpmcp.util.TlsStore;
import dev.caffra.burpmcp.util.TokenStore;

import javax.net.ssl.SSLContext;
import java.nio.file.Path;

/**
 * Burp-MCP extension entry point. Owns the lifecycle of the HTTP server
 * and routes bind/auth/tls/server-enable changes from the UI through here.
 */
public final class BurpMcpExtension implements BurpExtension {

    public static final String NAME = "Burp-MCP";
    public static final String VERSION = "1.1.0";

    private final Object lifecycleLock = new Object();
    private Path home;
    private String token;
    private String keystorePassword;
    private Logging burpLog;
    private BurpMcpLogger log;
    private ToolRegistry registry;

    private Config config;
    private McpHttpServer server;
    private McpTab uiTab;
    private long startTimeMillis;

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME + " " + VERSION);
        this.burpLog = api.logging();
        this.home = TokenStore.home();
        this.log = new BurpMcpLogger(burpLog, home);
        this.startTimeMillis = System.currentTimeMillis();

        log.info("[init] Burp-MCP " + VERSION + " loading; home=" + home);

        this.config = Config.loadOrCreate(home, burpLog);
        this.token = TokenStore.loadOrCreate(home, burpLog);

        ScopeGuard scope = new ScopeGuard(api, config);
        this.registry = new ToolRegistry();

        InfoTools.register(registry, api, () -> config, startTimeMillis);
        ProxyTools.register(registry, api, scope);
        SitemapTools.register(registry, api, scope);
        ScopeTools.register(registry, api, scope);
        HttpTools.register(registry, api, scope);
        ScannerTools.register(registry, api, scope);
        CollaboratorTools.register(registry, api);
        AnnotationTools.register(registry, api);
        ExportTools.register(registry, api);
        RepeaterIntruderTools.register(registry, api);
        SequencerTools.register(registry, api, scope);

        log.info("[init] registered " + registry.size() + " tools");

        if (config.tlsEnabled()) ensureKeystoreReady();

        if (config.serverEnabled()) {
            try {
                startServer();
            } catch (Exception e) {
                log.error("[init] failed to start HTTP server: " + e);
                throw new RuntimeException(e);
            }
        } else {
            log.info("[init] server_enabled=false in config -- server left stopped");
        }

        uiTab = new McpTab(config, token, registry, TokenStore.tokenFile(home),
                log.logFile(), log,
                this::setBindAndPort, this::setAuthRequired, this::setServerEnabled,
                this::setTlsEnabled, this::regenerateKeystore,
                this::certFingerprintOrNull);
        api.userInterface().registerSuiteTab("Burp-MCP", uiTab.component());

        api.extension().registerUnloadingHandler(this::shutdown);
    }

    /** Apply a new bind (host + port) atomically. Restarts the server with the
     *  new values; on failure rolls back to the previous bind. */
    public void setBindAndPort(String newHost, int newPort) {
        synchronized (lifecycleLock) {
            if (newHost == null || newHost.isBlank()) {
                throw new IllegalArgumentException("host cannot be blank");
            }
            if (newPort <= 0 || newPort > 65535) {
                throw new IllegalArgumentException("port must be 1..65535 (got " + newPort + ")");
            }
            if (newHost.equals(config.host()) && newPort == config.port()) {
                log.info("[rebind] host/port unchanged (" + newHost + ":" + newPort + ")");
                return;
            }
            if (!config.serverEnabled()) {
                this.config = config.withHost(newHost).withPort(newPort);
                this.config.save(home, burpLog);
                log.info("[rebind] server disabled; recorded " + newHost + ":" + newPort + " for next start");
                if (uiTab != null) uiTab.onConfigChange(config);
                return;
            }
            String prev = config.host() + ":" + config.port();
            log.info("[rebind] " + prev + " -> " + newHost + ":" + newPort);
            Config next = config.withHost(newHost).withPort(newPort);
            Config previous = config;
            if (server != null) server.stop();

            try {
                this.config = next;
                startServer();
                next.save(home, burpLog);
                if (uiTab != null) uiTab.onConfigChange(next);
                log.info("[rebind] applied; now listening on " + next.endpoint());
            } catch (Exception e) {
                log.error("[rebind] to " + newHost + ":" + newPort + " failed: " + e
                        + "; reverting to " + prev);
                try {
                    this.config = previous;
                    startServer();
                } catch (Exception rollback) {
                    log.error("[rebind] rollback also failed: " + rollback);
                }
                throw new RuntimeException(e);
            }
        }
    }

    public void setAuthRequired(boolean newAuthRequired) {
        synchronized (lifecycleLock) {
            if (newAuthRequired == config.authRequired()) {
                log.info("[auth] setting unchanged (authRequired=" + newAuthRequired + ")");
                return;
            }
            log.info("[auth] authRequired " + config.authRequired() + " -> " + newAuthRequired);
            Config next = config.withAuthRequired(newAuthRequired);
            if (config.serverEnabled() && server != null) server.stop();
            try {
                this.config = next;
                if (next.serverEnabled()) startServer();
                next.save(home, burpLog);
                if (uiTab != null) uiTab.onConfigChange(next);
            } catch (Exception e) {
                log.error("[auth] toggle failed: " + e);
                throw new RuntimeException(e);
            }
        }
    }

    public void setServerEnabled(boolean enabled) {
        synchronized (lifecycleLock) {
            if (enabled == config.serverEnabled() && (enabled == (server != null))) {
                log.info("[server] state unchanged (enabled=" + enabled + ")");
                return;
            }
            log.info("[server] enabled " + config.serverEnabled() + " -> " + enabled);
            Config next = config.withServerEnabled(enabled);
            try {
                if (!enabled) {
                    if (server != null) { server.stop(); server = null; }
                    this.config = next;
                    log.info("[server] stopped");
                } else {
                    this.config = next;
                    if (next.tlsEnabled()) ensureKeystoreReady();
                    startServer();
                }
                next.save(home, burpLog);
                if (uiTab != null) uiTab.onConfigChange(next);
            } catch (Exception e) {
                log.error("[server] toggle failed: " + e);
                throw new RuntimeException(e);
            }
        }
    }

    /** Enable or disable TLS. Enabling creates the keystore on first use. */
    public void setTlsEnabled(boolean enabled) {
        synchronized (lifecycleLock) {
            if (enabled == config.tlsEnabled()) {
                log.info("[tls] setting unchanged (tls=" + enabled + ")");
                return;
            }
            log.info("[tls] " + config.tlsEnabled() + " -> " + enabled);
            if (enabled) ensureKeystoreReady();

            Config next = config.withTlsEnabled(enabled);
            if (config.serverEnabled() && server != null) server.stop();
            try {
                this.config = next;
                if (next.serverEnabled()) startServer();
                next.save(home, burpLog);
                if (uiTab != null) uiTab.onConfigChange(next);
            } catch (Exception e) {
                log.error("[tls] toggle failed: " + e);
                throw new RuntimeException(e);
            }
        }
    }

    /** Generate a new TLS keypair/certificate. If TLS is live, restarts the
     *  server so the new cert is served immediately. */
    public void regenerateKeystore() {
        synchronized (lifecycleLock) {
            try {
                if (keystorePassword == null) {
                    keystorePassword = TlsStore.loadOrCreatePassword(home);
                }
                TlsStore.regenerate(home, keystorePassword, log);
                if (config.tlsEnabled() && config.serverEnabled() && server != null) {
                    log.info("[tls] restarting server to pick up new certificate");
                    server.stop();
                    startServer();
                }
                if (uiTab != null) uiTab.onConfigChange(config);
            } catch (Exception e) {
                log.error("[tls] regenerate failed: " + e);
                throw new RuntimeException(e);
            }
        }
    }

    /** UI helper: current certificate SHA-256 fingerprint, or null if unavailable. */
    public String certFingerprintOrNull() {
        try {
            if (keystorePassword == null || !TlsStore.exists(home)) return null;
            return TlsStore.fingerprint(home, keystorePassword);
        } catch (Exception e) {
            return null;
        }
    }

    private void ensureKeystoreReady() {
        try {
            if (keystorePassword == null) {
                keystorePassword = TlsStore.loadOrCreatePassword(home);
            }
            if (!TlsStore.exists(home)) {
                log.info("[tls] no keystore found; generating a self-signed certificate");
                TlsStore.regenerate(home, keystorePassword, log);
            }
        } catch (Exception e) {
            log.error("[tls] keystore setup failed: " + e);
            throw new RuntimeException(e);
        }
    }

    private void startServer() throws java.io.IOException {
        SSLContext ssl = null;
        if (config.tlsEnabled()) {
            try {
                ssl = TlsStore.sslContext(home, keystorePassword);
            } catch (Exception e) {
                throw new java.io.IOException("TLS context build failed: " + e, e);
            }
        }
        server = new McpHttpServer(config, token, registry, log, ssl);
        server.start();
        log.info("[server] listening on " + config.endpoint()
                + "  (" + registry.size() + " tools)");
        log.info("[server] token file: " + TokenStore.tokenFile(home));
        log.info("[server] log file:   " + log.logFile());

        if (config.tlsEnabled()) {
            try {
                log.info("[server] TLS ON  cert=" + TlsStore.keystoreFile(home)
                        + "  SHA-256=" + TlsStore.fingerprint(home, keystorePassword));
            } catch (Exception e) {
                log.warn("[server] TLS ON  (fingerprint unavailable: " + e + ")");
            }
        } else {
            log.info("[server] TLS OFF (plain HTTP)");
        }

        if (config.authRequired()) {
            String fingerprint = token.length() >= 8
                    ? token.substring(0, 4) + "..." + token.substring(token.length() - 4)
                    + "  (len=" + token.length() + ")"
                    : "(invalid)";
            log.info("[server] bearer auth ON. Token fingerprint: " + fingerprint);
        } else {
            log.warn("[server] bearer auth OFF -- any client reaching " + config.host()
                    + ":" + config.port() + " can call tools. Only use this on a trusted network.");
        }
        if (config.enforceScope()) {
            log.info("[server] scope enforcement ON  (mode=" + config.scopeMode() + ")");
        } else {
            log.info("[server] scope enforcement OFF (any reachable target allowed)");
        }
        if ("0.0.0.0".equals(config.host())) {
            log.warn("[server] bound to 0.0.0.0. If connections from other hosts fail, "
                    + "check Windows Defender Firewall -- see README 'Opening the firewall' section.");
        }
    }

    private void shutdown() {
        synchronized (lifecycleLock) {
            if (server != null) {
                log.info("[shutdown] stopping server at " + config.endpoint());
                server.stop();
            }
        }
    }
}
