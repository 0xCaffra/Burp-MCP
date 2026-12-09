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
import dev.caffra.burpmcp.tools.SitemapTools;
import dev.caffra.burpmcp.ui.McpTab;
import dev.caffra.burpmcp.util.BurpMcpLogger;
import dev.caffra.burpmcp.util.TokenStore;

import java.nio.file.Path;

/**
 * Burp-MCP extension entry point.
 *
 * On load: read config, generate/load the bearer token, build the tool
 * registry, start the streamable-HTTP MCP server, and register a Burp UI
 * tab showing the current endpoint + token with a bind-host switcher.
 */
public final class BurpMcpExtension implements BurpExtension {

    public static final String NAME = "Burp-MCP";
    public static final String VERSION = "1.0.0";

    private final Object lifecycleLock = new Object();
    private Path home;
    private String token;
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

        log.info("[init] registered " + registry.size() + " tools");

        try {
            startServer();
        } catch (Exception e) {
            log.error("[init] failed to start HTTP server: " + e);
            throw new RuntimeException(e);
        }

        uiTab = new McpTab(config, token, registry, TokenStore.tokenFile(home),
                log.logFile(), this::rebindTo, this::setAuthRequired);
        api.userInterface().registerSuiteTab("Burp-MCP", uiTab.component());

        api.extension().registerUnloadingHandler(this::shutdown);
    }

    /** Stop the current server (if any) and bring one up on the new host.
     *  Persists the change to config.json so it survives reloads. */
    public void rebindTo(String newHost) {
        synchronized (lifecycleLock) {
            if (newHost == null || newHost.isBlank()) {
                throw new IllegalArgumentException("host cannot be blank");
            }
            if (newHost.equals(config.host())) {
                log.info("[rebind] bind host unchanged (" + newHost + ")");
                return;
            }
            log.info("[rebind] " + config.host() + " -> " + newHost);
            Config next = config.withHost(newHost);
            McpHttpServer old = server;
            String oldHost = old == null ? "127.0.0.1" : old.bindHost();
            if (old != null) old.stop();

            try {
                this.config = next;
                startServer();
                next.save(home, burpLog);
                if (uiTab != null) uiTab.onConfigChange(next);
                log.info("[rebind] applied; now listening on " + next.endpoint());
            } catch (Exception e) {
                log.error("[rebind] to " + newHost + " failed: " + e + "; reverting to " + oldHost);
                try {
                    this.config = config.withHost(oldHost);
                    startServer();
                } catch (Exception rollback) {
                    log.error("[rebind] rollback also failed: " + rollback);
                }
                throw new RuntimeException(e);
            }
        }
    }

    /** Enable or disable bearer-auth enforcement, restart the server, persist. */
    public void setAuthRequired(boolean newAuthRequired) {
        synchronized (lifecycleLock) {
            if (newAuthRequired == config.authRequired()) {
                log.info("[auth] setting unchanged (authRequired=" + newAuthRequired + ")");
                return;
            }
            log.info("[auth] authRequired " + config.authRequired() + " -> " + newAuthRequired);
            Config next = config.withAuthRequired(newAuthRequired);
            if (server != null) server.stop();
            try {
                this.config = next;
                startServer();
                next.save(home, burpLog);
                if (uiTab != null) uiTab.onConfigChange(next);
            } catch (Exception e) {
                log.error("[auth] toggle failed: " + e);
                throw new RuntimeException(e);
            }
        }
    }

    private void startServer() throws java.io.IOException {
        server = new McpHttpServer(config, token, registry, log);
        server.start();
        log.info("[server] listening on " + config.endpoint()
                + "  (" + registry.size() + " tools)");
        log.info("[server] token file: " + TokenStore.tokenFile(home));
        log.info("[server] log file:   " + log.logFile());
        if (config.authRequired()) {
            log.info("[server] bearer auth ON");
        } else {
            log.warn("[server] bearer auth OFF — any client reaching " + config.host()
                    + ":" + config.port() + " can call tools. Only use this on a trusted network.");
        }
        if (config.enforceScope()) {
            log.info("[server] scope enforcement ON  (mode=" + config.scopeMode() + ")");
        } else {
            log.info("[server] scope enforcement OFF (any reachable target allowed)");
        }
        if ("0.0.0.0".equals(config.host())) {
            log.warn("[server] bound to 0.0.0.0. If connections from other hosts fail, "
                    + "check Windows Defender Firewall — see README 'Opening the firewall' section.");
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
