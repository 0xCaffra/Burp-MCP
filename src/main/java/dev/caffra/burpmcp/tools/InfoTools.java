package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.BurpMcpExtension;
import dev.caffra.burpmcp.config.Config;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.function.Supplier;

/**
 * Agent-facing introspection: version, config, tool count, Burp version,
 * uptime. Mirrors Kali-MCP's {@code lab_status}/{@code lab_info} so an
 * agent that already knows how to open a lab here with a self-check has
 * the same hook for Burp-MCP.
 */
public final class InfoTools {

    private InfoTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api,
                                Supplier<Config> configSupplier,
                                long startTimeMillis) {
        reg.register(new InfoTool(api, configSupplier, startTimeMillis, reg));
    }

    private record InfoTool(MontoyaApi api,
                            Supplier<Config> configSupplier,
                            long startTimeMillis,
                            ToolRegistry registry) implements Tool {

        @Override public String name() { return "mcp_info"; }
        @Override public String description() {
            return "Report Burp-MCP server state: version, bind, auth/scope settings, " +
                   "tool count, Burp version, and uptime in seconds.";
        }

        @Override public JsonObject inputSchema() { return Tool.emptyObjectSchema(); }

        @Override public JsonObject call(JsonObject args) {
            Config cfg = configSupplier.get();
            JsonObject data = new JsonObject();
            data.addProperty("name", BurpMcpExtension.NAME);
            data.addProperty("version", BurpMcpExtension.VERSION);
            data.addProperty("endpoint", cfg.endpoint());
            data.addProperty("host", cfg.host());
            data.addProperty("port", cfg.port());
            data.addProperty("auth_required", cfg.authRequired());
            data.addProperty("enforce_scope", cfg.enforceScope());
            data.addProperty("scope_mode", cfg.scopeMode().name().toLowerCase());

            JsonArray tools = new JsonArray();
            registry.all().forEach(t -> tools.add(t.name()));
            data.add("tools", tools);
            data.addProperty("tool_count", registry.size());

            try {
                data.addProperty("burp_version", api.burpSuite().version().toString());
            } catch (Exception e) {
                data.addProperty("burp_version", "unknown");
            }
            long uptimeMs = System.currentTimeMillis() - startTimeMillis;
            data.addProperty("uptime_seconds", uptimeMs / 1000L);

            String summary = BurpMcpExtension.NAME + " " + BurpMcpExtension.VERSION
                    + " up " + (uptimeMs / 1000L) + "s on " + cfg.endpoint()
                    + (cfg.authRequired() ? " [auth]" : " [NO AUTH]");
            return Envelope.ok(name(), summary, data);
        }
    }
}
