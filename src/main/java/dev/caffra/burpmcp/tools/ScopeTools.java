package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.config.Config;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

/**
 * Scope get / include / exclude. These touch Burp's Target scope directly —
 * what the operator sees in the Target &gt; Scope tab after the call.
 */
public final class ScopeTools {

    private ScopeTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api, ScopeGuard guard) {
        reg.register(new GetTool(api, guard));
        reg.register(new IncludeTool(api, guard));
        reg.register(new ExcludeTool(api, guard));
    }

    private record GetTool(MontoyaApi api, ScopeGuard guard) implements Tool {

        @Override public String name() { return "scope_get"; }
        @Override public String description() {
            return "Report the server's scope-enforcement knob and offer a probe URL to " +
                   "check whether Burp's Target scope would accept it.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("probe_url", ProxyTools.sharedProp("string",
                    "Optional URL to run Burp's isInScope check against"));
            return ProxyTools.sharedSchema(props);
        }

        @Override public JsonObject call(JsonObject args) {
            String probe = Json.str(args, "probe_url", "");
            JsonObject data = new JsonObject();
            data.addProperty("enforce_scope", guard.enforced());
            if (!probe.isEmpty()) {
                try {
                    data.addProperty("probe_url", probe);
                    data.addProperty("probe_in_burp_scope", api.scope().isInScope(probe));
                    data.addProperty("probe_allowed", guard.isAllowed(probe));
                } catch (Exception e) {
                    data.addProperty("probe_error", e.getMessage());
                }
            }
            return Envelope.ok(name(), "scope status", data);
        }
    }

    private record IncludeTool(MontoyaApi api, ScopeGuard guard) implements Tool {

        @Override public String name() { return "scope_include"; }
        @Override public String description() {
            return "Add a URL (or URL prefix) to Burp's Target scope include list.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("url", ProxyTools.sharedProp("string",
                    "URL to include; accepts a full URL or a prefix"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("url");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String url = Json.str(args, "url", "");
            if (url.isEmpty()) throw new IllegalArgumentException("url is required");
            api.scope().includeInScope(url);
            JsonObject data = new JsonObject();
            data.addProperty("url", url);
            data.addProperty("in_scope", api.scope().isInScope(url));
            return Envelope.ok(name(), "added to scope: " + url, data);
        }
    }

    private record ExcludeTool(MontoyaApi api, ScopeGuard guard) implements Tool {

        @Override public String name() { return "scope_exclude"; }
        @Override public String description() {
            return "Add a URL (or URL prefix) to Burp's Target scope EXCLUDE list.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("url", ProxyTools.sharedProp("string",
                    "URL to exclude; accepts a full URL or a prefix"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("url");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String url = Json.str(args, "url", "");
            if (url.isEmpty()) throw new IllegalArgumentException("url is required");
            api.scope().excludeFromScope(url);
            JsonObject data = new JsonObject();
            data.addProperty("url", url);
            data.addProperty("in_scope", api.scope().isInScope(url));
            return Envelope.ok(name(), "excluded from scope: " + url, data);
        }
    }
}
