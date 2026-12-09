package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.sitemap.SiteMapFilter;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;

public final class SitemapTools {

    private SitemapTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api, ScopeGuard scope) {
        reg.register(new GetTool(api, scope));
    }

    private record GetTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "sitemap_get"; }

        @Override public String description() {
            return "List entries from Burp's site map, optionally filtered by URL prefix " +
                   "and limited to in-scope items.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("prefix", ProxyTools.sharedProp("string",
                    "URL prefix passed to SiteMapFilter.prefixFilter"));
            props.add("in_scope_only", ProxyTools.sharedProp("boolean",
                    "Keep only Burp-in-scope entries"));
            props.add("limit", ProxyTools.sharedProp("integer",
                    "Max entries to return (default 100, cap 500)"));
            return ProxyTools.sharedSchema(props);
        }

        @Override public JsonObject call(JsonObject args) {
            String prefix = Json.str(args, "prefix", "");
            boolean inScopeOnly = Json.boolOr(args, "in_scope_only", false);
            int limit = ProxyTools.sharedClampLimit(Json.intOr(args, "limit", 100));

            List<HttpRequestResponse> items = prefix.isEmpty()
                    ? api.siteMap().requestResponses()
                    : api.siteMap().requestResponses(SiteMapFilter.prefixFilter(prefix));

            JsonArray out = new JsonArray();
            int scanned = 0;
            for (HttpRequestResponse item : items) {
                scanned++;
                if (out.size() >= limit) break;
                var req = item.request();
                if (req == null) continue;
                if (inScopeOnly && !api.scope().isInScope(req.url())) continue;

                JsonObject row = new JsonObject();
                row.addProperty("method", req.method());
                row.addProperty("url", req.url());
                var resp = item.response();
                row.addProperty("status", resp == null ? -1 : resp.statusCode());
                row.addProperty("response_len", resp == null ? -1 : resp.toByteArray().length());
                out.add(row);
            }
            String summary = String.format(
                    "returned %d of %d sitemap entries%s",
                    out.size(), scanned, prefix.isEmpty() ? "" : " under '" + prefix + "'");
            return Envelope.ok(name(), summary, out);
        }
    }
}
