package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;

/**
 * Export a history request as something the operator can paste elsewhere.
 * {@code export_curl} for now; room here for {@code export_har}, raw, etc.
 */
public final class ExportTools {

    private static final int MAX_BODY_FOR_CURL = 64 * 1024;

    private ExportTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api) {
        reg.register(new CurlTool(api));
    }

    private record CurlTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "export_curl"; }
        @Override public String description() {
            return "Render a proxy-history request as a copy-pasteable curl command.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", ProxyTools.sharedProp("integer", "Proxy history id"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("id");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            int id = Json.intOr(args, "id", -1);
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            if (id < 0 || id >= history.size()) throw new IllegalArgumentException("id out of range");
            HttpRequest req = history.get(id).finalRequest();
            if (req == null) throw new IllegalArgumentException("history item has no request");

            StringBuilder sb = new StringBuilder("curl");
            sb.append(" -X ").append(shell(req.method()));
            sb.append(" ").append(shell(req.url()));
            for (HttpHeader h : req.headers()) {
                String n = h.name();
                if ("host".equalsIgnoreCase(n) || "content-length".equalsIgnoreCase(n)) continue;
                sb.append(" \\\n  -H ").append(shell(n + ": " + h.value()));
            }
            String body = req.bodyToString();
            if (body != null && !body.isEmpty()) {
                if (body.length() > MAX_BODY_FOR_CURL) {
                    body = body.substring(0, MAX_BODY_FOR_CURL) + "...TRUNCATED";
                }
                sb.append(" \\\n  --data-binary ").append(shell(body));
            }

            JsonObject data = new JsonObject();
            data.addProperty("id", id);
            data.addProperty("curl", sb.toString());
            return Envelope.ok(name(), "curl command for #" + id, data);
        }

        /** POSIX single-quote escape so headers/bodies cannot break out. */
        private static String shell(String s) {
            if (s == null) return "''";
            return "'" + s.replace("'", "'\"'\"'") + "'";
        }
    }
}
