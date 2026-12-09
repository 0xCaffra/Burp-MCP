package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

/**
 * {@code send_request} — the Repeater-equivalent. Builds an {@link HttpRequest}
 * from the arguments, runs it through {@link MontoyaApi#http()} so Burp's
 * proxy history captures it, and returns a trimmed response.
 */
public final class HttpTools {

    private static final int DEFAULT_BODY_LIMIT = 8192;
    private static final int MAX_BODY_LIMIT = 65536;

    private HttpTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api, ScopeGuard scope) {
        reg.register(new SendRequestTool(api, scope));
    }

    private record SendRequestTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "send_request"; }

        @Override public String description() {
            return "Send a single HTTP request through Burp (captured in proxy history). " +
                   "Scope check applies when enforce_scope is on.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("url", ProxyTools.sharedProp("string", "Full URL (http/https)"));
            props.add("method", ProxyTools.sharedProp("string",
                    "HTTP method (default GET)"));
            JsonObject headers = new JsonObject();
            headers.addProperty("type", "object");
            headers.addProperty("description",
                    "Additional headers; overrides defaults from the URL builder");
            headers.addProperty("additionalProperties", true);
            props.add("headers", headers);
            props.add("body", ProxyTools.sharedProp("string",
                    "Request body (string, raw)"));
            props.add("body_limit", ProxyTools.sharedProp("integer",
                    "Max response body chars to return (default 8192, cap 65536)"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("url");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String url = scope.check(Json.str(args, "url", ""));
            String method = Json.str(args, "method", "GET").toUpperCase();
            int bodyLimit = Math.max(0, Math.min(MAX_BODY_LIMIT,
                    Json.intOr(args, "body_limit", DEFAULT_BODY_LIMIT)));

            HttpRequest req = HttpRequest.httpRequestFromUrl(url).withMethod(method);
            if (args.has("headers") && args.get("headers").isJsonObject()) {
                JsonObject headers = args.getAsJsonObject("headers");
                for (String key : headers.keySet()) {
                    JsonElement v = headers.get(key);
                    if (v == null || v.isJsonNull()) continue;
                    req = req.withHeader(key, v.getAsString());
                }
            }
            if (args.has("body") && !args.get("body").isJsonNull()) {
                req = req.withBody(args.get("body").getAsString());
            }

            long t0 = System.currentTimeMillis();
            HttpRequestResponse rr = api.http().sendRequest(req);
            long elapsed = System.currentTimeMillis() - t0;

            JsonObject data = new JsonObject();
            data.addProperty("url", url);
            data.addProperty("method", method);
            if (rr.response() != null) {
                data.addProperty("status", rr.response().statusCode());
                data.addProperty("reason", rr.response().reasonPhrase() == null
                        ? "" : rr.response().reasonPhrase());
                data.addProperty("response_len", rr.response().toByteArray().length());
                JsonArray hdrs = new JsonArray();
                rr.response().headers().forEach(h -> hdrs.add(h.name() + ": " + h.value()));
                data.add("headers", hdrs);
                data.addProperty("body", ProxyTools.sharedExcerpt(
                        rr.response().bodyToString(), 0, bodyLimit));
            } else {
                data.addProperty("status", -1);
                data.addProperty("note", "no response received");
            }
            String summary = (rr.response() == null)
                    ? "no response"
                    : rr.response().statusCode() + " "
                            + (rr.response().reasonPhrase() == null ? "" : rr.response().reasonPhrase())
                            + " in " + elapsed + "ms";
            return Envelope.ok(name(), summary, data, elapsed);
        }
    }

    /** Shared helper: rebuild an HttpRequest from args without a scope check,
     *  for tools that get a request straight out of history. */
    public static HttpRequest requestFromArgs(JsonObject args) {
        String url = Json.str(args, "url", "");
        HttpRequest req = HttpRequest.httpRequestFromUrl(url)
                .withMethod(Json.str(args, "method", "GET").toUpperCase());
        if (args.has("headers") && args.get("headers").isJsonObject()) {
            JsonObject headers = args.getAsJsonObject("headers");
            for (String key : headers.keySet()) {
                JsonElement v = headers.get(key);
                if (v == null || v.isJsonNull()) continue;
                req = req.withHeader(key, v.getAsString());
            }
        }
        if (args.has("body") && !args.get("body").isJsonNull()) {
            req = req.withBody(args.get("body").getAsString());
        }
        return req;
    }
}
