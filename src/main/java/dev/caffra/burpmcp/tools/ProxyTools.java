package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;
import java.util.regex.Pattern;

/**
 * Tools that read Burp's proxy history.
 *
 * <p>Items are identified by their index in {@code api.proxy().history()} at
 * the moment of the call. The list is append-only during a Burp project
 * session, so an ID returned by {@code proxy_get_history} stays valid for
 * subsequent {@code proxy_get_message}, {@code send_to_repeater}, etc. calls
 * until the user clears the history.
 */
public final class ProxyTools {

    private static final int DEFAULT_LIMIT = 50;
    private static final int MAX_LIMIT = 500;
    private static final int BODY_EXCERPT = 4096;

    private ProxyTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api, ScopeGuard scope) {
        reg.register(new GetHistoryTool(api, scope));
        reg.register(new SearchTool(api, scope));
        reg.register(new GetMessageTool(api));
    }

    // --- proxy_get_history --------------------------------------------------

    private record GetHistoryTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "proxy_get_history"; }

        @Override public String description() {
            return "List proxy history items with simple filters. Returns short summaries; " +
                   "use proxy_get_message for the full request/response of an id.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("url_regex", prop("string", "Regex applied to the full URL"));
            props.add("method", prop("string", "HTTP method filter (GET, POST, ...)"));
            props.add("status_min", prop("integer", "Minimum HTTP status (inclusive)"));
            props.add("status_max", prop("integer", "Maximum HTTP status (inclusive)"));
            props.add("in_scope_only", prop("boolean", "Keep only Burp-in-scope items"));
            props.add("limit", prop("integer", "Max items to return (default 50, cap 500)"));
            return schema(props);
        }

        @Override public JsonObject call(JsonObject args) {
            String urlRegex = Json.str(args, "url_regex", "");
            String method = Json.str(args, "method", "").toUpperCase();
            int statusMin = Json.intOr(args, "status_min", -1);
            int statusMax = Json.intOr(args, "status_max", -1);
            boolean inScopeOnly = Json.boolOr(args, "in_scope_only", false);
            int limit = clampLimit(Json.intOr(args, "limit", DEFAULT_LIMIT));

            Pattern urlPattern = urlRegex.isEmpty() ? null : Pattern.compile(urlRegex);

            List<ProxyHttpRequestResponse> history = api.proxy().history();
            JsonArray out = new JsonArray();
            int scanned = 0;
            for (int i = 0; i < history.size() && out.size() < limit; i++) {
                ProxyHttpRequestResponse item = history.get(i);
                scanned++;
                var req = item.finalRequest();
                if (req == null) continue;
                if (!method.isEmpty() && !req.method().equalsIgnoreCase(method)) continue;
                if (urlPattern != null && !urlPattern.matcher(req.url()).find()) continue;

                var resp = item.originalResponse();
                int status = resp == null ? -1 : resp.statusCode();
                if (statusMin >= 0 && status >= 0 && status < statusMin) continue;
                if (statusMax >= 0 && status >= 0 && status > statusMax) continue;

                if (inScopeOnly && !api.scope().isInScope(req.url())) continue;

                out.add(summarise(i, item));
            }
            String summary = String.format(
                    "returned %d of %d scanned history items (total=%d)",
                    out.size(), scanned, history.size());
            return Envelope.ok(name(), summary, out);
        }
    }

    // --- proxy_search -------------------------------------------------------

    private record SearchTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "proxy_search"; }

        @Override public String description() {
            return "Regex-search the proxy history. 'where' picks request/response/both; " +
                   "a short match excerpt is returned per hit.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("pattern", required("string", "Regex pattern to search for"));
            props.add("where", prop("string", "request | response | both (default both)"));
            props.add("in_scope_only", prop("boolean", "Keep only Burp-in-scope items"));
            props.add("limit", prop("integer", "Max hits (default 50, cap 500)"));
            JsonObject s = schema(props);
            s.get("required").getAsJsonArray().add("pattern");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String pattern = Json.str(args, "pattern", "");
            if (pattern.isEmpty()) throw new IllegalArgumentException("pattern is required");
            Pattern p = Pattern.compile(pattern);
            String where = Json.str(args, "where", "both").toLowerCase();
            boolean inScopeOnly = Json.boolOr(args, "in_scope_only", false);
            int limit = clampLimit(Json.intOr(args, "limit", DEFAULT_LIMIT));

            boolean searchReq = !where.equals("response");
            boolean searchResp = !where.equals("request");

            List<ProxyHttpRequestResponse> history = api.proxy().history();
            JsonArray out = new JsonArray();
            for (int i = 0; i < history.size() && out.size() < limit; i++) {
                ProxyHttpRequestResponse item = history.get(i);
                var req = item.finalRequest();
                if (req == null) continue;
                if (inScopeOnly && !api.scope().isInScope(req.url())) continue;

                String matchIn = null;
                int matchStart = 0;
                String matchSrc = null;

                if (searchReq) {
                    String reqStr = renderRequest(req);
                    java.util.regex.Matcher m = p.matcher(reqStr);
                    if (m.find()) { matchIn = "request"; matchStart = m.start(); matchSrc = reqStr; }
                }
                if (matchIn == null && searchResp && item.originalResponse() != null) {
                    String respStr = renderResponse(item.originalResponse());
                    java.util.regex.Matcher m = p.matcher(respStr);
                    if (m.find()) { matchIn = "response"; matchStart = m.start(); matchSrc = respStr; }
                }
                if (matchIn == null) continue;

                JsonObject row = summarise(i, item);
                row.addProperty("match_in", matchIn);
                row.addProperty("match_excerpt",
                        excerpt(matchSrc, Math.max(0, matchStart - 40), 240));
                out.add(row);
            }
            return Envelope.ok(name(), out.size() + " match(es)", out);
        }
    }

    // --- proxy_get_message --------------------------------------------------

    private record GetMessageTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "proxy_get_message"; }

        @Override public String description() {
            return "Return the full request + response (headers + body excerpt) for a history id.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", required("integer", "History index returned by proxy_get_history"));
            props.add("body_limit", prop("integer",
                    "Max body chars to include (default 4096, cap 65536)"));
            JsonObject s = schema(props);
            s.get("required").getAsJsonArray().add("id");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            int id = Json.intOr(args, "id", -1);
            int limit = Math.max(0, Math.min(65536, Json.intOr(args, "body_limit", BODY_EXCERPT)));
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            if (id < 0 || id >= history.size()) {
                throw new IllegalArgumentException(
                        "id " + id + " is out of range [0," + history.size() + ")");
            }
            ProxyHttpRequestResponse item = history.get(id);
            JsonObject data = messageData(id, item, limit);
            return Envelope.ok(name(), "returned history item #" + id, data);
        }
    }

    // --- shared helpers -----------------------------------------------------

    static JsonObject summarise(int id, ProxyHttpRequestResponse item) {
        JsonObject o = new JsonObject();
        o.addProperty("id", id);
        var req = item.finalRequest();
        o.addProperty("method", req == null ? "" : req.method());
        o.addProperty("url", req == null ? "" : req.url());
        var resp = item.originalResponse();
        o.addProperty("status", resp == null ? -1 : resp.statusCode());
        o.addProperty("response_len", resp == null ? -1 : resp.toByteArray().length());
        if (item.annotations() != null) {
            String note = item.annotations().notes();
            if (note != null && !note.isBlank()) o.addProperty("note", note);
            var color = item.annotations().highlightColor();
            if (color != null && color != burp.api.montoya.core.HighlightColor.NONE) {
                o.addProperty("highlight", color.name());
            }
        }
        return o;
    }

    static JsonObject messageData(int id, ProxyHttpRequestResponse item, int bodyLimit) {
        JsonObject o = summarise(id, item);
        var req = item.finalRequest();
        if (req != null) {
            JsonObject r = new JsonObject();
            r.addProperty("http_version", req.httpVersion());
            JsonArray headers = new JsonArray();
            req.headers().forEach(h -> headers.add(h.name() + ": " + h.value()));
            r.add("headers", headers);
            r.addProperty("body",
                    excerpt(req.bodyToString(), 0, bodyLimit));
            o.add("request", r);
        }
        var resp = item.originalResponse();
        if (resp != null) {
            JsonObject r = new JsonObject();
            r.addProperty("status", resp.statusCode());
            r.addProperty("reason", resp.reasonPhrase() == null ? "" : resp.reasonPhrase());
            JsonArray headers = new JsonArray();
            resp.headers().forEach(h -> headers.add(h.name() + ": " + h.value()));
            r.add("headers", headers);
            r.addProperty("body",
                    excerpt(resp.bodyToString(), 0, bodyLimit));
            o.add("response", r);
        }
        return o;
    }

    static int clampLimit(int l) {
        if (l <= 0) return DEFAULT_LIMIT;
        return Math.min(l, MAX_LIMIT);
    }

    static String excerpt(String src, int from, int limit) {
        if (src == null) return "";
        if (limit <= 0) return "";
        int start = Math.max(0, Math.min(src.length(), from));
        int end = Math.min(src.length(), start + limit);
        String slice = src.substring(start, end);
        if (end < src.length()) {
            slice += "\n[... " + (src.length() - end) + " more chars truncated ...]";
        }
        return slice;
    }

    static JsonObject schema(JsonObject properties) {
        JsonObject s = new JsonObject();
        s.addProperty("type", "object");
        s.add("properties", properties);
        s.add("required", new JsonArray());
        s.addProperty("additionalProperties", false);
        return s;
    }

    static JsonObject prop(String type, String description) {
        JsonObject p = new JsonObject();
        p.addProperty("type", type);
        p.addProperty("description", description);
        return p;
    }

    static JsonObject required(String type, String description) {
        return prop(type, description);
    }

    /** Convenience to give sibling tool files access to shared helpers. */
    public static int sharedClampLimit(int l) { return clampLimit(l); }
    public static JsonObject sharedSchema(JsonObject props) { return schema(props); }
    public static JsonObject sharedProp(String type, String desc) { return prop(type, desc); }
    public static String sharedExcerpt(String s, int from, int limit) { return excerpt(s, from, limit); }

    /** Stable string form of a request for regex searches. */
    static String renderRequest(burp.api.montoya.http.message.requests.HttpRequest req) {
        StringBuilder sb = new StringBuilder();
        sb.append(req.method()).append(' ').append(req.url()).append('\n');
        req.headers().forEach(h -> sb.append(h.name()).append(": ").append(h.value()).append('\n'));
        sb.append('\n').append(req.bodyToString());
        return sb.toString();
    }

    /** Stable string form of a response for regex searches. */
    static String renderResponse(burp.api.montoya.http.message.responses.HttpResponse resp) {
        StringBuilder sb = new StringBuilder();
        sb.append(resp.statusCode());
        if (resp.reasonPhrase() != null) sb.append(' ').append(resp.reasonPhrase());
        sb.append('\n');
        resp.headers().forEach(h -> sb.append(h.name()).append(": ").append(h.value()).append('\n'));
        sb.append('\n').append(resp.bodyToString());
        return sb.toString();
    }
}
