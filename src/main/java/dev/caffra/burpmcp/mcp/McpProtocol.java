package dev.caffra.burpmcp.mcp;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.BurpMcpExtension;
import dev.caffra.burpmcp.util.BurpMcpLogger;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

/**
 * JSON-RPC 2.0 dispatcher for the MCP methods this server supports.
 *
 * <p>Supported methods:
 * <ul>
 *   <li>{@code initialize} — protocol handshake</li>
 *   <li>{@code tools/list} — advertise tools</li>
 *   <li>{@code tools/call} — invoke a tool</li>
 *   <li>{@code ping} — liveness</li>
 *   <li>{@code notifications/initialized} — no-op acknowledgement</li>
 * </ul>
 */
public final class McpProtocol {

    public static final String PROTOCOL_VERSION = "2025-06-18";

    private final ToolRegistry registry;
    private final BurpMcpLogger log;

    public McpProtocol(ToolRegistry registry, BurpMcpLogger log) {
        this.registry = registry;
        this.log = log;
    }

    /** @return the JSON-RPC response, or {@code null} for notifications. */
    public JsonObject handle(JsonObject request) {
        String method = Json.str(request, "method", "");
        JsonElement idEl = request.has("id") ? request.get("id") : null;
        boolean isNotification = idEl == null || idEl.isJsonNull();

        try {
            return switch (method) {
                case "initialize" -> response(idEl, initialize());
                case "notifications/initialized" -> null;  // ack only
                case "ping" -> response(idEl, new JsonObject());
                case "tools/list" -> response(idEl, toolsList());
                case "tools/call" -> response(idEl, toolsCall(request));
                default -> isNotification ? null : error(idEl, -32601, "Method not found: " + method);
            };
        } catch (ProtocolException pe) {
            return isNotification ? null : error(idEl, pe.code, pe.getMessage());
        } catch (Exception e) {
            log.logToError("[Burp-MCP] dispatch error on " + method + ": " + e);
            return isNotification ? null : error(idEl, -32603, "Internal error: " + e.getMessage());
        }
    }

    private JsonObject initialize() {
        JsonObject capabilities = new JsonObject();
        JsonObject toolsCap = new JsonObject();
        toolsCap.addProperty("listChanged", false);
        capabilities.add("tools", toolsCap);

        JsonObject serverInfo = new JsonObject();
        serverInfo.addProperty("name", BurpMcpExtension.NAME);
        serverInfo.addProperty("version", BurpMcpExtension.VERSION);

        JsonObject result = new JsonObject();
        result.addProperty("protocolVersion", PROTOCOL_VERSION);
        result.add("capabilities", capabilities);
        result.add("serverInfo", serverInfo);
        return result;
    }

    private JsonObject toolsList() {
        JsonObject result = new JsonObject();
        result.add("tools", registry.listJson());
        return result;
    }

    private JsonObject toolsCall(JsonObject request) throws ProtocolException {
        JsonObject params = Json.objOr(request, "params");
        String name = Json.str(params, "name", "");
        if (name.isEmpty()) throw new ProtocolException(-32602, "tools/call missing 'name'");

        Tool tool = registry.get(name);
        if (tool == null) {
            log.warn("[tool] unknown tool requested: " + name);
            throw new ProtocolException(-32602, "Unknown tool: " + name);
        }

        JsonObject args = params.has("arguments") && params.get("arguments").isJsonObject()
                ? params.getAsJsonObject("arguments") : new JsonObject();
        String argsPreview = truncate(Json.toString(args), 200);
        log.toolCallStart(name, argsPreview);

        long t0 = System.currentTimeMillis();
        JsonObject envelope;
        try {
            envelope = tool.call(args);
            if (envelope == null) envelope = Envelope.err(name, "tool returned no envelope");
            if (!envelope.has("duration_ms")) {
                envelope.addProperty("duration_ms", System.currentTimeMillis() - t0);
            }
        } catch (IllegalArgumentException iae) {
            envelope = Envelope.err(name, iae.getMessage());
        } catch (Exception e) {
            log.error("[tool] " + name + " threw: " + e);
            envelope = Envelope.err(name, e.getClass().getSimpleName() + ": " + e.getMessage());
        }

        long elapsed = System.currentTimeMillis() - t0;
        boolean ok = envelope.has("ok") && envelope.get("ok").getAsBoolean();
        if (ok) {
            String summary = envelope.has("summary")
                    ? envelope.get("summary").getAsString() : "";
            log.toolCallOk(name, elapsed, truncate(summary, 160));
        } else {
            String error = envelope.has("error")
                    ? envelope.get("error").getAsString() : "unknown";
            log.toolCallErr(name, elapsed, truncate(error, 160));
        }
        return Envelope.toContent(envelope);
    }

    private static String truncate(String s, int limit) {
        if (s == null) return "";
        return s.length() <= limit ? s : s.substring(0, limit) + "...";
    }

    private JsonObject response(JsonElement id, JsonObject result) {
        JsonObject r = new JsonObject();
        r.addProperty("jsonrpc", "2.0");
        if (id != null) r.add("id", id);
        r.add("result", result);
        return r;
    }

    private JsonObject error(JsonElement id, int code, String message) {
        JsonObject err = new JsonObject();
        err.addProperty("code", code);
        err.addProperty("message", message);

        JsonObject r = new JsonObject();
        r.addProperty("jsonrpc", "2.0");
        if (id != null) r.add("id", id); else r.add("id", com.google.gson.JsonNull.INSTANCE);
        r.add("error", err);
        return r;
    }

    private static final class ProtocolException extends Exception {
        final int code;
        ProtocolException(int code, String message) { super(message); this.code = code; }
    }
}
