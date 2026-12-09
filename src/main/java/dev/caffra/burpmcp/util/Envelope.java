package dev.caffra.burpmcp.util;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * Shared "agent-facing contract": every tool returns JSON with a one-line
 * {@code summary}, parsed {@code data}, and standard bookkeeping. Mirrors
 * A compact JSON envelope for tool results so callers can reuse the same
 * servers.
 */
public final class Envelope {

    private Envelope() {}

    public static JsonObject ok(String tool, String summary, JsonElement data) {
        JsonObject o = new JsonObject();
        o.addProperty("ok", true);
        o.addProperty("tool", tool);
        o.addProperty("summary", summary);
        if (data != null) o.add("data", data);
        return o;
    }

    public static JsonObject ok(String tool, String summary, JsonElement data, long durationMs) {
        JsonObject o = ok(tool, summary, data);
        o.addProperty("duration_ms", durationMs);
        return o;
    }

    public static JsonObject err(String tool, String message) {
        JsonObject o = new JsonObject();
        o.addProperty("ok", false);
        o.addProperty("tool", tool);
        o.addProperty("error", message == null ? "error" : message);
        return o;
    }

    /** Wrap a tool-call JSON envelope as an MCP tool-result content block. */
    public static JsonObject toContent(JsonObject envelope) {
        JsonObject content = new JsonObject();
        content.addProperty("type", "text");
        content.addProperty("text", Json.toPretty(envelope));

        com.google.gson.JsonArray contentArr = new com.google.gson.JsonArray();
        contentArr.add(content);

        JsonObject result = new JsonObject();
        result.add("content", contentArr);
        // MCP's isError flag mirrors our ok=false so hosts can short-circuit.
        boolean ok = envelope.has("ok") && envelope.get("ok").getAsBoolean();
        if (!ok) result.addProperty("isError", true);
        return result;
    }
}
