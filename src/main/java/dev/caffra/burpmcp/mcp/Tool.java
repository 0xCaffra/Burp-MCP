package dev.caffra.burpmcp.mcp;

import com.google.gson.JsonObject;

/**
 * One MCP tool. The {@link #inputSchema()} is a valid JSON Schema object
 * (draft-07 subset) that the host uses for parameter validation and UI hints;
 * {@link #call(JsonObject)} receives the already-decoded {@code arguments}
 * map and returns a Burp-MCP envelope (see {@link dev.caffra.burpmcp.util.Envelope}).
 */
public interface Tool {

    String name();
    String description();
    JsonObject inputSchema();

    JsonObject call(JsonObject arguments) throws Exception;

    /** Convenience for tools with no parameters. */
    static JsonObject emptyObjectSchema() {
        JsonObject s = new JsonObject();
        s.addProperty("type", "object");
        s.add("properties", new JsonObject());
        s.add("required", new com.google.gson.JsonArray());
        s.addProperty("additionalProperties", false);
        return s;
    }
}
