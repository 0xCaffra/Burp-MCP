package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;

/**
 * Attach highlights and notes to a proxy-history item so the operator can
 * see what the agent has looked at.
 */
public final class AnnotationTools {

    private AnnotationTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api) {
        reg.register(new HighlightTool(api));
        reg.register(new CommentTool(api));
    }

    private record HighlightTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "item_highlight"; }
        @Override public String description() {
            return "Set the highlight color of a proxy-history item. Colors: red, orange, " +
                   "yellow, green, cyan, blue, pink, magenta, gray, none.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", ProxyTools.sharedProp("integer", "History id"));
            props.add("color", ProxyTools.sharedProp("string",
                    "One of: red, orange, yellow, green, cyan, blue, pink, magenta, gray, none"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("id");
            s.get("required").getAsJsonArray().add("color");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            int id = Json.intOr(args, "id", -1);
            String color = Json.str(args, "color", "").toUpperCase();
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            if (id < 0 || id >= history.size()) throw new IllegalArgumentException("id out of range");

            HighlightColor hc;
            try { hc = HighlightColor.valueOf(color); }
            catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("unknown color: " + color);
            }
            history.get(id).annotations().setHighlightColor(hc);
            JsonObject data = new JsonObject();
            data.addProperty("id", id);
            data.addProperty("color", hc.name());
            return Envelope.ok(name(), "set highlight #" + id + " = " + hc.name(), data);
        }
    }

    private record CommentTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "item_comment"; }
        @Override public String description() {
            return "Set (or clear) the note attached to a proxy-history item.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", ProxyTools.sharedProp("integer", "History id"));
            props.add("comment", ProxyTools.sharedProp("string",
                    "Note text; empty string clears the note"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("id");
            s.get("required").getAsJsonArray().add("comment");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            int id = Json.intOr(args, "id", -1);
            String note = Json.str(args, "comment", "");
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            if (id < 0 || id >= history.size()) throw new IllegalArgumentException("id out of range");
            history.get(id).annotations().setNotes(note);
            JsonObject data = new JsonObject();
            data.addProperty("id", id);
            data.addProperty("comment", note);
            return Envelope.ok(name(), "set note on #" + id + " (" + note.length() + " chars)", data);
        }
    }
}
