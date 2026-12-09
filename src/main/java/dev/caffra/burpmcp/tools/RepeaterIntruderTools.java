package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;

/**
 * Send a proxy-history item into Repeater or Intruder — handy for the
 * operator to pick up where the agent left off.
 */
public final class RepeaterIntruderTools {

    private RepeaterIntruderTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api) {
        reg.register(new RepeaterTool(api));
        reg.register(new IntruderTool(api));
    }

    private record RepeaterTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "send_to_repeater"; }
        @Override public String description() {
            return "Send a proxy-history request to a new Repeater tab.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", ProxyTools.sharedProp("integer", "History id"));
            props.add("tab_name", ProxyTools.sharedProp("string",
                    "Optional Repeater tab name (default: 'MCP #<id>')"));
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

            String tabName = Json.str(args, "tab_name", "MCP #" + id);
            api.repeater().sendToRepeater(req, tabName);

            JsonObject data = new JsonObject();
            data.addProperty("id", id);
            data.addProperty("tab_name", tabName);
            return Envelope.ok(name(), "sent #" + id + " to Repeater", data);
        }
    }

    private record IntruderTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "send_to_intruder"; }
        @Override public String description() {
            return "Send a proxy-history request to Intruder.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", ProxyTools.sharedProp("integer", "History id"));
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

            api.intruder().sendToIntruder(req);
            JsonObject data = new JsonObject();
            data.addProperty("id", id);
            return Envelope.ok(name(), "sent #" + id + " to Intruder", data);
        }
    }
}
