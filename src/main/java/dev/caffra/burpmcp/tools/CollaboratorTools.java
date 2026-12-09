package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.SecretKey;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;

/**
 * Burp Collaborator: generate a one-shot payload and poll its interactions.
 *
 * <p>The caller gets a {@code secret_key} along with the payload URL and
 * passes it back to {@code collaborator_poll} later. The server restores the
 * matching {@link CollaboratorClient} from that key on demand, so no
 * client-side state has to survive extension reloads.
 */
public final class CollaboratorTools {

    private CollaboratorTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api) {
        reg.register(new PayloadTool(api));
        reg.register(new PollTool(api));
    }

    private record PayloadTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "collaborator_payload"; }
        @Override public String description() {
            return "Generate a Burp Collaborator payload URL. Returns the full URL, its " +
                   "interaction id, and the secret_key needed by collaborator_poll.";
        }

        @Override public JsonObject inputSchema() { return Tool.emptyObjectSchema(); }

        @Override public JsonObject call(JsonObject args) {
            CollaboratorClient client = api.collaborator().createClient();
            CollaboratorPayload payload = client.generatePayload();
            JsonObject data = new JsonObject();
            data.addProperty("payload_url", payload.toString());
            data.addProperty("interaction_id", payload.id().toString());
            data.addProperty("secret_key", client.getSecretKey().toString());
            return Envelope.ok(name(), "payload " + payload.toString(), data);
        }
    }

    private record PollTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "collaborator_poll"; }
        @Override public String description() {
            return "Poll all collaborator interactions for a client identified by its secret_key.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("secret_key", ProxyTools.sharedProp("string",
                    "secret_key returned by collaborator_payload"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("secret_key");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String keyStr = Json.str(args, "secret_key", "");
            if (keyStr.isEmpty()) throw new IllegalArgumentException("secret_key is required");
            SecretKey key;
            try { key = SecretKey.secretKey(keyStr); }
            catch (Exception e) { throw new IllegalArgumentException("invalid secret_key"); }
            CollaboratorClient client = api.collaborator().restoreClient(key);
            List<Interaction> interactions = client.getAllInteractions();

            JsonArray out = new JsonArray();
            for (Interaction it : interactions) {
                JsonObject o = new JsonObject();
                o.addProperty("id", it.id().toString());
                o.addProperty("type", it.type().name());
                o.addProperty("client_ip", it.clientIp() == null ? "" : it.clientIp().toString());
                o.addProperty("time", it.timeStamp().toString());
                it.dnsDetails().ifPresent(d -> o.addProperty("dns_query", d.query().toString()));
                it.httpDetails().ifPresent(d -> {
                    o.addProperty("http_protocol", d.protocol().name());
                    o.addProperty("http_request_excerpt",
                            ProxyTools.sharedExcerpt(d.requestResponse().request().toString(),
                                    0, 1024));
                });
                it.smtpDetails().ifPresent(d -> {
                    o.addProperty("smtp_protocol", d.protocol().name());
                    o.addProperty("smtp_conversation",
                            ProxyTools.sharedExcerpt(d.conversation(), 0, 1024));
                });
                out.add(o);
            }
            return Envelope.ok(name(), interactions.size() + " interaction(s)", out);
        }
    }
}
