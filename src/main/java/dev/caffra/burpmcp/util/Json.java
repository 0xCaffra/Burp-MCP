package dev.caffra.burpmcp.util;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;

import java.util.Map;

/** Thin façade over the shaded Gson so tools do not spread the import. */
public final class Json {

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();
    private static final Gson GSON_PRETTY = new GsonBuilder()
            .disableHtmlEscaping().setPrettyPrinting().create();

    private Json() {}

    public static JsonElement parse(String s) {
        return JsonParser.parseString(s == null ? "null" : s);
    }

    public static JsonObject obj() { return new JsonObject(); }
    public static JsonArray arr() { return new JsonArray(); }

    public static String toString(JsonElement el) { return GSON.toJson(el); }
    public static String toPretty(JsonElement el) { return GSON_PRETTY.toJson(el); }

    public static JsonObject object(Map<String, ?> m) {
        JsonObject o = new JsonObject();
        for (Map.Entry<String, ?> e : m.entrySet()) {
            o.add(e.getKey(), wrap(e.getValue()));
        }
        return o;
    }

    @SuppressWarnings("unchecked")
    public static JsonElement wrap(Object v) {
        if (v == null) return com.google.gson.JsonNull.INSTANCE;
        if (v instanceof JsonElement je) return je;
        if (v instanceof Number n) return new JsonPrimitive(n);
        if (v instanceof Boolean b) return new JsonPrimitive(b);
        if (v instanceof Map<?, ?> m) return object((Map<String, ?>) m);
        if (v instanceof Iterable<?> it) {
            JsonArray a = new JsonArray();
            for (Object o : it) a.add(wrap(o));
            return a;
        }
        return new JsonPrimitive(String.valueOf(v));
    }

    public static String str(JsonObject o, String key, String fallback) {
        return o.has(key) && !o.get(key).isJsonNull()
                ? o.get(key).getAsString() : fallback;
    }

    public static int intOr(JsonObject o, String key, int fallback) {
        return o.has(key) && !o.get(key).isJsonNull()
                ? o.get(key).getAsInt() : fallback;
    }

    public static boolean boolOr(JsonObject o, String key, boolean fallback) {
        return o.has(key) && !o.get(key).isJsonNull()
                ? o.get(key).getAsBoolean() : fallback;
    }

    public static JsonObject objOr(JsonObject o, String key) {
        return o != null && o.has(key) && o.get(key).isJsonObject()
                ? o.getAsJsonObject(key) : new JsonObject();
    }
}
