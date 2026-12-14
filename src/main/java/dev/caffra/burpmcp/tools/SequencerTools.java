package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Deflater;

/**
 * Statistical token-randomness tools -- the "Sequencer" equivalent for the
 * MCP contract. Montoya does not expose Burp's own Sequencer engine, so this
 * runs an independent set of tests on whatever tokens the caller supplies
 * (or collects by replaying a request).
 *
 * <p>Two tools:
 * <ul>
 *   <li>{@code sequencer_analyze} -- take an array of token strings, return
 *       entropy / compression / charset / duplicate statistics.</li>
 *   <li>{@code sequencer_collect} -- replay a request N times, extract a
 *       capture-group-1 regex match from the response, run analyze.</li>
 * </ul>
 */
public final class SequencerTools {

    private static final int DEFAULT_COUNT = 50;
    private static final int MAX_COUNT = 500;
    private static final int DEFAULT_DELAY_MS = 20;
    private static final int MAX_DELAY_MS = 2000;
    private static final int SAMPLE_PREVIEW = 8;

    private SequencerTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api, ScopeGuard scope) {
        reg.register(new AnalyzeTool());
        reg.register(new CollectTool(api, scope));
    }

    // --- sequencer_analyze --------------------------------------------------

    private record AnalyzeTool() implements Tool {

        @Override public String name() { return "sequencer_analyze"; }

        @Override public String description() {
            return "Analyze a set of tokens for randomness: byte-level Shannon entropy, " +
                   "estimated bits of effective entropy, charset size, duplicate ratio, " +
                   "longest common prefix, compression ratio (deflate), longest run of " +
                   "repeated bits, and a qualitative verdict. Provide at least 2 tokens; " +
                   "20+ gives a usable signal, 100+ is ideal.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            JsonObject tokens = new JsonObject();
            tokens.addProperty("type", "array");
            tokens.addProperty("description", "Tokens to analyse (strings)");
            JsonObject items = new JsonObject();
            items.addProperty("type", "string");
            tokens.add("items", items);
            props.add("tokens", tokens);
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("tokens");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            if (!args.has("tokens") || !args.get("tokens").isJsonArray()) {
                return Envelope.err(name(), "tokens must be a JSON array of strings");
            }
            JsonArray arr = args.getAsJsonArray("tokens");
            List<String> tokens = new ArrayList<>(arr.size());
            for (JsonElement el : arr) {
                if (el == null || el.isJsonNull()) continue;
                tokens.add(el.getAsString());
            }
            if (tokens.size() < 2) {
                return Envelope.err(name(), "need at least 2 tokens");
            }
            long t0 = System.currentTimeMillis();
            JsonObject data = runAnalysis(tokens);
            long elapsed = System.currentTimeMillis() - t0;
            String summary = data.get("count").getAsInt() + " tokens, "
                    + fmt(data.get("shannon_entropy_bits_per_byte").getAsDouble()) + " bits/byte entropy, "
                    + "verdict: " + data.get("verdict").getAsString();
            return Envelope.ok(name(), summary, data, elapsed);
        }
    }

    // --- sequencer_collect --------------------------------------------------

    private record CollectTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "sequencer_collect"; }

        @Override public String description() {
            return "Replay a request COUNT times (via send_request's codepath, captured in " +
                   "proxy history), extract a token from each response using extract_regex " +
                   "(capture group 1 is the token), then run sequencer_analyze on the " +
                   "collected tokens. Source can be a proxy history_id OR an explicit " +
                   "url/method/headers/body. Scope check applies.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("history_id", ProxyTools.sharedProp("integer",
                    "Proxy history id to replay (alternative to url)"));
            props.add("url", ProxyTools.sharedProp("string",
                    "Full URL to call (alternative to history_id)"));
            props.add("method", ProxyTools.sharedProp("string", "HTTP method (default GET)"));
            JsonObject headers = new JsonObject();
            headers.addProperty("type", "object");
            headers.addProperty("description", "Additional headers (string -> string)");
            headers.addProperty("additionalProperties", true);
            props.add("headers", headers);
            props.add("body", ProxyTools.sharedProp("string", "Request body"));
            props.add("extract_regex", ProxyTools.sharedProp("string",
                    "Regex applied to the raw response (headers + CRLF + body). " +
                    "Capture group 1 is the token. Example: \"Set-Cookie: SID=([A-Za-z0-9]+)\""));
            props.add("count", ProxyTools.sharedProp("integer",
                    "How many requests to send (default 50, cap 500)"));
            props.add("delay_ms", ProxyTools.sharedProp("integer",
                    "Delay between requests in ms (default 20, cap 2000) -- don't flood"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("extract_regex");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String regexStr = Json.str(args, "extract_regex", "");
            if (regexStr.isEmpty()) {
                return Envelope.err(name(), "extract_regex is required");
            }
            Pattern regex;
            try {
                regex = Pattern.compile(regexStr);
            } catch (Exception e) {
                return Envelope.err(name(), "invalid extract_regex: " + e.getMessage());
            }
            int count = clamp(Json.intOr(args, "count", DEFAULT_COUNT), 1, MAX_COUNT);
            int delayMs = clamp(Json.intOr(args, "delay_ms", DEFAULT_DELAY_MS), 0, MAX_DELAY_MS);

            // Build the request. Prefer history_id if provided.
            HttpRequest base;
            try {
                if (args.has("history_id") && !args.get("history_id").isJsonNull()) {
                    int id = args.get("history_id").getAsInt();
                    List<ProxyHttpRequestResponse> hist = api.proxy().history();
                    if (id < 0 || id >= hist.size()) {
                        return Envelope.err(name(), "history_id out of range (size=" + hist.size() + ")");
                    }
                    HttpRequest fromHist = hist.get(id).finalRequest();
                    if (fromHist == null) {
                        return Envelope.err(name(), "history item " + id + " has no request");
                    }
                    base = fromHist;
                    scope.check(base.url());
                } else {
                    String url = Json.str(args, "url", "");
                    if (url.isEmpty()) {
                        return Envelope.err(name(), "either history_id or url is required");
                    }
                    scope.check(url);
                    base = HttpTools.requestFromArgs(args);
                }
            } catch (RuntimeException e) {
                return Envelope.err(name(), "scope/build failed: " + e.getMessage());
            }

            long t0 = System.currentTimeMillis();
            List<String> tokens = new ArrayList<>(count);
            int sent = 0, matched = 0, errors = 0;
            String lastError = null;
            for (int i = 0; i < count; i++) {
                sent++;
                try {
                    HttpRequestResponse rr = api.http().sendRequest(base);
                    if (rr.response() != null) {
                        String haystack = rr.response().toString();
                        Matcher m = regex.matcher(haystack);
                        if (m.find() && m.groupCount() >= 1) {
                            tokens.add(m.group(1));
                            matched++;
                        }
                    }
                } catch (Exception e) {
                    errors++;
                    lastError = e.getClass().getSimpleName() + ": " + e.getMessage();
                }
                if (delayMs > 0 && i < count - 1) {
                    try { Thread.sleep(delayMs); } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            long elapsed = System.currentTimeMillis() - t0;

            JsonObject data = new JsonObject();
            data.addProperty("requests_sent", sent);
            data.addProperty("tokens_extracted", matched);
            data.addProperty("errors", errors);
            if (lastError != null) data.addProperty("last_error", lastError);
            data.addProperty("elapsed_ms", elapsed);

            JsonArray preview = new JsonArray();
            int previewN = Math.min(SAMPLE_PREVIEW, tokens.size());
            for (int i = 0; i < previewN; i++) preview.add(tokens.get(i));
            data.add("sample_preview", preview);

            if (tokens.size() < 2) {
                data.addProperty("verdict", "insufficient sample");
                String summary = "collected " + tokens.size() + " / " + count + " tokens -- "
                        + "need at least 2 for analysis (adjust extract_regex?)";
                return Envelope.err(name(), summary);
            }
            JsonObject stats = runAnalysis(tokens);
            data.add("analysis", stats);
            String summary = "collected " + tokens.size() + "/" + count + " tokens in " + elapsed + "ms, "
                    + fmt(stats.get("shannon_entropy_bits_per_byte").getAsDouble())
                    + " bits/byte entropy, verdict: " + stats.get("verdict").getAsString();
            return Envelope.ok(name(), summary, data, elapsed);
        }
    }

    // ========================================================================
    //  analysis engine
    // ========================================================================

    static JsonObject runAnalysis(List<String> tokens) {
        int count = tokens.size();

        // length stats
        int minLen = Integer.MAX_VALUE, maxLen = 0;
        long totalLen = 0;
        for (String t : tokens) {
            int l = t.length();
            if (l < minLen) minLen = l;
            if (l > maxLen) maxLen = l;
            totalLen += l;
        }
        double avgLen = (double) totalLen / count;

        // duplicates
        Set<String> uniq = new HashSet<>(tokens);
        int duplicates = count - uniq.size();
        double uniqRatio = (double) uniq.size() / count;

        // longest common prefix / suffix
        int lcp = longestCommonPrefix(tokens);
        int lcs = longestCommonSuffix(tokens);

        // concatenate bytes for entropy / compression
        StringBuilder concat = new StringBuilder((int) totalLen);
        for (String t : tokens) concat.append(t);
        byte[] bytes = concat.toString().getBytes(StandardCharsets.UTF_8);

        // byte-level Shannon entropy
        int[] byteFreq = new int[256];
        Set<Integer> charset = new HashSet<>();
        for (byte b : bytes) {
            byteFreq[b & 0xff]++;
            charset.add(b & 0xff);
        }
        double shannon = shannonEntropy(byteFreq, bytes.length);
        double maxTheoretical = log2(charset.size());
        double estimatedBitsPerToken = shannon * avgLen;

        // compression ratio
        double compressionRatio = compressionRatio(bytes);

        // bit-level: ones count, longest run
        long bits = (long) bytes.length * 8;
        long ones = 0;
        int longestRun = 0, currentRun = 1;
        int lastBit = -1;
        for (byte b : bytes) {
            for (int bi = 7; bi >= 0; bi--) {
                int bit = (b >> bi) & 1;
                ones += bit;
                if (bit == lastBit) {
                    currentRun++;
                    if (currentRun > longestRun) longestRun = currentRun;
                } else {
                    currentRun = 1;
                    if (currentRun > longestRun) longestRun = currentRun;
                }
                lastBit = bit;
            }
        }
        double onesRatio = bits > 0 ? (double) ones / bits : 0.0;

        // top byte frequencies
        LinkedHashMap<String, Integer> topBytes = topByteFrequencies(byteFreq, 10);

        // verdict
        String verdict = verdict(count, duplicates, shannon, charset.size(), avgLen, onesRatio,
                compressionRatio, estimatedBitsPerToken);

        JsonObject o = new JsonObject();
        o.addProperty("count", count);
        o.addProperty("min_length", minLen);
        o.addProperty("max_length", maxLen);
        o.addProperty("avg_length", round(avgLen, 2));
        o.addProperty("duplicate_count", duplicates);
        o.addProperty("unique_ratio", round(uniqRatio, 4));
        o.addProperty("longest_common_prefix", lcp);
        o.addProperty("longest_common_suffix", lcs);
        o.addProperty("charset_size", charset.size());
        o.addProperty("max_theoretical_bits_per_char", round(maxTheoretical, 3));
        o.addProperty("shannon_entropy_bits_per_byte", round(shannon, 3));
        o.addProperty("estimated_entropy_bits_per_token", round(estimatedBitsPerToken, 1));
        o.addProperty("compression_ratio", round(compressionRatio, 3));
        o.addProperty("bits_analysed", bits);
        o.addProperty("ones_ratio", round(onesRatio, 4));
        o.addProperty("longest_bit_run", longestRun);
        JsonObject tbo = new JsonObject();
        for (Map.Entry<String, Integer> e : topBytes.entrySet()) {
            tbo.addProperty(e.getKey(), e.getValue());
        }
        o.add("top_byte_frequencies", tbo);
        o.addProperty("verdict", verdict);
        return o;
    }

    // --- metric helpers -----------------------------------------------------

    private static double shannonEntropy(int[] freq, int total) {
        if (total == 0) return 0.0;
        double h = 0.0;
        for (int f : freq) {
            if (f == 0) continue;
            double p = (double) f / total;
            h -= p * (Math.log(p) / Math.log(2));
        }
        return h;
    }

    private static double log2(int n) {
        return n <= 1 ? 0.0 : Math.log(n) / Math.log(2);
    }

    private static double compressionRatio(byte[] bytes) {
        if (bytes.length == 0) return 1.0;
        Deflater d = new Deflater(Deflater.BEST_COMPRESSION);
        d.setInput(bytes);
        d.finish();
        byte[] buf = new byte[bytes.length + 64];
        int written = 0;
        while (!d.finished()) {
            int n = d.deflate(buf, written, buf.length - written);
            written += n;
            if (written >= buf.length) {
                byte[] bigger = new byte[buf.length * 2];
                System.arraycopy(buf, 0, bigger, 0, written);
                buf = bigger;
            }
        }
        d.end();
        return (double) written / bytes.length;
    }

    private static int longestCommonPrefix(List<String> tokens) {
        if (tokens.isEmpty()) return 0;
        String first = tokens.get(0);
        int max = first.length();
        for (int i = 1; i < tokens.size() && max > 0; i++) {
            String t = tokens.get(i);
            int n = Math.min(max, t.length());
            int j = 0;
            while (j < n && first.charAt(j) == t.charAt(j)) j++;
            max = j;
        }
        return max;
    }

    private static int longestCommonSuffix(List<String> tokens) {
        if (tokens.isEmpty()) return 0;
        String first = tokens.get(0);
        int max = first.length();
        for (int i = 1; i < tokens.size() && max > 0; i++) {
            String t = tokens.get(i);
            int n = Math.min(max, t.length());
            int j = 0;
            while (j < n && first.charAt(first.length() - 1 - j) == t.charAt(t.length() - 1 - j)) j++;
            max = j;
        }
        return max;
    }

    private static LinkedHashMap<String, Integer> topByteFrequencies(int[] freq, int topN) {
        List<int[]> rows = new ArrayList<>();
        for (int i = 0; i < freq.length; i++) {
            if (freq[i] > 0) rows.add(new int[]{i, freq[i]});
        }
        rows.sort(Comparator.comparingInt((int[] r) -> -r[1]));
        LinkedHashMap<String, Integer> out = new LinkedHashMap<>();
        for (int i = 0; i < Math.min(topN, rows.size()); i++) {
            int b = rows.get(i)[0];
            String label = (b >= 0x20 && b < 0x7f) ? "'" + (char) b + "'" : String.format("0x%02x", b);
            out.put(label, rows.get(i)[1]);
        }
        return out;
    }

    private static String verdict(int count, int duplicates, double shannon, int charsetSize,
                                  double avgLen, double onesRatio, double compressionRatio,
                                  double estimatedBits) {
        List<String> issues = new ArrayList<>();
        if (duplicates > 0) issues.add(duplicates + " duplicate token(s)");

        double expectedForCharset = log2(charsetSize);
        if (charsetSize > 1 && shannon < expectedForCharset * 0.7) {
            issues.add("entropy " + fmt(shannon) + " well below charset max "
                    + fmt(expectedForCharset) + " bits/byte");
        }
        if (compressionRatio < 0.5) {
            issues.add("compresses to " + fmt(compressionRatio * 100) + "% (structured / predictable)");
        }
        if (Math.abs(onesRatio - 0.5) > 0.1) {
            issues.add("bit bias ones_ratio=" + fmt(onesRatio) + " (should be ~0.5)");
        }
        if (avgLen < 8) {
            issues.add("avg length " + fmt(avgLen) + " is tiny");
        }
        if (estimatedBits < 64) {
            issues.add(fmt(estimatedBits) + " effective bits per token (< 64 is weak)");
        }

        if (count < 20) {
            return issues.isEmpty()
                    ? "small sample; stats tentative"
                    : "small sample; tentative issues: " + String.join("; ", issues);
        }
        if (issues.isEmpty()) return "looks random";
        if (issues.size() == 1) return "weak: " + issues.get(0);
        return "weak: " + String.join("; ", issues);
    }

    private static String fmt(double d) { return String.format("%.3f", d); }
    private static double round(double d, int places) {
        double f = Math.pow(10, places);
        return Math.round(d * f) / f;
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }
}
