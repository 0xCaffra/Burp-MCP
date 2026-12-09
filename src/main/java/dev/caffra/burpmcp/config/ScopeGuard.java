package dev.caffra.burpmcp.config;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.scope.Scope;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * One central place that decides whether a tool call may touch a given URL.
 *
 * <p>Two modes:
 * <ul>
 *   <li>{@code burp}  — delegates to Burp's own scope ({@link Scope#isInScope}).
 *       Operators keep driving scope from Burp's Target tab, which is the
 *       usual workflow; the MCP layer just honours it.</li>
 *   <li>{@code list}  — honours the {@code scope} list in {@code config.json},
 *       accepting bare hostnames, FQDNs, and IPv4/IPv6 CIDRs. Useful for lab
 *       setups without a Burp project open.</li>
 * </ul>
 *
 * <p>When {@code enforce_scope} is false, {@link #check} always passes — same
 * knob and same semantics as Kali-MCP. The input URL is always validated
 * (http/https, no injection chars) regardless of mode.
 */
public final class ScopeGuard {

    private final MontoyaApi api;
    private final Config config;
    private final List<Pattern> hostPatterns;
    private final List<Cidr> cidrs;

    private static final Pattern HOSTNAME =
            Pattern.compile("^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)" +
                            "(\\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$");

    public ScopeGuard(MontoyaApi api, Config config) {
        this.api = api;
        this.config = config;
        this.hostPatterns = new ArrayList<>();
        this.cidrs = new ArrayList<>();

        for (String entry : config.scope()) {
            if (entry.isEmpty()) continue;
            if (entry.contains("/")) {
                try {
                    cidrs.add(Cidr.parse(entry));
                    continue;
                } catch (IllegalArgumentException ignored) {}
            }
            if (HOSTNAME.matcher(entry).matches()) {
                hostPatterns.add(Pattern.compile(
                        "(?i)^" + Pattern.quote(entry.toLowerCase()) + "$"));
            }
        }
    }

    public boolean enforced() { return config.enforceScope(); }

    /** Validate a raw URL and (if enforcement is on) check it against the scope.
     *  Returns a normalised URL string; throws with a short message otherwise. */
    public String check(String rawUrl) {
        String url = rawUrl == null ? "" : rawUrl.trim();
        if (url.isEmpty() || url.startsWith("-")) {
            throw new IllegalArgumentException("Rejected URL: " + rawUrl);
        }
        for (char c : url.toCharArray()) {
            if (Character.isWhitespace(c) || c == '\u0000') {
                throw new IllegalArgumentException("Rejected URL (bad chars): " + rawUrl);
            }
        }
        if (!url.contains("://")) {
            url = "http://" + url;
        }
        java.net.URI uri;
        try {
            uri = java.net.URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid URL: " + rawUrl);
        }
        String scheme = uri.getScheme();
        if (scheme == null || (!scheme.equalsIgnoreCase("http") && !scheme.equalsIgnoreCase("https"))) {
            throw new IllegalArgumentException("Only http/https URLs are accepted: " + rawUrl);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("URL has no host: " + rawUrl);
        }
        if (!config.enforceScope()) {
            return uri.toString();
        }
        if (config.scopeMode() == Config.ScopeMode.BURP) {
            if (api.scope().isInScope(uri.toString())) return uri.toString();
            throw new IllegalArgumentException(
                    "URL is not in Burp scope (Target > Scope): " + rawUrl);
        }
        // LIST mode: check hosts/CIDRs.
        String h = host.toLowerCase();
        for (Pattern p : hostPatterns) {
            if (p.matcher(h).matches()) return uri.toString();
        }
        try {
            java.net.InetAddress addr = java.net.InetAddress.getByName(h);
            for (Cidr c : cidrs) {
                if (c.contains(addr)) return uri.toString();
            }
        } catch (java.net.UnknownHostException ignored) {
            // Falls through to the rejection below.
        }
        throw new IllegalArgumentException(
                "URL " + rawUrl + " is outside the configured scope");
    }

    /** Non-throwing variant used by tool filters like {@code in_scope_only}. */
    public boolean isAllowed(String url) {
        try { check(url); return true; }
        catch (IllegalArgumentException e) { return false; }
    }

    private record Cidr(byte[] base, int prefixLen) {
        static Cidr parse(String spec) {
            int slash = spec.indexOf('/');
            if (slash < 0) throw new IllegalArgumentException("Not a CIDR: " + spec);
            String host = spec.substring(0, slash);
            int bits;
            try { bits = Integer.parseInt(spec.substring(slash + 1)); }
            catch (NumberFormatException e) { throw new IllegalArgumentException("Bad CIDR: " + spec); }
            try {
                byte[] addr = java.net.InetAddress.getByName(host).getAddress();
                if ((addr.length == 4 && bits > 32) || (addr.length == 16 && bits > 128) || bits < 0) {
                    throw new IllegalArgumentException("Bad CIDR mask: " + spec);
                }
                return new Cidr(addr, bits);
            } catch (java.net.UnknownHostException e) {
                throw new IllegalArgumentException("Bad CIDR host: " + spec);
            }
        }

        boolean contains(java.net.InetAddress addr) {
            byte[] ip = addr.getAddress();
            if (ip.length != base.length) return false;
            int fullBytes = prefixLen / 8;
            int rem = prefixLen % 8;
            for (int i = 0; i < fullBytes; i++) if (ip[i] != base[i]) return false;
            if (rem == 0) return true;
            int mask = 0xFF << (8 - rem) & 0xFF;
            return (ip[fullBytes] & mask) == (base[fullBytes] & mask);
        }
    }
}
