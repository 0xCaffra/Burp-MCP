package dev.caffra.burpmcp.tools;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.Crawl;
import burp.api.montoya.scanner.CrawlConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import dev.caffra.burpmcp.config.ScopeGuard;
import dev.caffra.burpmcp.mcp.Tool;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.Envelope;
import dev.caffra.burpmcp.util.Json;

import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Scanner tools: crawl, audit, task status, issue listing and lookup.
 *
 * <p>A started crawl/audit is handed back to the caller as a monotonic
 * {@code task_id}. The server keeps the live Burp handle in-memory so
 * {@code scanner_task_status} can be polled; restart the extension and the
 * ids reset. Issues live in Burp's own site map, so {@code scanner_issues}
 * works regardless of task-id lifetime.
 *
 * <p>Note: Montoya 2026.7 exposes {@code LEGACY_ACTIVE_AUDIT_CHECKS} and
 * {@code LEGACY_PASSIVE_AUDIT_CHECKS} as the two built-in audit profiles.
 * There is no combined "crawl and audit" entry point on Scanner in this
 * API version — run {@code scanner_start_crawl} and
 * {@code scanner_start_audit} separately.
 */
public final class ScannerTools {

    private static final AtomicInteger TASK_SEQ = new AtomicInteger(0);
    private static final ConcurrentHashMap<Integer, Object> TASKS = new ConcurrentHashMap<>();

    private ScannerTools() {}

    public static void register(ToolRegistry reg, MontoyaApi api, ScopeGuard scope) {
        reg.register(new StartCrawlTool(api, scope));
        reg.register(new StartAuditTool(api, scope));
        reg.register(new TaskStatusTool());
        reg.register(new IssuesTool(api, scope));
        reg.register(new IssueTool(api));
    }

    // --- start_crawl --------------------------------------------------------

    private record StartCrawlTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "scanner_start_crawl"; }
        @Override public String description() {
            return "Start a Burp crawl of a URL. Returns a task_id usable with scanner_task_status.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("url", ProxyTools.sharedProp("string", "Seed URL for the crawl"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("url");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            String url = scope.check(Json.str(args, "url", ""));
            Crawl crawl = api.scanner().startCrawl(CrawlConfiguration.crawlConfiguration(url));
            int id = TASK_SEQ.incrementAndGet();
            TASKS.put(id, crawl);

            JsonObject data = new JsonObject();
            data.addProperty("task_id", id);
            data.addProperty("kind", "crawl");
            data.addProperty("url", url);
            data.addProperty("status", crawl.statusMessage());
            return Envelope.ok(name(), "crawl task #" + id + " started", data);
        }
    }

    // --- start_audit --------------------------------------------------------

    private record StartAuditTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "scanner_start_audit"; }
        @Override public String description() {
            return "Start an audit on a URL or an existing proxy-history item. " +
                   "profile: 'active' (default) uses LEGACY_ACTIVE_AUDIT_CHECKS, 'passive' " +
                   "uses LEGACY_PASSIVE_AUDIT_CHECKS.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("url", ProxyTools.sharedProp("string",
                    "URL to seed the audit (one of url or history_id is required)"));
            props.add("history_id", ProxyTools.sharedProp("integer",
                    "Proxy-history id to use as seed instead of url"));
            props.add("method", ProxyTools.sharedProp("string",
                    "HTTP method when seeding from url (default GET)"));
            props.add("body", ProxyTools.sharedProp("string",
                    "Request body when seeding from url"));
            props.add("profile", ProxyTools.sharedProp("string",
                    "active (default) | passive"));
            return ProxyTools.sharedSchema(props);
        }

        @Override public JsonObject call(JsonObject args) {
            HttpRequest seed;
            boolean fromHistory = args.has("history_id") && !args.get("history_id").isJsonNull();
            if (fromHistory) {
                int hid = args.get("history_id").getAsInt();
                var history = api.proxy().history();
                if (hid < 0 || hid >= history.size()) {
                    throw new IllegalArgumentException("history_id out of range");
                }
                seed = history.get(hid).finalRequest();
                if (seed == null) throw new IllegalArgumentException("history item has no request");
            } else {
                String url = scope.check(Json.str(args, "url", ""));
                // requestFromArgs builds the HttpRequest from the URL; nothing
                // extra is needed because httpRequestFromUrl already sets the
                // HttpService.
                JsonObject patchedArgs = args.deepCopy();
                patchedArgs.addProperty("url", url);
                seed = HttpTools.requestFromArgs(patchedArgs);
            }

            BuiltInAuditConfiguration which = switch (
                    Json.str(args, "profile", "active").toLowerCase()) {
                case "passive" -> BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS;
                default -> BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS;
            };
            Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(which));
            audit.addRequest(seed);
            int id = TASK_SEQ.incrementAndGet();
            TASKS.put(id, audit);

            JsonObject data = new JsonObject();
            data.addProperty("task_id", id);
            data.addProperty("kind", "audit");
            data.addProperty("profile", which.name());
            data.addProperty("seed_url", seed.url());
            data.addProperty("status", audit.statusMessage());
            return Envelope.ok(name(), "audit task #" + id + " started", data);
        }
    }

    // --- task_status --------------------------------------------------------

    private record TaskStatusTool() implements Tool {

        @Override public String name() { return "scanner_task_status"; }
        @Override public String description() {
            return "Report status (and progress) of a scanner task started this session, " +
                   "or list all tasks when called without an argument.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("task_id", ProxyTools.sharedProp("integer",
                    "Task id returned by scanner_start_*"));
            return ProxyTools.sharedSchema(props);
        }

        @Override public JsonObject call(JsonObject args) {
            if (args.has("task_id") && !args.get("task_id").isJsonNull()) {
                int id = args.get("task_id").getAsInt();
                Object t = TASKS.get(id);
                if (t == null) throw new IllegalArgumentException("unknown task_id " + id);
                return Envelope.ok(name(), "task #" + id + " status", describe(id, t));
            }
            JsonArray out = new JsonArray();
            TASKS.forEach((id, task) -> out.add(describe(id, task)));
            return Envelope.ok(name(), out.size() + " task(s)", out);
        }

        private static JsonObject describe(int id, Object t) {
            JsonObject o = new JsonObject();
            o.addProperty("task_id", id);
            if (t instanceof Crawl c) {
                o.addProperty("kind", "crawl");
                o.addProperty("status", c.statusMessage());
                o.addProperty("requests_made", c.requestCount());
            } else if (t instanceof Audit a) {
                o.addProperty("kind", "audit");
                o.addProperty("status", a.statusMessage());
                o.addProperty("insertion_points", a.insertionPointCount());
                o.addProperty("requests_made", a.requestCount());
                o.addProperty("issues_found", a.issues().size());
            } else {
                o.addProperty("kind", t.getClass().getSimpleName());
            }
            return o;
        }
    }

    // --- issues -------------------------------------------------------------

    private record IssuesTool(MontoyaApi api, ScopeGuard scope) implements Tool {

        @Override public String name() { return "scanner_issues"; }
        @Override public String description() {
            return "List audit issues Burp has recorded in the site map. Filters by minimum " +
                   "severity and scope.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("min_severity", ProxyTools.sharedProp("string",
                    "info | low | medium | high (default info)"));
            props.add("in_scope_only", ProxyTools.sharedProp("boolean",
                    "Keep only Burp-in-scope issues"));
            props.add("limit", ProxyTools.sharedProp("integer",
                    "Max issues (default 100, cap 500)"));
            return ProxyTools.sharedSchema(props);
        }

        @Override public JsonObject call(JsonObject args) {
            int minRank = severityRank(Json.str(args, "min_severity", "info"));
            boolean inScopeOnly = Json.boolOr(args, "in_scope_only", false);
            int limit = ProxyTools.sharedClampLimit(Json.intOr(args, "limit", 100));

            List<AuditIssue> issues = api.siteMap().issues();
            JsonArray out = new JsonArray();
            for (int i = 0; i < issues.size() && out.size() < limit; i++) {
                AuditIssue issue = issues.get(i);
                if (severityRank(issue.severity().name()) < minRank) continue;
                if (inScopeOnly && !api.scope().isInScope(issue.baseUrl())) continue;
                out.add(summarise(i, issue));
            }
            return Envelope.ok(name(),
                    out.size() + " issue(s) (total " + issues.size() + ")", out);
        }
    }

    // --- issue (single) -----------------------------------------------------

    private record IssueTool(MontoyaApi api) implements Tool {

        @Override public String name() { return "scanner_issue"; }
        @Override public String description() {
            return "Return the full details of one audit issue, including background and remediation.";
        }

        @Override public JsonObject inputSchema() {
            JsonObject props = new JsonObject();
            props.add("id", ProxyTools.sharedProp("integer",
                    "Issue index as listed by scanner_issues"));
            JsonObject s = ProxyTools.sharedSchema(props);
            s.get("required").getAsJsonArray().add("id");
            return s;
        }

        @Override public JsonObject call(JsonObject args) {
            int id = Json.intOr(args, "id", -1);
            List<AuditIssue> issues = api.siteMap().issues();
            if (id < 0 || id >= issues.size()) {
                throw new IllegalArgumentException("id out of range [0," + issues.size() + ")");
            }
            AuditIssue issue = issues.get(id);
            JsonObject data = summarise(id, issue);
            data.addProperty("background", nullable(issue.definition().background()));
            data.addProperty("remediation", nullable(issue.definition().remediation()));
            data.addProperty("detail", nullable(issue.detail()));
            data.addProperty("remediation_detail", nullable(issue.remediation()));
            data.addProperty("type_index", issue.definition().typeIndex());
            return Envelope.ok(name(), "issue #" + id + " details", data);
        }
    }

    // --- shared -------------------------------------------------------------

    private static JsonObject summarise(int id, AuditIssue issue) {
        JsonObject o = new JsonObject();
        o.addProperty("id", id);
        o.addProperty("name", issue.name());
        o.addProperty("severity", issue.severity().name());
        o.addProperty("confidence", issue.confidence().name());
        o.addProperty("base_url", issue.baseUrl());
        o.addProperty("type_index", issue.definition().typeIndex());
        return o;
    }

    private static int severityRank(String s) {
        return switch (s == null ? "" : s.toUpperCase()) {
            case "HIGH" -> 4;
            case "MEDIUM" -> 3;
            case "LOW" -> 2;
            case "INFORMATION", "INFO" -> 1;
            case "FALSE_POSITIVE" -> 0;
            default -> 1;
        };
    }

    private static String nullable(Object s) { return s == null ? "" : s.toString(); }
}
