# Burp-MCP

**Version:** 1.0.0

A local MCP server for **Burp Suite**, delivered as a Burp extension. One `.jar`
in Burp's Extender tab and you get an authenticated streamable-HTTP MCP endpoint
that exposes Burp's proxy, scope, scanner, collaborator, repeater and intruder
to any MCP client (Claude Code, Claude Desktop, cline, continue.dev, …).

Inspired by [ARTEX Kali-MCP](https://github.com/0xCaffra/Kali-MCP): same bearer
auth, same JSON envelope, same "one-line summary + parsed data + raw" contract —
reusable by an agent that already knows how to drive Kali-MCP.

Use only within isolated and authorised testing environments.

## Why this exists

PortSwigger ships an official MCP for Burp, but it is awkward to use locally
(cloud-biased config, limited local overrides). Burp-MCP ships a single Java
extension that:

- Runs **entirely in your Burp JVM.** No sidecar process, no Python, no systemd.
- Listens on **localhost by default** with a bearer token stored in
  `$HOME/.burp-mcp/mcp.token` (0600 on POSIX).
- Speaks **MCP streamable HTTP** (JSON-RPC 2.0 over POST `/mcp`) — the modern
  MCP transport every current client supports.
- Reuses the **Kali-MCP envelope** (`ok`, `tool`, `summary`, `data`, …) so an
  agent that drives both servers works the same way against Burp.

## Tools

| Tool | Area | Purpose |
| --- | --- | --- |
| `mcp_info` | info | Report server state (version, bind, auth/scope, tools, Burp version, uptime) |
| `proxy_get_history` | proxy | List history with URL regex / method / status / in-scope filters |
| `proxy_search` | proxy | Regex-search request/response of history items |
| `proxy_get_message` | proxy | Return the full request + response for a history id |
| `sitemap_get` | target | List site-map entries, optional prefix filter |
| `scope_get` | target | Report scope-enforcement state; probe a URL |
| `scope_include` | target | Add a URL/prefix to Burp's Target scope include list |
| `scope_exclude` | target | Add a URL/prefix to Burp's Target scope exclude list |
| `send_request` | http | Send a request through Burp (captured in proxy history) |
| `scanner_start_crawl` | scanner | Start a crawl of a URL |
| `scanner_start_audit` | scanner | Start an audit (active or passive) against a URL or history item |
| `scanner_task_status` | scanner | Status of a running scan, or list all tasks |
| `scanner_issues` | scanner | List audit issues with severity / scope filters |
| `scanner_issue` | scanner | Full details of one audit issue |
| `collaborator_payload` | collab | Generate a payload URL (returns `secret_key`) |
| `collaborator_poll` | collab | Poll interactions for a `secret_key` |
| `item_highlight` | annotate | Highlight a proxy history item (red/orange/…/none) |
| `item_comment` | annotate | Set or clear the note on a history item |
| `export_curl` | export | Render a history request as a curl command |
| `send_to_repeater` | send | Open a history item in a new Repeater tab |
| `send_to_intruder` | send | Send a history item to Intruder |

Every tool returns a JSON envelope:

```json
{
  "ok": true,
  "tool": "proxy_search",
  "summary": "3 match(es)",
  "data": [ { "id": 42, "method": "GET", "url": "...", "match_in": "response", "...": "..." } ],
  "duration_ms": 12
}
```

Errors flip `ok` to `false` and put the message on `error`.

## Requirements

- Burp Suite Professional or Community **2023.1+** (Montoya API)
- Java 17+ (what modern Burp ships with)
- Gradle 8+ to build (or your IDE's Gradle integration)

## Build

The repo ships the Gradle Wrapper under [`wrapper/`](wrapper/) — you only need
a JDK 17+ on `JAVA_HOME`. First run downloads Gradle 8.10.2 to
`~/.gradle/wrapper/dists/` (~130 MB, once).

PowerShell:

```powershell
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot"
.\gradlew.bat shadowJar
# → build/libs/burp-mcp-1.0.0.jar
```

Bash / Unix (if you ever port it):

```bash
./gradlew shadowJar
```

The `shadowJar` task bundles and relocates Gson so the extension never clashes
with anything Burp already loads. The Montoya API is `compileOnly` — Burp
provides it at runtime. Wrapper files sit in [`wrapper/`](wrapper/) (not the
default `gradle/wrapper/`) so the project root stays tidy for GitHub browsing;
`gradlew.bat` is pointed at the new path.

## Install

1. Build the shaded jar as above.
2. In Burp: **Extensions → Installed → Add**.
3. **Extension type:** Java, **Extension file:** path to the jar.
4. Open the **Burp-MCP** suite tab. You will see:
   - endpoint URL (default `http://127.0.0.1:8900/mcp`)
   - the generated bearer token (masked; click **show** to reveal, **Copy** to clipboard)
   - an **Authentication** toggle — require a bearer token (default) or run
     with no auth for a trusted-network setup with only local models reaching
     the port. Flipping it OFF asks for confirmation and logs a loud warning.
   - a **Bind host** switcher — `127.0.0.1` (recommended), `0.0.0.0` (with an
     explicit confirm dialog warning you about network exposure and Windows
     Firewall), or a custom address
   - a ready-to-paste client config (omits the `Authorization` header when
     auth is OFF, so local-only hosts get a token-free snippet)
   - the tool list

That's it — the server is already serving. All toggles are persisted to
`$HOME/.burp-mcp/config.json` and survive extension reloads.

## Trusted-network / local-only setup

For a lab where **only local models on your machine or LAN** call Burp-MCP
you can turn the bearer token off entirely:

1. Open the **Burp-MCP** tab.
2. Untick **Require bearer token** → confirm.
3. (Optional) Flip **Bind host** to `0.0.0.0` if the model runs on another
   LAN host, and open the firewall (below).

The client config shown in the tab will have no `Authorization` header — just
paste it and you're done. The server logs still record every tool call.

## Debugging the endpoint

Three ways to check the server is reachable, from least invasive to most:

1. **In the Burp-MCP tab** — click **Test /healthz**. It fetches the healthz
   endpoint on localhost (even when bound to 0.0.0.0, the server also listens
   on 127.0.0.1) and shows status + response time. If this fails, the bind
   itself is broken — look at the Errors tab.

2. **curl from the same machine:**

   ```powershell
   curl.exe http://127.0.0.1:8900/healthz
   # → ok
   ```

3. **curl from another LAN host** (when bound to `0.0.0.0`):

   ```bash
   curl http://<burp-host>:8900/healthz
   ```

   If step 1/2 works but step 3 hangs → **Windows Firewall**, see below.

Hitting the real MCP endpoint by hand (auth off):

```powershell
curl.exe -X POST http://127.0.0.1:8900/mcp `
  -H "Content-Type: application/json" `
  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'
```

With auth on, add `-H "Authorization: Bearer <paste token>"`.

## Opening the firewall (Windows, bind 0.0.0.0)

On Windows, binding to `0.0.0.0` makes the port listen on all interfaces but
Windows Defender Firewall still blocks inbound TCP by default. Open port 8900
for your private/local networks only:

```powershell
New-NetFirewallRule -DisplayName "Burp-MCP (local)" `
  -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 8900 `
  -Profile Private,Domain
```

Remove it when you're done:

```powershell
Remove-NetFirewallRule -DisplayName "Burp-MCP (local)"
```

Do **not** add this rule for the Public profile — that's hotel Wi-Fi, trains,
coffee shops. A poisoned cookie-cutter would love an un-auth'd MCP there.

Test from the other host with `curl http://<burp-host>:8900/healthz` — it
should reply `ok`. If it hangs, it's still the firewall.

## Configure

Optional config file at `$HOME/.burp-mcp/config.json`
(see [`config.example.json`](config.example.json)):

```json
{
    "host": "127.0.0.1",
    "port": 8900,
    "enforce_scope": false,
    "scope_mode": "burp",
    "scope": ["127.0.0.1", "10.0.2.0/24", "target.lab"]
}
```

- `auth_required` — when true (default), every `/mcp` request must carry the
  bearer token. Set to false only in trusted-network / local-only setups.
- `enforce_scope` — when true, any tool that targets a URL refuses out-of-scope
  URLs before calling into Burp.
- `scope_mode` — `burp` delegates to Burp's own Target → Scope (the usual
  workflow); `list` uses the `scope` list in this file (host / FQDN / IPv4-6 CIDR).
- `scope` — allowlist entries for `scope_mode: "list"`.

The bearer token is generated on first load and persisted at
`$HOME/.burp-mcp/mcp.token` (0600 on POSIX). Delete the file to rotate.

## Connect a client

### Claude Code / Claude Desktop

Add to your MCP config (shown pre-filled on the Burp-MCP tab):

```json
{
  "mcpServers": {
    "burp": {
      "transport": {
        "type": "http",
        "url": "http://127.0.0.1:8900/mcp",
        "headers": {
          "Authorization": "Bearer <paste token from the Burp-MCP tab>"
        }
      }
    }
  }
}
```

### ARTEX

Add an HTTP remote MCP server with the endpoint above and
`Authorization=Bearer <token>` — same shape as Kali-MCP.

## A typical agent flow

1. `scope_include` the engagement URL.
2. `scanner_start_crawl` to seed coverage, then `scanner_start_audit` on the
   interesting history items; poll with `scanner_task_status`.
3. While scanning, ask the agent to go through the proxy: `proxy_get_history` →
   `proxy_search` → `proxy_get_message` to investigate interesting pairs.
4. `send_request` to reproduce / probe manually (anything you send is captured
   in Burp's history, so you keep evidence).
5. `collaborator_payload` + `collaborator_poll` to confirm blind findings.
6. `scanner_issues` + `scanner_issue` to pull Burp's own findings.
7. `item_highlight` / `item_comment` on the interesting items; `export_curl`
   or `send_to_repeater` for anything the operator should pick up.

## Logs

Burp-MCP writes a structured log that mirrors to two places:

1. **Burp Extensions → Installed → Burp-MCP → Output / Errors tabs** — visible
   inside Burp so you can watch what the agent is doing in real time.
2. **`$HOME/.burp-mcp/logs/burp-mcp.log`** — a plain-text rotating file so you
   keep a record after Burp exits. Rotation is size-based: at 5 MiB the current
   log is renamed to `.1` (older copies shift to `.2`, `.3`) — up to three
   generations are kept. The file path is shown on the Burp-MCP tab, with an
   **Open folder** button that drops you straight into the log directory.

Each line looks like:

```
2026-12-09T13:45:12.345Z INFO  [burp-mcp] [server] listening on http://127.0.0.1:8900/mcp  (20 tools)
2026-12-09T13:45:20.123Z INFO  [burp-mcp] [tool] proxy_get_history start  args={"limit":50}
2026-12-09T13:45:20.147Z INFO  [burp-mcp] [tool] proxy_get_history ok (24ms)  returned 50 of 134 scanned history items (total=134)
2026-12-09T13:46:02.502Z WARN  [burp-mcp] [auth] failed: bad token  from=/192.168.1.5:54233  prefix=abcd
2026-12-09T13:46:10.901Z INFO  [burp-mcp] [rebind] 127.0.0.1 -> 0.0.0.0
2026-12-09T13:46:10.904Z WARN  [burp-mcp] [server] bound to 0.0.0.0 — token is the only barrier between the network and Burp.
```

What is logged:

- **Lifecycle:** extension init, server start/stop, rebind, scope state.
- **Every tool call:** `start` with a 200-char argument preview, then `ok` or
  `err` with elapsed ms and the envelope's `summary` / `error` (160 chars).
- **Auth failures:** reason (`no Authorization header`, `bad token`, …),
  client address, and the first 4 chars of the presented token so you can
  distinguish "misconfigured client" from "someone else is probing you".
  The full presented token is never written.
- **Unexpected exceptions** from tools or the HTTP layer.

The token itself is never written to any log. The server's listening endpoint,
scope settings, and bind host are — those are not secrets and they're how you
spot a misconfig after the fact.

## Security notes

- The server binds `127.0.0.1` by default. Switch to `0.0.0.0` only through
  the UI's **Bind host** switcher — it shows an explicit confirm dialog and
  logs a WARNING line to Burp's Extensions output so you can see at a glance
  that the port is open to the network.
- The bearer token is visible inside the Burp-MCP tab (masked by default,
  click **show** to reveal, **Copy** to clipboard). The raw file lives at
  `$HOME/.burp-mcp/mcp.token`, 0600 on POSIX, inheriting the user profile ACL
  on Windows. Delete the file and reload the extension to rotate.
- Deny-by-default bearer auth guards every path except `/healthz`.
- Token compare runs on SHA-256 digests with constant-time equality
  (`MessageDigest.isEqual`), so neither length nor contents leak through timing.
- Request body is capped at 2 MiB; response bodies returned by tools are
  excerpted (configurable per call).
- With `enforce_scope: true` and `scope_mode: "burp"`, the server never touches
  a URL Burp would not already attack from the Target tab.

## Compared to the official Burp MCP

| | Burp-MCP (this) | PortSwigger Burp MCP |
| --- | --- | --- |
| Install | one `.jar` in Burp | separate server / cloud config |
| Transport | streamable HTTP (localhost) | SSE, cloud-oriented |
| Auth | bearer token (file, 0600) | account / cloud |
| Local-first | yes | partial |
| Envelope | Kali-MCP style (`ok/summary/data`) | ad-hoc |
| License | MIT | PortSwigger terms |

## License

MIT — see [LICENSE](LICENSE).
