# Burp-MCP

**Version:** 1.1.0

A local MCP server for **Burp Suite**, delivered as a Burp extension. One `.jar`
in Burp's Extender tab and you get a streamable-HTTP MCP endpoint that exposes
Burp's proxy, scope, scanner, collaborator, repeater and intruder to any MCP
client (Claude Code, Claude Desktop, cline, continue.dev, local agents, ...).

Designed for **trusted-network / local-only** setups: optional bearer auth,
localhost bind by default, a master server on/off switch, optional TLS with a
self-signed certificate and in-tab fingerprint, an in-tab live log, and
one-click round-trip probes (`/healthz`, `/mcp` with auth).

Use only within isolated and authorised testing environments.

## Why this exists

PortSwigger ships an official MCP for Burp, but it is awkward to use locally
(cloud-biased config, limited local overrides). Burp-MCP ships a single Java
extension that:

- Runs **entirely in your Burp JVM.** No sidecar process, no Python, no systemd.
- Listens on **localhost by default** with a bearer token stored in
  `$HOME/.burp-mcp/mcp.token` (0600 on POSIX).
- Speaks **MCP streamable HTTP** (JSON-RPC 2.0 over POST `/mcp`) -- the modern
  MCP transport every current client supports.
- Returns a compact JSON envelope (`ok`, `tool`, `summary`, `data`,
  `duration_ms`) so an agent gets a one-line summary **and** parsed data in
  one shot.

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
| `item_highlight` | annotate | Highlight a proxy history item (red/orange/.../none) |
| `item_comment` | annotate | Set or clear the note on a history item |
| `export_curl` | export | Render a history request as a curl command |
| `send_to_repeater` | send | Open a history item in a new Repeater tab |
| `send_to_intruder` | send | Send a history item to Intruder |
| `sequencer_analyze` | sequencer | Randomness stats on a provided token array (entropy, compression, duplicates, verdict) |
| `sequencer_collect` | sequencer | Replay a request N times, extract a token by regex, run `sequencer_analyze` |

Every tool returns a JSON envelope:

```json
{
  "ok": true,
  "tool": "proxy_search",
  "summary": "3 match(es)",
  "data": [ { "id": 42, "method": "GET", "url": "...", "match_in": "response" } ],
  "duration_ms": 12
}
```

Errors flip `ok` to `false` and put the message on `error`.

## Requirements

- Burp Suite Professional or Community **2023.1+** (Montoya API)
- Java 17+ (what modern Burp ships with)
- No Gradle install needed -- the repo ships the Gradle Wrapper.

## Build

The repo ships the Gradle Wrapper under [`wrapper/`](wrapper/) with both
`gradlew.bat` (Windows) and `gradlew` (POSIX). You only need a JDK 17+ on
`JAVA_HOME`. First run downloads Gradle 8.10.2 to `~/.gradle/wrapper/dists/`
(~130 MB, once).

**Windows (PowerShell):**

```powershell
$env:JAVA_HOME = "C:\Program Files\Microsoft\jdk-17.0.21.103-hotspot"
.\gradlew.bat shadowJar
# -> build/libs/burp-mcp-1.1.0.jar
```

**Linux / macOS (bash):**

```bash
export JAVA_HOME=$(readlink -f $(which java) | sed 's:/bin/java::')
chmod +x gradlew   # once, after a fresh clone
./gradlew shadowJar
# -> build/libs/burp-mcp-1.1.0.jar
```

The `shadowJar` task bundles and relocates Gson so the extension never clashes
with anything Burp already loads. The Montoya API is `compileOnly` -- Burp
provides it at runtime. Wrapper files sit in [`wrapper/`](wrapper/) (not the
default `gradle/wrapper/`) so the project root stays tidy for GitHub browsing;
both `gradlew.bat` and `gradlew` point at the new path.

## Install

1. Build the shaded jar as above (or grab a prebuilt `.jar` from Releases).
2. In Burp: **Extensions -> Installed -> Add**.
3. **Extension type:** Java, **Extension file:** path to the jar.
4. Open the **Burp-MCP** suite tab.

That's it -- the server is already listening. Every setting on the tab is
persisted to `$HOME/.burp-mcp/config.json` and survives extension reloads.

## The Burp-MCP tab

A horizontal split:

- **Left -- Live log.** Every line the extension writes (lifecycle, tool calls,
  auth failures) streams here in real time. Autoscrolls while you stay at the
  bottom; scroll up to pin your view, then click **Jump to end** to snap back.
  A **tool calls only** checkbox filters to `[tool]` lines; **Clear** empties
  the buffer. Capped at the last 2000 lines.

- **Right -- Config tabs:**
  - **Status** -- server on/off toggle, endpoint, bind, auth state, tool count,
    scope state, token file path, log file path (with **Open folder**), and the
    bearer token with a **show** reveal and **Copy**.
  - **Bind & Auth** -- `Require bearer token` toggle (asks for confirmation
    when turning off), a bind-host switcher (`127.0.0.1` / `0.0.0.0` /
    custom), and an editable **Port** field (1..65535; warns before
    binding a privileged port under 1024). **Apply (restart server)**
    picks up host + port together and rolls back on failure.
    **Test /healthz** and **Test /mcp (auth)** probe the running server.
  - **TLS** -- `Enable TLS (HTTPS)` toggle, keystore path, SHA-256 certificate
    fingerprint (for client pinning), **Copy fingerprint** and
    **Regenerate keystore** buttons. First enable generates a self-signed
    cert covering `localhost`, `127.0.0.1`, and your local LAN IPs.
  - **Client config** -- the MCP JSON snippet for hosted clients. The bearer
    token is masked with a `<paste-bearer-token-here>` placeholder by default;
    tick **show token in snippet** only when you need a ready-to-paste config.
    When auth is off the `Authorization` header is omitted entirely.
  - **Tools** -- the full registered-tool list with one-line descriptions.

## Trusted-network / local-only setup

For a lab where **only local models on your machine or LAN** call Burp-MCP
you can turn the bearer token off entirely:

1. Open the **Burp-MCP** tab, go to **Bind & Auth**.
2. Untick **Require bearer token** -> confirm.
3. (Optional) Flip **Bind host** to `0.0.0.0` if the model runs on another
   LAN host, click **Apply (restart server)**, and open the firewall (below).

The **Client config** tab's snippet drops the `Authorization` header
automatically. The server log still records every tool call.

## Debugging a 401 or a hung endpoint

Three one-click probes live on the **Bind & Auth** tab, least invasive first:

1. **Test /healthz** -- GETs `/healthz` on localhost (even when bound to
   0.0.0.0). If this fails, the bind itself is broken -- look at the live log.

2. **Test /mcp (auth)** -- POSTs a real `tools/list` with the extension's own
   bearer token. `HTTP 200` here proves the server's auth path works end-to-end
   from inside Burp; if you still get 401 from an external client, the bug is
   on the client side.

3. **curl from another LAN host** (when bound to `0.0.0.0`):
   ```bash
   curl http://<burp-host>:8900/healthz
   ```
   If step 1 works from the Burp machine but this hangs -> **firewall**.

When auth fails, the server returns a specific reason in the 401 body
(`unauthorized: no Authorization header`, `unauthorized: bad token (len=42,
expected len=43)`, etc.) and the live log carries both the presented and
expected token prefixes so you can tell "wrong token entirely" from
"client mangled the header".

Hitting the MCP endpoint by hand:

```bash
# auth off
curl -X POST http://127.0.0.1:8900/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# auth on
curl -X POST http://127.0.0.1:8900/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <paste token>" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## TLS (HTTPS) - step by step

Optional. On `127.0.0.1` HTTPS buys you nothing (loopback traffic never
touches a wire), so enable TLS **only when you also bind to 0.0.0.0** or a
LAN IP. Here's the full walk-through.

### 1. Enable TLS in the UI

1. Open the **Burp-MCP** suite tab.
2. Click the **TLS** tab on the right.
3. Tick **Enable TLS (HTTPS)**. A confirm dialog shows up -- choose **Yes**.

What happens under the hood on this first tick:

- `keytool` (from the JDK Burp runs on) generates a 2048-bit RSA key-pair.
- A SHA-256 self-signed certificate is issued for 5 years with SANs
  `DNS:localhost`, `IP:127.0.0.1`, and every local non-loopback IPv4 address.
- The keystore is written to `$HOME/.burp-mcp/server.p12` (0600 on POSIX)
  with a random password at `$HOME/.burp-mcp/server.p12.pass`.
- The HTTP server restarts as **HTTPS on the same port**. The **Endpoint**
  row in **Status** now shows `https://...`.

### 2. Grab the certificate fingerprint

On the **TLS** tab you'll see:

```
Keystore:     /home/you/.burp-mcp/server.p12
Fingerprint:  AB:CD:12:34:...:EF   (64 hex pairs, colon-separated)
```

Click **Copy fingerprint** -- that string is the SHA-256 digest of the DER
encoding of the server certificate. That's what clients need to pin.

### 3. Prove it works from inside Burp

Still on the **Bind & Auth** tab:

1. Click **Test /healthz** -- should go green with `OK in Xms -- body: ok`.
2. Click **Test /mcp (auth)** -- should go green with `HTTP 200 in Xms`.

Both buttons automatically speak HTTPS and trust the self-signed cert
(they're in-process self-tests, not real clients).

### 4. Point an MCP client at it

Three options, pick whichever your client supports.

**Option A - pin the fingerprint** (cleanest for agents that can):

Copy the fingerprint from step 2 into the client's TLS-pinning config.
For example, a Python MCP client using `httpx` with cert fingerprint
pinning via `urllib3` or a custom `ssl.SSLContext`. For agents that only
accept a CA bundle, use Option B.

**Option B - export the public cert and trust it**:

```bash
# export the public certificate to PEM (no private key)
cd ~/.burp-mcp
PASS=$(cat server.p12.pass)
keytool -export -alias burp-mcp -storetype PKCS12 \
  -keystore server.p12 -storepass "$PASS" -rfc > burp-mcp.crt

# tell the client about it, e.g.
export SSL_CERT_FILE=/home/you/.burp-mcp/burp-mcp.crt
# or system-wide on Debian/Kali:
sudo cp burp-mcp.crt /usr/local/share/ca-certificates/burp-mcp.crt
sudo update-ca-certificates
```

Now any client that reads `SSL_CERT_FILE` or the system trust store
accepts the cert.

**Option C - disable verification** (debugging only, not for a long-running
agent on a real LAN):

```bash
curl --insecure https://127.0.0.1:8900/healthz
# -> ok
curl --insecure -X POST https://127.0.0.1:8900/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <paste token>" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### 5. When something goes wrong

- **Client errors "self-signed certificate" or "unable to get local issuer"**
  -> client is not trusting the cert. Use Option B or pin per Option A.
- **Client errors "hostname mismatch"** -> you're connecting to a hostname
  (or LAN IP) that isn't in the cert's SANs. Click **Regenerate keystore**
  on the TLS tab: it re-runs keytool and re-adds every current local IPv4
  address as a SAN. Any client that pinned the old fingerprint needs to
  re-pin.
- **Burp Output says `keytool not found under java.home=...`** -> Burp's
  bundled JRE lacks `bin/keytool`. Install a full JDK and point Burp at it,
  or run Burp with `-Dburp.java.home=/path/to/full/jdk`.
- **"Test /mcp (auth)" still returns 401 after enabling TLS** -> the TLS
  change has nothing to do with auth. Check the **presented_prefix** vs
  **expected_prefix** in the live log; that's the usual client-side token
  copy-paste mishap.

### 6. Rotating the certificate

Click **Regenerate keystore** on the TLS tab -> confirm. keytool reissues
the cert with the **current** set of local IPs as SANs and the server
restarts automatically. Any client pinning the old fingerprint needs its
pin updated.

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

Do **not** add this rule for the Public profile -- that's hotel Wi-Fi, trains,
coffee shops. A poisoned cookie-cutter would love an un-auth'd MCP there.

## Configure

Optional config file at `$HOME/.burp-mcp/config.json`
(see [`config.example.json`](config.example.json)):

```json
{
    "host": "127.0.0.1",
    "port": 8900,
    "server_enabled": true,
    "auth_required": true,
    "tls": false,
    "enforce_scope": false,
    "scope_mode": "burp",
    "scope": ["127.0.0.1", "10.0.2.0/24", "target.lab"]
}
```

- `server_enabled` -- when false, the extension loads but no HTTP server is
  started. Flip from the **Status** tab.
- `auth_required` -- when true (default), every `/mcp` request must carry the
  bearer token. Set to false only in trusted-network / local-only setups.
- `tls` -- when true, serve over HTTPS using the self-signed keystore at
  `~/.burp-mcp/server.p12` (auto-generated on first enable). Flip from the
  **TLS** tab; the endpoint URL switches scheme automatically.
- `enforce_scope` -- when true, any tool that targets a URL refuses out-of-scope
  URLs before calling into Burp.
- `scope_mode` -- `burp` delegates to Burp's own Target -> Scope (the usual
  workflow); `list` uses the `scope` list in this file (host / FQDN / IPv4-6 CIDR).
- `scope` -- allowlist entries for `scope_mode: "list"`.

The bearer token is generated on first load and persisted at
`$HOME/.burp-mcp/mcp.token` (0600 on POSIX). Delete the file to rotate.

## Connect a client

### Claude Code / Claude Desktop

Add to your MCP config (shown pre-filled on the **Client config** tab):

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

When auth is off the `headers` block is omitted entirely.

## A typical agent flow

1. `scope_include` the engagement URL.
2. `scanner_start_crawl` to seed coverage, then `scanner_start_audit` on the
   interesting history items; poll with `scanner_task_status`.
3. While scanning, ask the agent to go through the proxy: `proxy_get_history` ->
   `proxy_search` -> `proxy_get_message` to investigate interesting pairs.
4. `send_request` to reproduce / probe manually (anything you send is captured
   in Burp's history, so you keep evidence).
5. `collaborator_payload` + `collaborator_poll` to confirm blind findings.
6. `scanner_issues` + `scanner_issue` to pull Burp's own findings.
7. `item_highlight` / `item_comment` on the interesting items; `export_curl`
   or `send_to_repeater` for anything the operator should pick up.

## Logs

Burp-MCP writes a structured log to three sinks in parallel:

1. **The Live log pane** in the Burp-MCP tab -- real-time, filterable.
2. **Burp Extensions -> Installed -> Burp-MCP -> Output / Errors tabs** --
   same lines, Burp-native.
3. **`$HOME/.burp-mcp/logs/burp-mcp.log`** -- a plain-text rotating file so you
   keep a record after Burp exits. Rotation is size-based: at 5 MiB the current
   log is renamed to `.1` (older copies shift to `.2`, `.3`) -- up to three
   generations are kept. Path shown on the **Status** tab with an **Open
   folder** button.

Each line looks like:

```
2026-12-10T13:45:12.345Z INFO  [burp-mcp] [server] listening on http://127.0.0.1:8900/mcp  (21 tools)
2026-12-10T13:45:12.346Z INFO  [burp-mcp] [server] bearer auth ON. Token fingerprint: g0Gp...hGxQ  (len=43)
2026-12-10T13:45:20.123Z INFO  [burp-mcp] [tool] proxy_get_history start  args={"limit":50}
2026-12-10T13:45:20.147Z INFO  [burp-mcp] [tool] proxy_get_history ok (24ms)  returned 50 of 134 scanned history items (total=134)
2026-12-10T13:46:02.502Z WARN  [burp-mcp] [auth] failed: bad token (len=42, expected len=43)  from=192.168.1.5:54233  presented_prefix=abcd  expected_prefix=g0Gp
```

What is logged:

- **Lifecycle:** extension init, server start/stop, rebind, scope state.
  Token **fingerprint** (first 4 ... last 4, plus length) is logged at start
  so you can cross-check against what a misconfigured client is sending.
- **Every tool call:** `start` with a 200-char argument preview, then `ok` or
  `err` with elapsed ms and the envelope's `summary` / `error` (160 chars).
- **Auth failures:** reason (`no Authorization header`, `non-bearer
  Authorization scheme`, `empty bearer token`, `bad token (len=N, expected
  len=M)`), client address, and the first 4 chars of both the **presented**
  and **expected** tokens so you can tell a wrong token from a mangled header.
  The full presented token is never written.
- **Unexpected exceptions** from tools or the HTTP layer.

## Security notes

- The server binds `127.0.0.1` by default. Switch to `0.0.0.0` only through
  the UI's **Bind host** switcher -- it shows an explicit confirm dialog and
  logs a WARNING line so you can see at a glance that the port is open.
- The bearer token is visible inside the Burp-MCP tab (masked by default,
  click **show** to reveal, **Copy** to clipboard). The raw file lives at
  `$HOME/.burp-mcp/mcp.token`, 0600 on POSIX, inheriting the user profile ACL
  on Windows. Delete the file and reload the extension to rotate.
- Deny-by-default bearer auth guards every path except `/healthz`.
- Token compare runs on SHA-256 digests with constant-time equality
  (`MessageDigest.isEqual`), so neither length nor contents leak through timing.
- Optional TLS (self-signed) when binding to a LAN. Private key stays in
  `~/.burp-mcp/server.p12` (0600 on POSIX), keystore password at
  `server.p12.pass`. On loopback TLS adds no security; the UI warns about this.
- Request body is capped at 2 MiB; response bodies returned by tools are
  excerpted (configurable per call).
- With `enforce_scope: true` and `scope_mode: "burp"`, the server never touches
  a URL Burp would not already attack from the Target tab.

## Compared to the official Burp MCP

|  | Burp-MCP (this) | PortSwigger Burp MCP |
| --- | --- | --- |
| Install | one `.jar` in Burp | separate server / cloud config |
| Transport | streamable HTTP (localhost), optional TLS | SSE, cloud-oriented |
| Auth | bearer token (file, 0600), optional | account / cloud |
| Local-first | yes | partial |
| Envelope | `{ok, tool, summary, data, duration_ms}` | ad-hoc |
| License | MIT | PortSwigger terms |

## License

MIT -- see [LICENSE](LICENSE).
