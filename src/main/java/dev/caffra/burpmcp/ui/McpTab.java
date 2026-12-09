package dev.caffra.burpmcp.ui;

import dev.caffra.burpmcp.config.Config;
import dev.caffra.burpmcp.mcp.ToolRegistry;
import dev.caffra.burpmcp.util.BurpMcpLogger;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.text.DefaultCaret;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Burp-MCP suite tab. Split layout: live-log view on the left, configuration
 * controls on the right. All user-visible strings are ASCII only so Burp's
 * JDK font on Linux does not render them as mojibake.
 */
public final class McpTab {

    // --- combo options (ASCII only) ----------------------------------------

    private static final String LOCAL  = "127.0.0.1 - localhost only (recommended)";
    private static final String ANYONE = "0.0.0.0 - all interfaces (exposes port to the network)";
    private static final String CUSTOM = "custom...";

    private static final String TOKEN_MASK_SHORT = "****";
    private static final String TOKEN_MASK_MIDDLE = "************";
    private static final String TOKEN_PLACEHOLDER = "<paste-bearer-token-here>";

    private static final int LOG_MAX_LINES = 2000;

    // --- external wiring ----------------------------------------------------

    private final JSplitPane root;
    private final String token;
    private final Consumer<String>  rebindCallback;
    private final Consumer<Boolean> authCallback;
    private final Consumer<Boolean> serverCallback;

    // --- mutable widgets ----------------------------------------------------

    private final JTextField endpointField = new JTextField();
    private final JTextField bindField = new JTextField();
    private final JTextField authField = new JTextField();
    private final JTextField serverField = new JTextField();
    private final JTextArea  snippetArea = new JTextArea();
    private final JLabel     bindWarning = new JLabel(" ");
    private final JLabel     authWarning = new JLabel(" ");
    private final JLabel     serverWarning = new JLabel(" ");
    private final JComboBox<String> hostCombo = new JComboBox<>(new String[]{LOCAL, ANYONE, CUSTOM});
    private final JTextField customHostField = new JTextField();
    private final JCheckBox  authToggle   = new JCheckBox("Require bearer token");
    private final JCheckBox  serverToggle = new JCheckBox("Server ON");
    private final JCheckBox  snippetReveal = new JCheckBox("show token in snippet");
    private final JButton    applyBindBtn = new JButton("Apply (restart server)");
    private final JButton    testHealthzBtn = new JButton("Test /healthz");
    private final JButton    testAuthBtn = new JButton("Test /mcp (auth)");
    private final JLabel     testResult = new JLabel(" ");
    private final JTextArea  logArea = new JTextArea();
    private final JCheckBox  toolsOnlyFilter = new JCheckBox("tool calls only");

    private volatile Config currentConfig;

    public McpTab(Config config, String token, ToolRegistry registry, Path tokenFile,
                  Path logFile, BurpMcpLogger logger,
                  Consumer<String> rebindCallback,
                  Consumer<Boolean> authCallback,
                  Consumer<Boolean> serverCallback) {
        this.token = token;
        this.rebindCallback = rebindCallback;
        this.authCallback = authCallback;
        this.serverCallback = serverCallback;

        JPanel left  = buildLogPanel();
        JPanel right = buildConfigPanel(config, registry, tokenFile, logFile);
        JScrollPane rightScroll = new JScrollPane(right,
                JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        rightScroll.getVerticalScrollBar().setUnitIncrement(16);

        this.root = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, rightScroll);
        this.root.setResizeWeight(0.45);
        this.root.setDividerLocation(540);
        this.root.setContinuousLayout(true);

        // Wire log capture AFTER the widget exists.
        logger.addLineListener(this::onLogLine);

        applyConfigToFields(config);
        hostCombo.getActionListeners()[0].actionPerformed(null);
    }

    public JComponent component() { return root; }

    public void onConfigChange(Config newConfig) {
        SwingUtilities.invokeLater(() -> applyConfigToFields(newConfig));
    }

    /** Back-compat alias for the earlier rebind-only flow. */
    public void onRebind(Config newConfig) { onConfigChange(newConfig); }

    // ========================================================================
    //  Left pane: live log
    // ========================================================================

    private JPanel buildLogPanel() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 6));

        JPanel header = new JPanel();
        header.setLayout(new BoxLayout(header, BoxLayout.X_AXIS));
        header.add(bold("Live log"));
        header.add(Box.createHorizontalGlue());
        header.add(toolsOnlyFilter);
        header.add(Box.createHorizontalStrut(6));
        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> logArea.setText(""));
        header.add(clear);
        header.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        p.add(header);
        p.add(gap(6));

        logArea.setEditable(false);
        logArea.setFont(mono(11));
        logArea.setLineWrap(false);
        DefaultCaret caret = (DefaultCaret) logArea.getCaret();
        caret.setUpdatePolicy(DefaultCaret.ALWAYS_UPDATE);
        JScrollPane sp = new JScrollPane(logArea,
                JScrollPane.VERTICAL_SCROLLBAR_ALWAYS,
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        sp.setPreferredSize(new Dimension(500, 600));
        p.add(sp);

        JLabel hint = new JLabel("Shows every log line emitted by the extension. "
                + "Tick 'tool calls only' to keep only [tool] entries.");
        hint.setFont(hint.getFont().deriveFont(Font.PLAIN, 11f));
        hint.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(hint);

        return p;
    }

    private void onLogLine(String line) {
        SwingUtilities.invokeLater(() -> {
            if (toolsOnlyFilter.isSelected() && !line.contains("[tool]")) return;
            logArea.append(line + "\n");
            // Trim to the last LOG_MAX_LINES lines.
            int total = logArea.getLineCount();
            if (total > LOG_MAX_LINES) {
                try {
                    int endOffset = logArea.getLineEndOffset(total - LOG_MAX_LINES);
                    logArea.replaceRange("", 0, endOffset);
                } catch (javax.swing.text.BadLocationException ignored) {}
            }
        });
    }

    // ========================================================================
    //  Right pane: config
    // ========================================================================

    private JPanel buildConfigPanel(Config config, ToolRegistry registry,
                                    Path tokenFile, Path logFile) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        p.add(title("Burp-MCP"));
        p.add(subtle("A local MCP server for Burp Suite, inspired by ARTEX Kali-MCP."));
        p.add(gap(12));

        // --- server master switch ----------------------------------------
        p.add(bold("Server:"));
        p.add(gap(4));
        serverToggle.addActionListener(e -> toggleServer(serverToggle.isSelected()));
        p.add(leftAlign(serverToggle));
        serverWarning.setFont(serverWarning.getFont().deriveFont(Font.PLAIN, 11f));
        serverWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(serverWarning);
        p.add(gap(12));

        // --- read-only status rows ---------------------------------------
        for (JTextField f : new JTextField[]{endpointField, bindField, authField, serverField}) {
            f.setEditable(false); f.setFont(mono(12));
        }
        p.add(labeledRow("Endpoint",    endpointField));
        p.add(labeledRow("Bind",        bindField));
        p.add(labeledRow("Auth",        authField));
        p.add(labeledRow("Server",      serverField));
        p.add(infoRow("Tools",          String.valueOf(registry.size())));
        p.add(infoRow("Scope",          config.enforceScope()
                ? "enforced (" + config.scopeMode() + ")"
                : "not enforced"));
        p.add(infoRow("Token file",     tokenFile.toString()));
        p.add(logFileRow(logFile));
        p.add(gap(12));

        // --- token row (show/hide/copy) ----------------------------------
        JTextField tokenField = new JTextField(mask(token));
        tokenField.setEditable(false);
        tokenField.setFont(mono(13));
        JCheckBox show = new JCheckBox("show");
        show.addItemListener(e -> tokenField.setText(show.isSelected() ? token : mask(token)));
        JButton copyTok = new JButton("Copy");
        copyTok.addActionListener(e -> clipboard(token));
        JPanel tokRow = new JPanel();
        tokRow.setLayout(new BoxLayout(tokRow, BoxLayout.X_AXIS));
        tokRow.add(bold("Bearer token: "));
        tokRow.add(tokenField);
        tokRow.add(Box.createHorizontalStrut(6));
        tokRow.add(show);
        tokRow.add(Box.createHorizontalStrut(6));
        tokRow.add(copyTok);
        tokRow.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        p.add(tokRow);
        p.add(gap(14));

        // --- auth toggle --------------------------------------------------
        p.add(bold("Authentication:"));
        p.add(gap(4));
        authToggle.setSelected(config.authRequired());
        authToggle.setToolTipText("Off = any client reaching the bind address can call tools. "
                + "Only safe for trusted-network / local-only agents.");
        authToggle.addActionListener(e -> toggleAuth(authToggle.isSelected()));
        p.add(leftAlign(authToggle));
        authWarning.setFont(authWarning.getFont().deriveFont(Font.PLAIN, 11f));
        authWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(authWarning);
        p.add(gap(14));

        // --- bind host switcher -------------------------------------------
        p.add(bold("Bind host:"));
        p.add(gap(4));
        hostCombo.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));
        hostCombo.setSelectedItem(hostToOption(config.host()));
        hostCombo.addActionListener(e -> {
            String sel = (String) hostCombo.getSelectedItem();
            customHostField.setEnabled(CUSTOM.equals(sel));
            bindWarning.setText(ANYONE.equals(sel)
                    ? "Warning: 0.0.0.0 exposes the port to the network. On Windows "
                    + "also open the firewall (see README). Rotate the token if leaked."
                    : " ");
            bindWarning.setForeground(ANYONE.equals(sel) ? new Color(0xB04A00) : Color.GRAY);
        });
        p.add(hostCombo);

        customHostField.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));
        customHostField.setFont(mono(12));
        customHostField.setText(CUSTOM.equals(hostToOption(config.host())) ? config.host() : "");
        customHostField.setEnabled(CUSTOM.equals(hostToOption(config.host())));
        p.add(gap(4));
        p.add(labeledRow("Custom", customHostField));

        applyBindBtn.addActionListener(e -> applyBind());
        testHealthzBtn.setToolTipText("Fetch /healthz (no auth) against the current bind. "
                + "If this fails for 0.0.0.0, Windows Firewall is almost certainly the cause.");
        testHealthzBtn.addActionListener(e -> testHealthz());
        testAuthBtn.setToolTipText("POST tools/list with the real bearer token. "
                + "If this returns 401 the auth path is broken; if it returns the tool list, "
                + "any 401 you see from an external client is a client-side header problem.");
        testAuthBtn.addActionListener(e -> testAuth());
        JPanel buttonsRow = new JPanel();
        buttonsRow.setLayout(new BoxLayout(buttonsRow, BoxLayout.X_AXIS));
        buttonsRow.add(applyBindBtn);
        buttonsRow.add(Box.createHorizontalStrut(8));
        buttonsRow.add(testHealthzBtn);
        buttonsRow.add(Box.createHorizontalStrut(8));
        buttonsRow.add(testAuthBtn);
        buttonsRow.add(Box.createHorizontalGlue());
        buttonsRow.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        p.add(gap(4));
        p.add(buttonsRow);

        testResult.setFont(mono(11));
        testResult.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(testResult);

        bindWarning.setFont(bindWarning.getFont().deriveFont(Font.PLAIN, 11f));
        bindWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(bindWarning);
        p.add(gap(14));

        // --- client config snippet (optional) -----------------------------
        p.add(bold("Client config (MCP) - optional, for hosted clients:"));
        snippetArea.setEditable(false);
        snippetArea.setFont(mono(12));
        snippetArea.setLineWrap(false);
        JScrollPane sp = new JScrollPane(snippetArea);
        sp.setPreferredSize(new Dimension(500, 160));
        sp.setMaximumSize(new Dimension(Integer.MAX_VALUE, 180));
        p.add(sp);

        snippetReveal.setToolTipText("Off (default) shows '" + TOKEN_PLACEHOLDER
                + "' in place of the real token. "
                + "Turn on only when you need to copy a ready-to-use config.");
        snippetReveal.addActionListener(e -> applyConfigToFields(currentConfig));
        JButton copyCfg = new JButton("Copy client config");
        copyCfg.addActionListener(e -> clipboard(snippetArea.getText()));
        JPanel snippetButtons = new JPanel();
        snippetButtons.setLayout(new BoxLayout(snippetButtons, BoxLayout.X_AXIS));
        snippetButtons.add(snippetReveal);
        snippetButtons.add(Box.createHorizontalStrut(10));
        snippetButtons.add(copyCfg);
        snippetButtons.add(Box.createHorizontalGlue());
        snippetButtons.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        p.add(gap(4));
        p.add(snippetButtons);
        p.add(gap(14));

        // --- tool list ----------------------------------------------------
        StringBuilder tools = new StringBuilder();
        registry.all().forEach(t -> tools.append(String.format(
                "%-34s %s%n", t.name(), oneLiner(t.description()))));
        JTextArea toolList = new JTextArea(tools.toString());
        toolList.setEditable(false);
        toolList.setFont(mono(12));
        JScrollPane tsp = new JScrollPane(toolList);
        tsp.setPreferredSize(new Dimension(500, 260));
        p.add(bold("Registered tools:"));
        p.add(tsp);

        return p;
    }

    // ========================================================================
    //  Callback handlers
    // ========================================================================

    private void toggleServer(boolean on) {
        try { serverCallback.accept(on); }
        catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(root,
                    "Toggle failed: " + ex.getMessage(),
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            serverToggle.setSelected(!on);
        }
    }

    private void toggleAuth(boolean on) {
        if (!on) {
            int ans = JOptionPane.showConfirmDialog(root,
                    "Disabling bearer auth means ANY client reaching the MCP port can call tools.\n"
                            + "Only safe for a trusted-network / local-only setup.\n\nContinue?",
                    "Disable bearer auth?",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (ans != JOptionPane.YES_OPTION) {
                authToggle.setSelected(true);
                return;
            }
        }
        try { authCallback.accept(on); }
        catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(root,
                    "Toggle failed: " + ex.getMessage(),
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            authToggle.setSelected(!on);
        }
    }

    private void applyBind() {
        String sel = (String) hostCombo.getSelectedItem();
        String host;
        if (LOCAL.equals(sel)) host = "127.0.0.1";
        else if (ANYONE.equals(sel)) host = "0.0.0.0";
        else host = customHostField.getText().trim();

        if (host.isEmpty()) {
            JOptionPane.showMessageDialog(root,
                    "Custom host cannot be empty.", "Burp-MCP",
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        if ("0.0.0.0".equals(host)) {
            int ans = JOptionPane.showConfirmDialog(root,
                    "Binding to 0.0.0.0 exposes the MCP endpoint on every network interface.\n\n"
                            + "On Windows, remote hosts will ALSO need the port opened in\n"
                            + "Windows Defender Firewall (see README 'Opening the firewall').\n\n"
                            + "The bearer token (if enabled) is the only barrier between\n"
                            + "the network and Burp.\n\n"
                            + "Continue?",
                    "Expose MCP to the network?",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (ans != JOptionPane.YES_OPTION) return;
        }
        try {
            rebindCallback.accept(host);
        } catch (RuntimeException e) {
            JOptionPane.showMessageDialog(root,
                    "Rebind failed: " + e.getMessage()
                            + "\nServer was reverted to the previous host.",
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void applyConfigToFields(Config config) {
        if (config == null) return;
        this.currentConfig = config;
        endpointField.setText(config.endpoint());
        bindField.setText(config.host() + ":" + config.port());
        authField.setText(config.authRequired() ? "bearer token REQUIRED" : "disabled (no auth)");
        serverField.setText(config.serverEnabled() ? "listening" : "stopped");

        serverToggle.setSelected(config.serverEnabled());
        serverToggle.setText(config.serverEnabled() ? "Server ON (click to stop)" : "Server OFF (click to start)");
        serverWarning.setText(config.serverEnabled()
                ? " "
                : "The HTTP server is stopped. No client can reach the MCP endpoint until you turn it back on.");
        serverWarning.setForeground(config.serverEnabled() ? Color.GRAY : new Color(0xB04A00));

        applyBindBtn.setEnabled(config.serverEnabled());
        testHealthzBtn.setEnabled(config.serverEnabled());
        testAuthBtn.setEnabled(config.serverEnabled());

        snippetArea.setText(clientConfig(config, token, snippetReveal.isSelected()));
        snippetArea.setCaretPosition(0);

        authToggle.setSelected(config.authRequired());
        authWarning.setText(config.authRequired()
                ? " "
                : "Warning: anyone who can reach " + config.host() + ":" + config.port()
                        + " can call tools without a token. Trusted network only.");
        authWarning.setForeground(config.authRequired() ? Color.GRAY : new Color(0xB04A00));
    }

    /** POST a tools/list JSON-RPC call to /mcp with the real bearer token.
     *  Lets the operator confirm auth works end-to-end without leaving Burp. */
    private void testAuth() {
        Config c = currentConfig;
        if (c == null) return;
        String probeHost = "0.0.0.0".equals(c.host()) ? "127.0.0.1" : c.host();
        String url = "http://" + probeHost + ":" + c.port() + "/mcp";
        testResult.setForeground(Color.GRAY);
        testResult.setText("POST " + url + " (tools/list) ...");

        new SwingWorker<String, Void>() {
            long t0 = System.currentTimeMillis();
            int status = -1;

            @Override protected String doInBackground() {
                try {
                    var client = java.net.http.HttpClient.newBuilder()
                            .connectTimeout(java.time.Duration.ofSeconds(3)).build();
                    var builder = java.net.http.HttpRequest.newBuilder()
                            .uri(java.net.URI.create(url))
                            .timeout(java.time.Duration.ofSeconds(5))
                            .header("Content-Type", "application/json")
                            .header("Accept", "application/json, text/event-stream")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(
                                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}"));
                    if (c.authRequired()) {
                        builder.header("Authorization", "Bearer " + token);
                    }
                    var resp = client.send(builder.build(),
                            java.net.http.HttpResponse.BodyHandlers.ofString());
                    status = resp.statusCode();
                    long ms = System.currentTimeMillis() - t0;
                    String body = resp.body();
                    String snippet = body.length() > 180 ? body.substring(0, 180) + "..." : body;
                    return "HTTP " + status + " in " + ms + "ms -- " + snippet.replace("\n", " ");
                } catch (Exception e) {
                    long ms = System.currentTimeMillis() - t0;
                    return "FAIL in " + ms + "ms -- " + e.getClass().getSimpleName()
                            + ": " + e.getMessage();
                }
            }

            @Override protected void done() {
                try {
                    String text = get();
                    testResult.setForeground(status == 200 ? new Color(0x2E7D32) : new Color(0xB04A00));
                    testResult.setText(text);
                } catch (Exception e) {
                    testResult.setForeground(new Color(0xB04A00));
                    testResult.setText("FAIL -- " + e.getMessage());
                }
            }
        }.execute();
    }

    /** GET /healthz against the current bind, off the EDT. */
    private void testHealthz() {
        Config c = currentConfig;
        if (c == null) return;
        String probeHost = "0.0.0.0".equals(c.host()) ? "127.0.0.1" : c.host();
        String url = "http://" + probeHost + ":" + c.port() + "/healthz";
        testResult.setForeground(Color.GRAY);
        testResult.setText("testing " + url + " ...");

        new SwingWorker<String, Void>() {
            long t0 = System.currentTimeMillis();
            boolean ok = false;

            @Override protected String doInBackground() {
                try {
                    var client = java.net.http.HttpClient.newBuilder()
                            .connectTimeout(java.time.Duration.ofSeconds(3))
                            .build();
                    var req = java.net.http.HttpRequest.newBuilder()
                            .uri(java.net.URI.create(url))
                            .timeout(java.time.Duration.ofSeconds(3))
                            .GET().build();
                    var resp = client.send(req,
                            java.net.http.HttpResponse.BodyHandlers.ofString());
                    ok = resp.statusCode() == 200;
                    long ms = System.currentTimeMillis() - t0;
                    return (ok ? "OK " : "status " + resp.statusCode() + " ")
                            + "in " + ms + "ms -- body: " + resp.body().strip();
                } catch (Exception e) {
                    long ms = System.currentTimeMillis() - t0;
                    return "FAIL in " + ms + "ms -- " + e.getClass().getSimpleName()
                            + ": " + e.getMessage();
                }
            }

            @Override protected void done() {
                try {
                    String text = get();
                    testResult.setForeground(ok ? new Color(0x2E7D32) : new Color(0xB04A00));
                    testResult.setText(text);
                    if (ok && "0.0.0.0".equals(c.host())) {
                        testResult.setText(text
                                + "   (localhost only -- for LAN reachability, curl from the remote host)");
                    }
                } catch (Exception e) {
                    testResult.setForeground(new Color(0xB04A00));
                    testResult.setText("FAIL -- " + e.getMessage());
                }
            }
        }.execute();
    }

    // ========================================================================
    //  helpers
    // ========================================================================

    private static String hostToOption(String host) {
        if ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host)) return LOCAL;
        if ("0.0.0.0".equals(host)) return ANYONE;
        return CUSTOM;
    }

    private static String mask(String token) {
        if (token == null || token.length() < 8) return TOKEN_MASK_SHORT;
        return token.substring(0, 4) + TOKEN_MASK_MIDDLE + token.substring(token.length() - 4);
    }

    /** Client-config snippet. Omits Authorization header when auth is off.
     *  When auth is on, masks the token with a placeholder unless the user
     *  explicitly flips the 'show token in snippet' checkbox. */
    private static String clientConfig(Config c, String token, boolean revealToken) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"mcpServers\": {\n    \"burp\": {\n")
          .append("      \"transport\": {\n")
          .append("        \"type\": \"http\",\n")
          .append("        \"url\": \"").append(c.endpoint()).append("\"");
        if (c.authRequired()) {
            String value = revealToken ? token : TOKEN_PLACEHOLDER;
            sb.append(",\n        \"headers\": {\n")
              .append("          \"Authorization\": \"Bearer ").append(value).append("\"\n")
              .append("        }\n");
        } else {
            sb.append("\n");
        }
        sb.append("      }\n")
          .append("    }\n")
          .append("  }\n")
          .append("}\n");
        return sb.toString();
    }

    private static void clipboard(String text) {
        Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new StringSelection(text), null);
    }

    private static Font mono(int size) { return new Font(Font.MONOSPACED, Font.PLAIN, size); }

    private static JLabel title(String s) {
        JLabel l = new JLabel(s);
        l.setFont(l.getFont().deriveFont(Font.BOLD, 20f));
        return l;
    }

    private static JLabel subtle(String s) {
        JLabel l = new JLabel(s);
        l.setFont(l.getFont().deriveFont(Font.PLAIN, 12f));
        return l;
    }

    private static JLabel bold(String s) {
        JLabel l = new JLabel(s);
        l.setFont(l.getFont().deriveFont(Font.BOLD));
        return l;
    }

    private static JPanel infoRow(String key, String value) {
        JTextField v = new JTextField(value);
        v.setEditable(false); v.setFont(mono(12));
        return labeledRow(key, v);
    }

    private static JPanel logFileRow(Path logFile) {
        JTextField v = new JTextField(logFile.toString());
        v.setEditable(false); v.setFont(mono(12));

        JPanel wrap = new JPanel();
        wrap.setLayout(new BoxLayout(wrap, BoxLayout.X_AXIS));
        wrap.add(v);
        wrap.add(Box.createHorizontalStrut(6));

        JButton openDir = new JButton("Open folder");
        openDir.addActionListener(e -> {
            try {
                Path dir = logFile.getParent();
                if (dir != null && java.nio.file.Files.exists(dir)
                        && java.awt.Desktop.isDesktopSupported()) {
                    java.awt.Desktop.getDesktop().open(dir.toFile());
                }
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(null,
                        "Could not open folder: " + ex.getMessage(),
                        "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            }
        });
        wrap.add(openDir);
        return labeledRow("Log file", wrap);
    }

    private static JPanel labeledRow(String key, JComponent value) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.X_AXIS));
        JLabel k = bold(key + ": ");
        k.setPreferredSize(new Dimension(110, 20));
        p.add(k);
        p.add(value);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        return p;
    }

    private static JPanel leftAlign(JComponent c) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.X_AXIS));
        p.add(c);
        p.add(Box.createHorizontalGlue());
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        return p;
    }

    private static Component gap(int px) { return Box.createVerticalStrut(px); }

    private static String oneLiner(String s) {
        if (s == null) return "";
        String one = s.replace("\n", " ").trim();
        return one.length() <= 90 ? one : one.substring(0, 87) + "...";
    }
}
