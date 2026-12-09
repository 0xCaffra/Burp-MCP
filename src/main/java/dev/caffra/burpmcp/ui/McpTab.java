package dev.caffra.burpmcp.ui;

import dev.caffra.burpmcp.config.Config;
import dev.caffra.burpmcp.mcp.ToolRegistry;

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
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * "Burp-MCP" suite tab: a reference card for the operator — endpoint, token
 * (masked by default), tool list, ready-made Claude Code / Claude Desktop
 * config, a bind-host switcher (127.0.0.1 ↔ 0.0.0.0 ↔ custom), and an
 * auth-required toggle for a trusted-network setup with local-only agents.
 */
public final class McpTab {

    private static final String LOCAL  = "127.0.0.1 — localhost only (recommended)";
    private static final String ANYONE = "0.0.0.0 — all interfaces (exposes port to the network)";
    private static final String CUSTOM = "custom…";

    private final JPanel root;
    private final String token;
    private final Consumer<String> rebindCallback;
    private final Consumer<Boolean> authCallback;

    // Fields we refresh on config changes.
    private final JTextField endpointField = new JTextField();
    private final JTextField bindField = new JTextField();
    private final JTextField authField = new JTextField();
    private final JTextArea snippetArea = new JTextArea();
    private final JLabel bindWarning = new JLabel(" ");
    private final JLabel authWarning = new JLabel(" ");
    private final JComboBox<String> hostCombo = new JComboBox<>(new String[]{LOCAL, ANYONE, CUSTOM});
    private final JTextField customHostField = new JTextField();
    private final JCheckBox authToggle = new JCheckBox("Require bearer token");
    private final JLabel testResult = new JLabel(" ");
    private volatile Config currentConfig;

    public McpTab(Config config, String token, ToolRegistry registry, Path tokenFile,
                  Path logFile, Consumer<String> rebindCallback, Consumer<Boolean> authCallback) {
        this.token = token;
        this.rebindCallback = rebindCallback;
        this.authCallback = authCallback;
        this.root = new JPanel();
        root.setLayout(new BoxLayout(root, BoxLayout.Y_AXIS));
        root.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        root.add(title("Burp-MCP"));
        root.add(subtle("A local MCP server for Burp Suite, inspired by ARTEX Kali-MCP."));
        root.add(gap(12));

        endpointField.setEditable(false); endpointField.setFont(mono(13));
        bindField.setEditable(false); bindField.setFont(mono(13));
        authField.setEditable(false); authField.setFont(mono(13));

        root.add(labeledRow("Endpoint", endpointField));
        root.add(labeledRow("Bind",     bindField));
        root.add(labeledRow("Auth",     authField));
        root.add(infoRow("Tools",       String.valueOf(registry.size())));
        root.add(infoRow("Scope",       config.enforceScope()
                ? "enforced (" + config.scopeMode() + ")"
                : "not enforced"));
        root.add(infoRow("Token file",  tokenFile.toString()));
        root.add(logFileRow(logFile));
        root.add(gap(12));

        // --- token row with show/hide/copy --------------------------------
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
        root.add(tokRow);
        root.add(gap(14));

        // --- auth toggle --------------------------------------------------
        root.add(bold("Authentication:"));
        root.add(gap(4));
        authToggle.setSelected(config.authRequired());
        authToggle.setToolTipText("When off, any client reaching the bind address can call tools. "
                + "Only use on a trusted network with local-only agents.");
        authToggle.addActionListener(e -> {
            boolean on = authToggle.isSelected();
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
        });
        root.add(leftAlign(authToggle));

        authWarning.setFont(authWarning.getFont().deriveFont(Font.PLAIN, 11f));
        authWarning.setForeground(Color.GRAY);
        root.add(gap(4));
        root.add(authWarning);
        root.add(gap(14));

        // --- bind host switcher -------------------------------------------
        root.add(bold("Bind host:"));
        root.add(gap(4));

        hostCombo.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));
        hostCombo.setSelectedItem(hostToOption(config.host()));
        hostCombo.addActionListener(e -> {
            String sel = (String) hostCombo.getSelectedItem();
            customHostField.setEnabled(CUSTOM.equals(sel));
            bindWarning.setText(ANYONE.equals(sel)
                    ? "Warning: 0.0.0.0 makes the MCP port reachable from the network. "
                    + "On Windows you must also open the port in Windows Defender Firewall "
                    + "(see README 'Opening the firewall'). The bearer token (if enabled) "
                    + "is then the only barrier — rotate it if you suspect leakage."
                    : " ");
            bindWarning.setForeground(ANYONE.equals(sel) ? new Color(0xB04A00) : Color.GRAY);
        });
        root.add(hostCombo);

        customHostField.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));
        customHostField.setFont(mono(12));
        customHostField.setText(CUSTOM.equals(hostToOption(config.host())) ? config.host() : "");
        customHostField.setEnabled(CUSTOM.equals(hostToOption(config.host())));
        root.add(gap(4));
        root.add(labeledRow("Custom", customHostField));

        JButton apply = new JButton("Apply (restart server)");
        apply.addActionListener(e -> applyBind());
        JButton testBtn = new JButton("Test /healthz");
        testBtn.setToolTipText("Fetches /healthz against the current bind. "
                + "If this fails for 0.0.0.0, the Windows Firewall is almost certainly the cause.");
        testBtn.addActionListener(e -> testHealthz());
        JPanel buttonsRow = new JPanel();
        buttonsRow.setLayout(new BoxLayout(buttonsRow, BoxLayout.X_AXIS));
        buttonsRow.add(apply);
        buttonsRow.add(Box.createHorizontalStrut(8));
        buttonsRow.add(testBtn);
        buttonsRow.add(Box.createHorizontalGlue());
        buttonsRow.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        root.add(gap(4));
        root.add(buttonsRow);

        testResult.setFont(mono(11));
        testResult.setForeground(Color.GRAY);
        root.add(gap(4));
        root.add(testResult);

        bindWarning.setFont(bindWarning.getFont().deriveFont(Font.PLAIN, 11f));
        bindWarning.setForeground(Color.GRAY);
        root.add(gap(4));
        root.add(bindWarning);
        root.add(gap(14));

        // --- client config snippet ----------------------------------------
        snippetArea.setEditable(false);
        snippetArea.setFont(mono(12));
        snippetArea.setLineWrap(false);
        JScrollPane sp = new JScrollPane(snippetArea);
        sp.setPreferredSize(new Dimension(640, 180));
        sp.setMaximumSize(new Dimension(Integer.MAX_VALUE, 200));
        JButton copyCfg = new JButton("Copy client config");
        copyCfg.addActionListener(e -> clipboard(snippetArea.getText()));
        root.add(bold("Client config (Claude Code / Claude Desktop):"));
        root.add(sp);
        root.add(gap(4));
        root.add(leftAlign(copyCfg));
        root.add(gap(14));

        // --- tool list ----------------------------------------------------
        StringBuilder tools = new StringBuilder();
        registry.all().forEach(t -> tools.append(String.format(
                "%-34s %s%n", t.name(), oneLiner(t.description()))));
        JTextArea toolList = new JTextArea(tools.toString());
        toolList.setEditable(false);
        toolList.setFont(mono(12));
        JScrollPane tsp = new JScrollPane(toolList);
        tsp.setPreferredSize(new Dimension(640, 280));
        root.add(bold("Registered tools:"));
        root.add(tsp);

        // Trigger listeners so initial state is painted.
        hostCombo.getActionListeners()[0].actionPerformed(null);
        applyConfigToFields(config);
    }

    public JComponent component() { return root; }

    /** Called by the extension after a successful rebind or auth-toggle. */
    public void onConfigChange(Config newConfig) {
        SwingUtilities.invokeLater(() -> applyConfigToFields(newConfig));
    }

    /** Back-compat for the earlier rebind-only flow. */
    public void onRebind(Config newConfig) { onConfigChange(newConfig); }

    // --- rebind flow --------------------------------------------------------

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
        this.currentConfig = config;
        endpointField.setText(config.endpoint());
        bindField.setText(config.host() + ":" + config.port());
        authField.setText(config.authRequired() ? "bearer token REQUIRED" : "disabled (no auth)");
        snippetArea.setText(clientConfig(config, token));
        snippetArea.setCaretPosition(0);
        authToggle.setSelected(config.authRequired());
        authWarning.setText(config.authRequired()
                ? " "
                : "Warning: anyone who can reach " + config.host() + ":" + config.port()
                        + " can call tools without a token. Use only on a trusted network.");
        authWarning.setForeground(config.authRequired() ? Color.GRAY : new Color(0xB04A00));
    }

    /** GET /healthz against the current bind, off the EDT, show the result. */
    private void testHealthz() {
        Config c = currentConfig;
        if (c == null) return;
        // For 0.0.0.0 bind we still probe localhost — the server is listening
        // on all interfaces, so localhost reaches it. If this fails, the bind
        // itself is wrong (not a firewall issue).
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
                            + "in " + ms + "ms — body: " + resp.body().strip();
                } catch (Exception e) {
                    long ms = System.currentTimeMillis() - t0;
                    return "FAIL in " + ms + "ms — " + e.getClass().getSimpleName()
                            + ": " + e.getMessage();
                }
            }

            @Override protected void done() {
                try {
                    String text = get();
                    testResult.setForeground(ok ? new Color(0x2E7D32) : new Color(0xB04A00));
                    testResult.setText(text);
                    if (ok && "0.0.0.0".equals(c.host())) {
                        // Localhost worked; remind the operator what this did NOT test.
                        testResult.setText(text
                                + "   (localhost only — for LAN reachability, curl from the remote host)");
                    }
                } catch (Exception e) {
                    testResult.setForeground(new Color(0xB04A00));
                    testResult.setText("FAIL — " + e.getMessage());
                }
            }
        }.execute();
    }

    // --- helpers ------------------------------------------------------------

    private static String hostToOption(String host) {
        if ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host)) return LOCAL;
        if ("0.0.0.0".equals(host)) return ANYONE;
        return CUSTOM;
    }

    private static String mask(String token) {
        if (token == null || token.length() < 8) return "••••";
        return token.substring(0, 4) + "••••••••••••" + token.substring(token.length() - 4);
    }

    /** Client-config snippet: omits the Authorization header when auth is off,
     *  so local-only setups get a token-free config ready to paste. */
    private static String clientConfig(Config c, String token) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"mcpServers\": {\n    \"burp\": {\n")
          .append("      \"transport\": {\n")
          .append("        \"type\": \"http\",\n")
          .append("        \"url\": \"").append(c.endpoint()).append("\"");
        if (c.authRequired()) {
            sb.append(",\n        \"headers\": {\n")
              .append("          \"Authorization\": \"Bearer ").append(token).append("\"\n")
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

    private static Font mono(int size) {
        return new Font(Font.MONOSPACED, Font.PLAIN, size);
    }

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

    private static Component gap(int px) {
        return Box.createVerticalStrut(px);
    }

    private static String oneLiner(String s) {
        if (s == null) return "";
        String one = s.replace("\n", " ").trim();
        return one.length() <= 90 ? one : one.substring(0, 87) + "...";
    }
}
