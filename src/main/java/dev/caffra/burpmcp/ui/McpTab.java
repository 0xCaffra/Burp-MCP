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
import javax.swing.JScrollBar;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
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
import java.security.cert.X509Certificate;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * Burp-MCP suite tab. Layout:
 *
 *   [ Live log ]  |  [ Status | Bind & Auth | Client config | Tools ]
 *
 * The config side is tabbed so each section fits without scrolling. The log
 * side only autoscrolls when the user is already at the bottom, so reading
 * older entries no longer fights with new ones. All user-visible strings are
 * ASCII only; Burp's JDK font on Linux does not render bullets/em-dashes.
 */
public final class McpTab {

    private static final String LOCAL  = "127.0.0.1 - localhost only (recommended)";
    private static final String ANYONE = "0.0.0.0 - all interfaces (exposes port to the network)";
    private static final String CUSTOM = "custom...";

    private static final String TOKEN_MASK_SHORT  = "****";
    private static final String TOKEN_MASK_MIDDLE = "************";
    private static final String TOKEN_PLACEHOLDER = "<paste-bearer-token-here>";

    private static final int LOG_MAX_LINES = 2000;

    private final JSplitPane root;
    private final String token;
    private final BiConsumer<String, Integer> rebindCallback;
    private final Consumer<Boolean> authCallback;
    private final Consumer<Boolean> serverCallback;
    private final Consumer<Boolean> tlsCallback;
    private final Runnable          regenerateTlsCallback;
    private final Supplier<String>  fingerprintSupplier;
    private final JCheckBox         tlsToggle      = new JCheckBox("Enable TLS (HTTPS)");
    private final JTextField        tlsFingerprint = new JTextField();
    private final JTextField        tlsKeystorePath = new JTextField();
    private final JLabel            tlsWarning     = new JLabel(" ");

    private final JTextField endpointField  = new JTextField();
    private final JTextField bindField      = new JTextField();
    private final JTextField authField      = new JTextField();
    private final JTextField serverField    = new JTextField();
    private final JTextField tlsStatusField = new JTextField();
    private final JTextArea  snippetArea   = new JTextArea();
    private final JLabel     bindWarning   = new JLabel(" ");
    private final JLabel     authWarning   = new JLabel(" ");
    private final JLabel     serverWarning = new JLabel(" ");
    private final JComboBox<String> hostCombo = new JComboBox<>(new String[]{LOCAL, ANYONE, CUSTOM});
    private final JTextField customHostField = new JTextField();
    private final JTextField portField       = new JTextField();
    private final JCheckBox  authToggle     = new JCheckBox("Require bearer token");
    private final JCheckBox  serverToggle   = new JCheckBox("Server ON");
    private final JCheckBox  snippetReveal  = new JCheckBox("show token in snippet");
    private final JButton    applyBindBtn   = new JButton("Apply (restart server)");
    private final JButton    testHealthzBtn = new JButton("Test /healthz");
    private final JButton    testAuthBtn    = new JButton("Test /mcp (auth)");
    private final JLabel     testResult     = new JLabel(" ");
    private final JTextArea  logArea        = new JTextArea();
    private final JScrollPane logScroll;
    private final JCheckBox  toolsOnlyFilter = new JCheckBox("tool calls only");

    private volatile Config currentConfig;

    public McpTab(Config config, String token, ToolRegistry registry, Path tokenFile,
                  Path logFile, BurpMcpLogger logger,
                  BiConsumer<String, Integer> rebindCallback,
                  Consumer<Boolean> authCallback,
                  Consumer<Boolean> serverCallback,
                  Consumer<Boolean> tlsCallback,
                  Runnable regenerateTlsCallback,
                  Supplier<String> fingerprintSupplier) {
        this.token = token;
        this.rebindCallback = rebindCallback;
        this.authCallback = authCallback;
        this.serverCallback = serverCallback;
        this.tlsCallback = tlsCallback;
        this.regenerateTlsCallback = regenerateTlsCallback;
        this.fingerprintSupplier = fingerprintSupplier;

        this.logScroll = new JScrollPane(logArea,
                JScrollPane.VERTICAL_SCROLLBAR_ALWAYS,
                JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);

        JPanel left  = buildLogPanel();
        JTabbedPane right = buildConfigTabs(config, registry, tokenFile, logFile);

        this.root = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        this.root.setResizeWeight(0.45);
        this.root.setDividerLocation(560);
        this.root.setContinuousLayout(true);

        logger.addLineListener(this::onLogLine);

        applyConfigToFields(config);
        hostCombo.getActionListeners()[0].actionPerformed(null);
    }

    public JComponent component() { return root; }

    public void onConfigChange(Config newConfig) {
        SwingUtilities.invokeLater(() -> applyConfigToFields(newConfig));
    }

    public void onRebind(Config newConfig) { onConfigChange(newConfig); }

    // --- left pane: live log ------------------------------------------------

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
        header.add(Box.createHorizontalStrut(6));
        JButton toBottom = new JButton("Jump to end");
        toBottom.addActionListener(e -> scrollLogToBottom());
        header.add(toBottom);
        header.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        p.add(header);
        p.add(gap(6));

        logArea.setEditable(false);
        logArea.setFont(mono(11));
        logArea.setLineWrap(false);
        logScroll.setPreferredSize(new Dimension(520, 600));
        p.add(logScroll);

        JLabel hint = new JLabel("Autoscrolls while you stay at the bottom. "
                + "Scroll up to pin; 'Jump to end' snaps back.");
        hint.setFont(hint.getFont().deriveFont(Font.PLAIN, 11f));
        hint.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(hint);

        return p;
    }

    private boolean isLogAtBottom() {
        JScrollBar bar = logScroll.getVerticalScrollBar();
        return bar.getValue() + bar.getVisibleAmount() >= bar.getMaximum() - 20;
    }

    private void scrollLogToBottom() {
        SwingUtilities.invokeLater(() -> {
            JScrollBar bar = logScroll.getVerticalScrollBar();
            bar.setValue(bar.getMaximum());
        });
    }

    private void onLogLine(String line) {
        SwingUtilities.invokeLater(() -> {
            if (toolsOnlyFilter.isSelected() && !line.contains("[tool]")) return;
            boolean wasAtBottom = isLogAtBottom();

            logArea.append(line + "\n");
            int total = logArea.getLineCount();
            if (total > LOG_MAX_LINES) {
                try {
                    int endOffset = logArea.getLineEndOffset(total - LOG_MAX_LINES);
                    logArea.replaceRange("", 0, endOffset);
                } catch (javax.swing.text.BadLocationException ignored) {}
            }

            if (wasAtBottom) scrollLogToBottom();
        });
    }

    // --- right pane: tabbed config -----------------------------------------

    private JTabbedPane buildConfigTabs(Config config, ToolRegistry registry,
                                        Path tokenFile, Path logFile) {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        tabs.addTab("Status",         buildStatusTab(config, registry, tokenFile, logFile));
        tabs.addTab("Bind & Auth",    buildBindAuthTab());
        tabs.addTab("TLS",            buildTlsTab());
        tabs.addTab("Client config",  buildClientConfigTab());
        tabs.addTab("Tools",          buildToolsTab(registry));
        return tabs;
    }

    // --- tab: TLS ----------------------------------------------------------

    private JPanel buildTlsTab() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        p.add(bold("Transport security:"));
        p.add(gap(4));
        tlsToggle.setToolTipText("Serve MCP over HTTPS using a self-signed certificate. "
                + "Only meaningful for a LAN bind; on 127.0.0.1 the traffic never leaves the host.");
        tlsToggle.addActionListener(e -> toggleTls(tlsToggle.isSelected()));
        p.add(leftAlign(tlsToggle));
        tlsWarning.setFont(tlsWarning.getFont().deriveFont(Font.PLAIN, 11f));
        tlsWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(tlsWarning);
        p.add(gap(14));

        for (JTextField f : new JTextField[]{tlsFingerprint, tlsKeystorePath}) {
            f.setEditable(false); f.setFont(mono(12));
        }
        p.add(labeledRow("Keystore",    tlsKeystorePath));
        p.add(labeledRow("Fingerprint", tlsFingerprint));
        p.add(gap(10));

        JButton copyFp = new JButton("Copy fingerprint");
        copyFp.addActionListener(e -> clipboard(tlsFingerprint.getText()));
        JButton regen = new JButton("Regenerate keystore");
        regen.setToolTipText("Discard the current keypair/certificate and generate a new one. "
                + "Any client that pinned the old fingerprint will need to re-pin.");
        regen.addActionListener(e -> {
            int ans = JOptionPane.showConfirmDialog(root,
                    "This replaces the current self-signed certificate.\n"
                            + "Any client that pinned the old fingerprint will need to re-pin.\n\n"
                            + "Continue?",
                    "Regenerate TLS keystore?",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (ans != JOptionPane.YES_OPTION) return;
            try {
                regenerateTlsCallback.run();
                refreshTlsFields();
            } catch (RuntimeException ex) {
                JOptionPane.showMessageDialog(root,
                        "Regenerate failed: " + ex.getMessage(),
                        "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            }
        });
        JPanel btns = new JPanel();
        btns.setLayout(new BoxLayout(btns, BoxLayout.X_AXIS));
        btns.add(copyFp);
        btns.add(Box.createHorizontalStrut(8));
        btns.add(regen);
        btns.add(Box.createHorizontalGlue());
        btns.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        p.add(btns);

        JLabel note = new JLabel("<html>Self-signed: clients either pin this SHA-256 fingerprint,<br>"
                + "add the cert to their trust store, or use an --insecure-style flag.<br>"
                + "<i>On 127.0.0.1 HTTPS buys you nothing -- loopback is already private.</i></html>");
        note.setFont(note.getFont().deriveFont(Font.PLAIN, 11f));
        note.setForeground(Color.GRAY);
        p.add(gap(12));
        p.add(note);

        p.add(Box.createVerticalGlue());
        return p;
    }

    private void toggleTls(boolean on) {
        if (on) {
            int ans = JOptionPane.showConfirmDialog(root,
                    "Enabling TLS will generate a self-signed certificate on first use\n"
                            + "and restart the server as HTTPS on the same port.\n\n"
                            + "Clients will need to accept the self-signed cert (pin the\n"
                            + "fingerprint, import the cert, or use an insecure-mode flag).\n\n"
                            + "Continue?",
                    "Enable TLS?",
                    JOptionPane.YES_NO_OPTION, JOptionPane.QUESTION_MESSAGE);
            if (ans != JOptionPane.YES_OPTION) {
                tlsToggle.setSelected(false);
                return;
            }
        }
        try {
            tlsCallback.accept(on);
            refreshTlsFields();
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(root,
                    "TLS toggle failed: " + ex.getMessage(),
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            tlsToggle.setSelected(!on);
        }
    }

    private void refreshTlsFields() {
        Path home = java.nio.file.Paths.get(System.getProperty("user.home"), ".burp-mcp");
        String override = System.getenv("BURP_MCP_HOME");
        if (override != null && !override.isBlank()) home = java.nio.file.Paths.get(override);
        Path ks = home.resolve("server.p12");
        tlsKeystorePath.setText(ks.toString());
        String fp = fingerprintSupplier == null ? null : fingerprintSupplier.get();
        tlsFingerprint.setText(fp == null ? "(no keystore yet)" : fp);
    }

    private JPanel buildStatusTab(Config config, ToolRegistry registry,
                                  Path tokenFile, Path logFile) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        p.add(title("Burp-MCP"));
        p.add(subtle("A local MCP server for Burp Suite."));
        p.add(gap(14));

        p.add(bold("Server:"));
        p.add(gap(4));
        serverToggle.addActionListener(e -> toggleServer(serverToggle.isSelected()));
        p.add(leftAlign(serverToggle));
        serverWarning.setFont(serverWarning.getFont().deriveFont(Font.PLAIN, 11f));
        serverWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(serverWarning);
        p.add(gap(14));

        for (JTextField f : new JTextField[]{endpointField, bindField, authField, serverField, tlsStatusField}) {
            f.setEditable(false); f.setFont(mono(12));
        }
        p.add(labeledRow("Endpoint", endpointField));
        p.add(labeledRow("Bind",     bindField));
        p.add(labeledRow("Auth",     authField));
        p.add(labeledRow("TLS",      tlsStatusField));
        p.add(labeledRow("Server",   serverField));
        p.add(infoRow("Tools",       String.valueOf(registry.size())));
        p.add(infoRow("Scope",       config.enforceScope()
                ? "enforced (" + config.scopeMode() + ")"
                : "not enforced"));
        p.add(infoRow("Token file",  tokenFile.toString()));
        p.add(logFileRow(logFile));
        p.add(gap(12));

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

        p.add(Box.createVerticalGlue());
        return p;
    }

    private JPanel buildBindAuthTab() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        p.add(bold("Authentication:"));
        p.add(gap(4));
        authToggle.setToolTipText("Off = any client reaching the bind address can call tools. "
                + "Only safe for trusted-network / local-only agents.");
        authToggle.addActionListener(e -> toggleAuth(authToggle.isSelected()));
        p.add(leftAlign(authToggle));
        authWarning.setFont(authWarning.getFont().deriveFont(Font.PLAIN, 11f));
        authWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(authWarning);
        p.add(gap(18));

        p.add(bold("Bind host:"));
        p.add(gap(4));
        hostCombo.setMaximumSize(new Dimension(Integer.MAX_VALUE, 24));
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
        p.add(gap(4));
        p.add(labeledRow("Custom", customHostField));

        portField.setFont(mono(12));
        portField.setToolTipText("TCP port the MCP server listens on (1..65535). Default 8900.");
        p.add(gap(4));
        p.add(labeledRow("Port", portField));

        applyBindBtn.addActionListener(e -> applyBind());
        testHealthzBtn.setToolTipText("Fetch /healthz (no auth) against the current bind. "
                + "If this fails for 0.0.0.0, Windows Firewall is almost certainly the cause.");
        testHealthzBtn.addActionListener(e -> testHealthz());
        testAuthBtn.setToolTipText("POST tools/list with the real bearer token. "
                + "HTTP 200 here proves the auth path works end-to-end.");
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
        p.add(gap(6));
        p.add(buttonsRow);

        testResult.setFont(mono(11));
        testResult.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(testResult);

        bindWarning.setFont(bindWarning.getFont().deriveFont(Font.PLAIN, 11f));
        bindWarning.setForeground(Color.GRAY);
        p.add(gap(4));
        p.add(bindWarning);

        p.add(Box.createVerticalGlue());
        return p;
    }

    private JPanel buildClientConfigTab() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        p.add(bold("Client config (MCP) - optional, for hosted clients:"));
        p.add(gap(6));
        snippetArea.setEditable(false);
        snippetArea.setFont(mono(12));
        snippetArea.setLineWrap(false);
        JScrollPane sp = new JScrollPane(snippetArea);
        sp.setPreferredSize(new Dimension(500, 240));
        p.add(sp);

        snippetReveal.setToolTipText("Off (default) shows '" + TOKEN_PLACEHOLDER
                + "' instead of the real token. "
                + "Turn on only when you need to copy a ready-to-use config.");
        snippetReveal.addActionListener(e -> applyConfigToFields(currentConfig));
        JButton copyCfg = new JButton("Copy to clipboard");
        copyCfg.addActionListener(e -> clipboard(snippetArea.getText()));
        JPanel snippetButtons = new JPanel();
        snippetButtons.setLayout(new BoxLayout(snippetButtons, BoxLayout.X_AXIS));
        snippetButtons.add(snippetReveal);
        snippetButtons.add(Box.createHorizontalStrut(10));
        snippetButtons.add(copyCfg);
        snippetButtons.add(Box.createHorizontalGlue());
        snippetButtons.setMaximumSize(new Dimension(Integer.MAX_VALUE, 32));
        p.add(gap(6));
        p.add(snippetButtons);

        JLabel note = new JLabel("For local-only agents this snippet is not required. "
                + "Point your MCP client at the endpoint shown in Status.");
        note.setFont(note.getFont().deriveFont(Font.PLAIN, 11f));
        note.setForeground(Color.GRAY);
        p.add(gap(10));
        p.add(note);

        p.add(Box.createVerticalGlue());
        return p;
    }

    private JPanel buildToolsTab(ToolRegistry registry) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        p.add(bold("Registered tools (" + registry.size() + "):"));
        p.add(gap(6));
        StringBuilder tools = new StringBuilder();
        registry.all().forEach(t -> tools.append(String.format(
                "%-34s %s%n", t.name(), oneLiner(t.description()))));
        JTextArea toolList = new JTextArea(tools.toString());
        toolList.setEditable(false);
        toolList.setFont(mono(12));
        JScrollPane tsp = new JScrollPane(toolList);
        tsp.setPreferredSize(new Dimension(500, 500));
        p.add(tsp);

        return p;
    }

    // --- callbacks ----------------------------------------------------------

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
            JOptionPane.showMessageDialog(root, "Custom host cannot be empty.",
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            return;
        }

        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException nfe) {
            JOptionPane.showMessageDialog(root,
                    "Port must be a number between 1 and 65535.",
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (port < 1 || port > 65535) {
            JOptionPane.showMessageDialog(root,
                    "Port " + port + " is out of range (1..65535).",
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (port < 1024 && currentConfig != null && port != currentConfig.port()) {
            int ans = JOptionPane.showConfirmDialog(root,
                    "Port " + port + " is privileged (< 1024) and usually requires elevated\n"
                            + "privileges or a setcap grant on Linux. Burp must have permission\n"
                            + "to bind it or the restart will fail.\n\n"
                            + "Continue?",
                    "Privileged port?",
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (ans != JOptionPane.YES_OPTION) return;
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
            rebindCallback.accept(host, port);
        } catch (RuntimeException e) {
            JOptionPane.showMessageDialog(root,
                    "Rebind failed: " + e.getMessage()
                            + "\nServer was reverted to the previous bind.",
                    "Burp-MCP", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void applyConfigToFields(Config config) {
        if (config == null) return;
        this.currentConfig = config;
        endpointField.setText(config.endpoint());
        bindField.setText(config.host() + ":" + config.port());
        authField.setText(config.authRequired() ? "bearer token REQUIRED" : "disabled (no auth)");
        tlsStatusField.setText(config.tlsEnabled() ? "HTTPS (self-signed)" : "plain HTTP");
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

        hostCombo.setSelectedItem(hostToOption(config.host()));
        customHostField.setText(CUSTOM.equals(hostToOption(config.host())) ? config.host() : "");
        customHostField.setEnabled(CUSTOM.equals(hostToOption(config.host())));
        portField.setText(String.valueOf(config.port()));

        snippetArea.setText(clientConfig(config, token, snippetReveal.isSelected()));
        snippetArea.setCaretPosition(0);

        authToggle.setSelected(config.authRequired());
        authWarning.setText(config.authRequired()
                ? " "
                : "Warning: anyone who can reach " + config.host() + ":" + config.port()
                        + " can call tools without a token. Trusted network only.");
        authWarning.setForeground(config.authRequired() ? Color.GRAY : new Color(0xB04A00));

        tlsToggle.setSelected(config.tlsEnabled());
        tlsToggle.setText(config.tlsEnabled() ? "TLS ON  (HTTPS)" : "Enable TLS (HTTPS)");
        if (config.tlsEnabled() && "127.0.0.1".equals(config.host())) {
            tlsWarning.setText("TLS on 127.0.0.1 adds no confidentiality (loopback is private). "
                    + "Enable for a LAN bind only.");
            tlsWarning.setForeground(new Color(0xB04A00));
        } else if (config.tlsEnabled()) {
            tlsWarning.setText("Clients must accept this self-signed cert. "
                    + "Copy the fingerprint below for pinning.");
            tlsWarning.setForeground(Color.GRAY);
        } else {
            tlsWarning.setText(" ");
        }
        refreshTlsFields();
    }

    private void testAuth() {
        Config c = currentConfig;
        if (c == null) return;
        String probeHost = "0.0.0.0".equals(c.host()) ? "127.0.0.1" : c.host();
        String url = c.scheme() + "://" + probeHost + ":" + c.port() + "/mcp";
        testResult.setForeground(Color.GRAY);
        testResult.setText("POST " + url + " (tools/list) ...");

        new SwingWorker<String, Void>() {
            long t0 = System.currentTimeMillis();
            int status = -1;

            @Override protected String doInBackground() {
                try {
                    var cb = java.net.http.HttpClient.newBuilder()
                            .connectTimeout(java.time.Duration.ofSeconds(3));
                    if (c.tlsEnabled()) cb.sslContext(trustAllSslContext());
                    var client = cb.build();
                    var builder = java.net.http.HttpRequest.newBuilder()
                            .uri(java.net.URI.create(url))
                            .timeout(java.time.Duration.ofSeconds(5))
                            .header("Content-Type", "application/json")
                            .header("Accept", "application/json, text/event-stream")
                            .POST(java.net.http.HttpRequest.BodyPublishers.ofString(
                                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}"));
                    if (c.authRequired()) builder.header("Authorization", "Bearer " + token);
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

    private void testHealthz() {
        Config c = currentConfig;
        if (c == null) return;
        String probeHost = "0.0.0.0".equals(c.host()) ? "127.0.0.1" : c.host();
        String url = c.scheme() + "://" + probeHost + ":" + c.port() + "/healthz";
        testResult.setForeground(Color.GRAY);
        testResult.setText("testing " + url + " ...");

        new SwingWorker<String, Void>() {
            long t0 = System.currentTimeMillis();
            boolean ok = false;

            @Override protected String doInBackground() {
                try {
                    var cb = java.net.http.HttpClient.newBuilder()
                            .connectTimeout(java.time.Duration.ofSeconds(3));
                    if (c.tlsEnabled()) cb.sslContext(trustAllSslContext());
                    var client = cb.build();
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

    // --- helpers ------------------------------------------------------------

    private static String hostToOption(String host) {
        if ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host)) return LOCAL;
        if ("0.0.0.0".equals(host)) return ANYONE;
        return CUSTOM;
    }

    private static String mask(String token) {
        if (token == null || token.length() < 8) return TOKEN_MASK_SHORT;
        return token.substring(0, 4) + TOKEN_MASK_MIDDLE + token.substring(token.length() - 4);
    }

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
        sb.append("      }\n    }\n  }\n}\n");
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

    /** Trust-all SSLContext used ONLY for the in-tab self-test buttons --
     *  the test hits the extension's own self-signed server from the same
     *  JVM, so cert validation would just loop back on us. Never exposed to
     *  tools or the extension's own server socket. */
    private static javax.net.ssl.SSLContext trustAllSslContext() throws Exception {
        javax.net.ssl.TrustManager[] trustAll = new javax.net.ssl.TrustManager[]{
                new javax.net.ssl.X509TrustManager() {
                    @Override public void checkClientTrusted(X509Certificate[] chain, String auth) {}
                    @Override public void checkServerTrusted(X509Certificate[] chain, String auth) {}
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }
        };
        javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, new java.security.SecureRandom());
        return ctx;
    }
}
