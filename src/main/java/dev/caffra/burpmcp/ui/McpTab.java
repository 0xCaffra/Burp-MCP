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
 * config, and a bind-host switcher (127.0.0.1 ↔ 0.0.0.0 ↔ custom).
 */
public final class McpTab {

    private static final String LOCAL  = "127.0.0.1 — localhost only (recommended)";
    private static final String ANYONE = "0.0.0.0 — all interfaces (exposes port to the network)";
    private static final String CUSTOM = "custom…";

    private final JPanel root;
    private final String token;
    private final Consumer<String> rebindCallback;

    // Fields we refresh on rebind.
    private final JTextField endpointField = new JTextField();
    private final JTextField bindField = new JTextField();
    private final JTextArea snippetArea = new JTextArea();
    private final JLabel bindWarning = new JLabel(" ");
    private final JComboBox<String> hostCombo = new JComboBox<>(new String[]{LOCAL, ANYONE, CUSTOM});
    private final JTextField customHostField = new JTextField();

    public McpTab(Config config, String token, ToolRegistry registry, Path tokenFile,
                  Path logFile, Consumer<String> rebindCallback) {
        this.token = token;
        this.rebindCallback = rebindCallback;
        this.root = new JPanel();
        root.setLayout(new BoxLayout(root, BoxLayout.Y_AXIS));
        root.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        root.add(title("Burp-MCP"));
        root.add(subtle("A local MCP server for Burp Suite, inspired by ARTEX Kali-MCP."));
        root.add(gap(12));

        endpointField.setEditable(false); endpointField.setFont(mono(13));
        bindField.setEditable(false); bindField.setFont(mono(13));

        root.add(labeledRow("Endpoint", endpointField));
        root.add(labeledRow("Bind",     bindField));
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
                    + "The bearer token is the only barrier — rotate it if you suspect leakage."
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
        root.add(gap(4));
        root.add(leftAlign(apply));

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

        // Trigger the combo listener once to render the warning if 0.0.0.0
        // is the already-persisted selection.
        hostCombo.getActionListeners()[0].actionPerformed(null);
        applyConfigToFields(config);
    }

    public JComponent component() { return root; }

    /** Called by the extension after a successful rebind so the UI can
     *  refresh the displayed endpoint, bind and client-config snippet. */
    public void onRebind(Config newConfig) {
        SwingUtilities.invokeLater(() -> applyConfigToFields(newConfig));
    }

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
                    "Binding to 0.0.0.0 exposes the MCP endpoint on every network interface.\n"
                            + "The bearer token is the ONLY barrier between the network and Burp.\n\n"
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
        endpointField.setText(config.endpoint());
        bindField.setText(config.host() + ":" + config.port());
        snippetArea.setText(clientConfig(config, token));
        snippetArea.setCaretPosition(0);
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

    private static String clientConfig(Config c, String token) {
        return "{\n  \"mcpServers\": {\n    \"burp\": {\n" +
                "      \"transport\": {\n" +
                "        \"type\": \"http\",\n" +
                "        \"url\": \"" + c.endpoint() + "\",\n" +
                "        \"headers\": {\n" +
                "          \"Authorization\": \"Bearer " + token + "\"\n" +
                "        }\n" +
                "      }\n" +
                "    }\n" +
                "  }\n" +
                "}\n";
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
