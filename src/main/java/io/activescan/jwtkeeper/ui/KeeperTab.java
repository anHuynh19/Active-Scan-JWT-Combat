package io.activescan.jwtkeeper.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import com.google.gson.GsonBuilder;
import io.activescan.jwtkeeper.burp.BurpFlows;
import io.activescan.jwtkeeper.burp.ConfigStore;
import io.activescan.jwtkeeper.burp.KeeperHttpHandler;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.Jwt;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.TokenLocation;
import io.activescan.jwtkeeper.core.TokenManager;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.DefaultCellEditor;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The "JWT Keeper" suite tab. */
public final class KeeperTab {

    private static final String[] TOOL_NAMES = {"SCANNER", "INTRUDER", "REPEATER", "SEQUENCER", "PROXY", "TARGET", "EXTENSIONS"};
    private static final int LOG_LIMIT = 300_000;

    private final MontoyaApi api;
    private final ConfigStore store;
    private final TokenManager tokens;
    private final KeeperHttpHandler handler;

    private final JPanel root = new JPanel(new BorderLayout());
    private final JCheckBox enabled = new JCheckBox("Enabled");
    private final JLabel status = new JLabel();
    private final JTextArea info = mono(16, 90, false);
    private final JTextField manualAccess = new JTextField(60);
    private final JTextField manualRefresh = new JTextField(60);
    private final JTextArea logArea = mono(20, 90, false);

    private final FlowPanel refreshPanel;
    private final FlowPanel loginPanel;

    private final DefaultTableModel locModel = new DefaultTableModel(
            new Object[]{"Enabled", "Type", "Name", "Prefix (e.g. 'Bearer ')"}, 0) {
        @Override
        public Class<?> getColumnClass(int c) {
            return c == 0 ? Boolean.class : c == 1 ? TokenLocation.Type.class : String.class;
        }
    };
    private final JTable locTable = new JTable(locModel);
    private final JComboBox<Config.ReplaceMode> replaceMode = new JComboBox<>(Config.ReplaceMode.values());
    private final JCheckBox addIfMissing = new JCheckBox("Add the token to requests that don't have one");
    private final JLabel scopeStatusLabel = new JLabel();
    private final JButton addHostToScopeButton = new JButton("Add host to Burp Target Scope");
    private final Map<String, JCheckBox> toolBoxes = new LinkedHashMap<>();

    private final JSpinner skew = spinner(60, 0, 3600);
    private final JSpinner fallbackTtl = spinner(300, 10, 86_400);
    private final JCheckBox retry = new JCheckBox("Retry a request once with a renewed token when the session looks expired");
    private final JTextField statuses = new JTextField(20);
    private final JTextField regex = new JTextField(40);
    private final JSpinner minInterval = spinner(15, 0, 600);
    private final JSpinner maxFailures = spinner(5, 1, 100);

    private final Timer timer;
    private final Registration scopeRegistration;

    public KeeperTab(MontoyaApi api, ConfigStore store, TokenManager tokens, BurpFlows flows,
                     KeeperHttpHandler handler, KeeperLog log) {
        this.api = api;
        this.store = store;
        this.tokens = tokens;
        this.handler = handler;

        java.util.function.BiConsumer<String, String> useTokens = (a, r) -> {
            tokens.seed(a, r, 0);
            tokens.resetCircuit();
        };
        refreshPanel = new FlowPanel("The request that exchanges your refresh token for a new access token. "
                + "Tip: right-click it in Proxy history &gt; <b>JWT Session Keeper &gt; Use as REFRESH request</b>.",
                f -> flows.run(f, tokens.refreshToken(), tokens.accessToken()), useTokens);
        loginPanel = new FlowPanel("Fallback used when the refresh request fails (e.g. refresh token expired): "
                + "a single request that logs in with credentials. Tip: right-click your login request &gt; "
                + "<b>JWT Session Keeper &gt; Use as LOGIN request</b>.",
                f -> flows.run(f, tokens.refreshToken(), tokens.accessToken()), useTokens);

        root.add(buildHeader(), BorderLayout.NORTH);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Status", buildStatus());
        tabs.addTab("Refresh request", refreshPanel);
        tabs.addTab("Login request", loginPanel);
        tabs.addTab("Token placement", buildPlacement());
        tabs.addTab("Expiry & retry", buildExpiry());
        tabs.addTab("Log", buildLog());
        root.add(tabs, BorderLayout.CENTER);

        log.addSink(this::appendLog);
        store.addListener(() -> SwingUtilities.invokeLater(this::loadFromConfig));
        tokens.addListener(() -> SwingUtilities.invokeLater(this::refreshStatus));
        scopeRegistration = api.scope().registerScopeChangeHandler(change -> {
            handler.resetOutOfScopeHints();
            SwingUtilities.invokeLater(this::refreshStatus);
        });
        loadFromConfig();
        api.userInterface().applyThemeToComponent(root);

        timer = new Timer(1000, e -> refreshStatus());
        timer.start();
    }

    public JComponent component() {
        return root;
    }

    public void dispose() {
        timer.stop();
        if (scopeRegistration != null) scopeRegistration.deregister();
    }

    // ------------------------------------------------------------------ layout

    private JPanel buildHeader() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 6));
        p.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Color.GRAY));
        enabled.setFont(enabled.getFont().deriveFont(Font.BOLD));
        enabled.addActionListener(e -> saveFromUi()); // saves all pending edits too, so nothing is lost on reload
        p.add(enabled);
        status.setFont(status.getFont().deriveFont(Font.BOLD));
        p.add(status);
        p.add(Box.createHorizontalStrut(20));
        p.add(button("Save settings", "Apply and store all settings in the project", this::saveFromUi));
        p.add(asyncButton("Refresh now", "Run the refresh request now (login if it fails)", tokens::forceRenewNow));
        p.add(asyncButton("Re-login now", "Run the login request now", tokens::forceLoginNow));
        p.add(button("Resume", "Reset the failure counter / circuit breaker", tokens::resetCircuit));
        return p;
    }

    private JPanel buildStatus() {
        JPanel p = new JPanel(new BorderLayout(8, 8));
        p.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        JScrollPane sp = new JScrollPane(info);
        sp.setBorder(BorderFactory.createTitledBorder("Current session"));
        p.add(sp, BorderLayout.CENTER);

        JPanel manual = new JPanel(new GridBagLayout());
        manual.setBorder(BorderFactory.createTitledBorder("Set tokens manually (optional)"));
        GridBagConstraints g = gbc();
        row(manual, g, 0, "Access token:", manualAccess, button("Set", null, () -> {
            tokens.seed(manualAccess.getText(), null, 0);
            manualAccess.setText("");
        }));
        row(manual, g, 1, "Refresh token:", manualRefresh, button("Set", null, () -> {
            tokens.seed(null, manualRefresh.getText(), 0);
            manualRefresh.setText("");
        }));
        g.gridy = 2;
        g.gridx = 1;
        manual.add(button("Clear all tokens", null, tokens::clear), g);
        p.add(manual, BorderLayout.SOUTH);
        return p;
    }

    private JPanel buildPlacement() {
        JPanel p = new JPanel(new BorderLayout(8, 8));
        p.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        p.add(new JLabel("<html>Where the access token is placed in outgoing requests. Add as many as you need "
                + "(header, cookie, URL or body parameter) - each one is updated if present. "
                + "Tip: right-click an authenticated API request &gt; <b>JWT Session Keeper &gt; Detect token placement</b>.</html>"),
                BorderLayout.NORTH);

        locTable.setRowHeight(locTable.getRowHeight() + 4);
        locTable.getColumnModel().getColumn(0).setMaxWidth(70);
        locTable.getColumnModel().getColumn(1).setCellEditor(new DefaultCellEditor(new JComboBox<>(TokenLocation.Type.values())));
        JScrollPane sp = new JScrollPane(locTable);
        sp.setPreferredSize(new java.awt.Dimension(600, 150));

        JPanel tableButtons = new JPanel(new FlowLayout(FlowLayout.LEFT));
        tableButtons.add(button("Add Header", null, () -> locModel.addRow(new Object[]{true, TokenLocation.Type.HEADER, "", ""})));
        tableButtons.add(button("Add 'Authorization: Bearer'", null,
                () -> locModel.addRow(new Object[]{true, TokenLocation.Type.HEADER, "Authorization", "Bearer "})));
        tableButtons.add(button("Add Cookie", null, () -> locModel.addRow(new Object[]{true, TokenLocation.Type.COOKIE, "", ""})));
        tableButtons.add(button("Remove selected", null, () -> {
            stopEditing();
            int[] rows = locTable.getSelectedRows();
            for (int i = rows.length - 1; i >= 0; i--) locModel.removeRow(rows[i]);
        }));

        JPanel top = new JPanel(new BorderLayout());
        top.add(sp, BorderLayout.CENTER);
        top.add(tableButtons, BorderLayout.SOUTH);

        JPanel opts = new JPanel(new GridBagLayout());
        opts.setBorder(BorderFactory.createTitledBorder("Behaviour"));
        GridBagConstraints g = gbc();
        row(opts, g, 0, "Replace mode:", replaceMode, null);
        g.gridy = 1; g.gridx = 1; g.gridwidth = 2;
        opts.add(new JLabel("<html><i>Smart: only replaces tokens it issued, or stale tokens of the same session (same iss/sub/alg/kid). "
                + "Tokens a scanner tampered with (alg=none, stripped signature, changed claims) are left alone, so JWT attacks still work. "
                + "Use 'Always' for opaque (non-JWT) tokens.</i></html>"), g);
        g.gridwidth = 1;
        g.gridy = 2; g.gridx = 1; opts.add(addIfMissing, g);
        addHostToScopeButton.setToolTipText("Calls Burp's Target > Scope include rule for the configured refresh/login host");
        addHostToScopeButton.addActionListener(e -> addConfiguredHostToScope());
        JPanel scopePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        scopePanel.add(scopeStatusLabel);
        scopePanel.add(addHostToScopeButton);
        row(opts, g, 3, "Target scope:", scopePanel, null);

        JPanel toolsPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        for (String t : TOOL_NAMES) {
            JCheckBox b = new JCheckBox(t.charAt(0) + t.substring(1).toLowerCase());
            toolBoxes.put(t, b);
            toolsPanel.add(b);
        }
        row(opts, g, 4, "Apply to tools:", toolsPanel, null);

        JPanel center = new JPanel();
        center.setLayout(new BoxLayout(center, BoxLayout.Y_AXIS));
        center.add(top);
        center.add(opts);
        p.add(center, BorderLayout.CENTER);
        return p;
    }

    private JPanel buildExpiry() {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        GridBagConstraints g = gbc();
        row(p, g, 0, "Refresh this many seconds before 'exp':", skew, null);
        row(p, g, 1, "Lifetime of tokens without 'exp' (s):", fallbackTtl, null);
        g.gridy = 2; g.gridx = 0; g.gridwidth = 3;
        p.add(retry, g);
        g.gridwidth = 1;
        row(p, g, 3, "Session-expired status codes:", statuses, new JLabel("comma separated, e.g. 401, 403"));
        row(p, g, 4, "...or response matches regex:", regex, new JLabel("e.g. (?i)token (is )?expired|invalid_token"));
        row(p, g, 5, "Ignore rejections of tokens younger than (s):", minInterval,
                new JLabel("a brand-new token that is rejected = access denied, not expiry (prevents refresh loops)"));
        row(p, g, 6, "Pause after N failed renewals in a row:", maxFailures, new JLabel("protects the account from lockout"));
        g.gridy = 7; g.weighty = 1;
        p.add(new JPanel(), g);
        return p;
    }

    private JPanel buildLog() {
        JPanel p = new JPanel(new BorderLayout());
        p.add(new JScrollPane(logArea), BorderLayout.CENTER);
        JPanel b = new JPanel(new FlowLayout(FlowLayout.LEFT));
        b.add(button("Clear log", null, () -> logArea.setText("")));
        p.add(b, BorderLayout.SOUTH);
        return p;
    }

    // ------------------------------------------------------------------ config <-> UI

    private void loadFromConfig() {
        Config c = store.get();
        enabled.setSelected(c.enabled);
        refreshPanel.load(c.refreshFlow);
        loginPanel.load(c.loginFlow);

        stopEditing();
        locModel.setRowCount(0);
        for (TokenLocation l : c.locations) {
            locModel.addRow(new Object[]{l.enabled, l.type, l.name, l.prefix});
        }
        replaceMode.setSelectedItem(c.replaceMode);
        addIfMissing.setSelected(c.addIfMissing);
        toolBoxes.forEach((name, box) -> box.setSelected(c.tools.contains(name)));

        skew.setValue(c.refreshSkewSeconds);
        fallbackTtl.setValue(c.fallbackTtlSeconds);
        retry.setSelected(c.retryOnInvalid);
        statuses.setText(c.invalidStatusCodes);
        regex.setText(c.invalidResponseRegex);
        minInterval.setValue(c.minRefreshIntervalSeconds);
        maxFailures.setValue(c.maxConsecutiveFailures);
        refreshStatus();
    }

    private void saveFromUi() {
        stopEditing();
        Config c = store.get().copy();
        c.enabled = enabled.isSelected();
        refreshPanel.save(c.refreshFlow);
        loginPanel.save(c.loginFlow);

        List<TokenLocation> locs = new ArrayList<>();
        for (int i = 0; i < locModel.getRowCount(); i++) {
            TokenLocation l = new TokenLocation();
            l.enabled = Boolean.TRUE.equals(locModel.getValueAt(i, 0));
            Object type = locModel.getValueAt(i, 1);
            l.type = type instanceof TokenLocation.Type t ? t : TokenLocation.Type.HEADER;
            l.name = str(locModel.getValueAt(i, 2)).trim();
            l.prefix = str(locModel.getValueAt(i, 3));
            if (!l.name.isEmpty()) locs.add(l);
        }
        c.locations = locs;
        c.replaceMode = (Config.ReplaceMode) replaceMode.getSelectedItem();
        c.addIfMissing = addIfMissing.isSelected();
        Set<String> tools = new LinkedHashSet<>();
        toolBoxes.forEach((name, box) -> { if (box.isSelected()) tools.add(name); });
        c.tools = tools;

        c.refreshSkewSeconds = (Integer) skew.getValue();
        c.fallbackTtlSeconds = (Integer) fallbackTtl.getValue();
        c.retryOnInvalid = retry.isSelected();
        c.invalidStatusCodes = statuses.getText().trim();
        c.invalidResponseRegex = regex.getText().trim();
        c.minRefreshIntervalSeconds = (Integer) minInterval.getValue();
        c.maxConsecutiveFailures = (Integer) maxFailures.getValue();

        if (!c.invalidResponseRegex.isEmpty() && c.invalidPattern() == null) {
            enabled.setSelected(store.get().enabled);
            javax.swing.JOptionPane.showMessageDialog(root, "The session-expired regex is invalid.", "JWT Session Keeper",
                    javax.swing.JOptionPane.WARNING_MESSAGE);
            return;
        }
        store.update(c);
        tokens.resetCircuit();
        appendLog("Settings saved.");
    }

    // ------------------------------------------------------------------ status

    private void refreshStatus() {
        Config c = store.get();
        TokenManager.Snapshot s = tokens.snapshot();
        long now = System.currentTimeMillis() / 1000;

        String text;
        Color color;
        if (!c.enabled) {
            text = "Disabled";
            color = Color.GRAY;
        } else if (s.circuitOpen()) {
            text = "PAUSED after " + s.consecutiveFailures() + " failures - fix settings, then 'Refresh now'";
            color = new Color(220, 70, 70);
        } else if (s.accessToken() == null) {
            text = "Active - no token yet (fetched on first request)";
            color = new Color(210, 140, 20);
        } else if (s.expiresAtEpochSec() != null) {
            long left = s.expiresAtEpochSec() - now;
            text = left > 0 ? "Active - token expires in " + duration(left) : "Active - token expired " + duration(-left) + " ago (renews on next request)";
            color = left > c.refreshSkewSeconds ? new Color(40, 175, 90) : new Color(210, 140, 20);
        } else {
            text = "Active";
            color = new Color(40, 175, 90);
        }
        if (!c.refreshFlow.isUsable() && !c.loginFlow.isUsable() && c.enabled) {
            text += "  |  no refresh/login request configured";
            color = new Color(210, 140, 20);
        }
        status.setText(text);
        status.setForeground(color);

        StringBuilder sb = new StringBuilder();
        sb.append("Access token : ").append(s.accessToken() == null ? "-" : s.accessToken()).append('\n');
        sb.append("Refresh token: ").append(s.refreshToken() == null ? "-" : s.refreshToken()).append('\n');
        if (s.expiresAtEpochSec() != null) {
            sb.append("Expires at   : ").append(java.time.Instant.ofEpochSecond(s.expiresAtEpochSec())).append('\n');
        }
        sb.append("Scope        : Burp Suite Target Scope (Target > Scope)");
        String origin = configuredOrigin(c);
        if (origin != null) {
            boolean inScope = isOriginInScope(origin);
            sb.append("  |  ").append(origin).append(inScope ? " is IN scope" : " is NOT in scope");
            scopeStatusLabel.setText(inScope
                    ? "Uses Burp Target > Scope (" + origin + " is in scope)"
                    : "Uses Burp Target > Scope (" + origin + " is not in scope)");
            addHostToScopeButton.setText("Add " + origin + " to Target Scope");
            addHostToScopeButton.setVisible(!inScope);
        } else {
            scopeStatusLabel.setText("Uses Burp Suite Target > Scope (always enforced)");
            addHostToScopeButton.setVisible(false);
        }
        sb.append('\n');
        sb.append("Refreshes: ").append(s.refreshCount()).append("   Logins: ").append(s.loginCount())
                .append("   Requests updated: ").append(handler.injectedCount())
                .append("   Expired-session retries: ").append(handler.retriedCount())
                .append("   Skipped (out of scope): ").append(handler.skippedOutOfScopeCount()).append('\n');
        if (s.lastError() != null) sb.append("Last error   : ").append(s.lastError()).append('\n');
        Jwt j = Jwt.parse(s.accessToken());
        if (j != null) {
            var gson = new GsonBuilder().setPrettyPrinting().create();
            sb.append("\nHeader:\n").append(gson.toJson(j.header())).append("\n\nClaims:\n").append(gson.toJson(j.payload()));
        }
        String newText = sb.toString();
        if (!newText.equals(info.getText())) {
            info.setText(newText);
            info.setCaretPosition(0);
        }
    }

    private void appendLog(String line) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(line + "\n");
            int len = logArea.getDocument().getLength();
            if (len > LOG_LIMIT) logArea.replaceRange("", 0, len - LOG_LIMIT / 2);
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    // ------------------------------------------------------------------ helpers

    private void addConfiguredHostToScope() {
        String origin = configuredOrigin(store.get());
        if (origin == null) return;
        try {
            api.scope().includeInScope(origin);
            handler.resetOutOfScopeHints();
            appendLog("Added " + origin + " to Burp Target > Scope.");
            refreshStatus();
        } catch (RuntimeException ex) {
            appendLog("Could not add " + origin + " to Burp Target > Scope: " + ex.getMessage());
        }
    }

    private boolean isOriginInScope(String origin) {
        try {
            return api.scope().isInScope(origin);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static String configuredOrigin(Config c) {
        Config.Flow f = (c.refreshFlow != null && c.refreshFlow.host != null && !c.refreshFlow.host.isBlank())
                ? c.refreshFlow
                : (c.loginFlow != null && c.loginFlow.host != null && !c.loginFlow.host.isBlank() ? c.loginFlow : null);
        if (f == null) return null;
        String scheme = f.https ? "https" : "http";
        boolean defaultPort = (f.https && f.port == 443) || (!f.https && f.port == 80) || f.port <= 0;
        return scheme + "://" + f.host.trim() + (defaultPort ? "" : ":" + f.port) + "/";
    }

    private JButton asyncButton(String label, String tip, Runnable action) {
        JButton b = new JButton(label);
        if (tip != null) b.setToolTipText(tip);
        b.addActionListener(e -> {
            b.setEnabled(false);
            new SwingWorker<Void, Void>() {
                @Override
                protected Void doInBackground() {
                    action.run();
                    return null;
                }

                @Override
                protected void done() {
                    b.setEnabled(true);
                }
            }.execute();
        });
        return b;
    }

    private void stopEditing() {
        if (locTable.isEditing() && locTable.getCellEditor() != null) locTable.getCellEditor().stopCellEditing();
    }

    private static String duration(long s) {
        if (s >= 3600) return (s / 3600) + "h " + (s % 3600) / 60 + "m";
        if (s >= 60) return (s / 60) + "m " + (s % 60) + "s";
        return s + "s";
    }

    private static String str(Object o) {
        return o == null ? "" : o.toString();
    }

    private static JTextArea mono(int rows, int cols, boolean editable) {
        JTextArea a = new JTextArea(rows, cols);
        a.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        a.setEditable(editable);
        a.setLineWrap(true);
        return a;
    }

    private static JSpinner spinner(int value, int min, int max) {
        return new JSpinner(new SpinnerNumberModel(value, min, max, 1));
    }

    private static JButton button(String label, String tip, Runnable action) {
        JButton b = new JButton(label);
        if (tip != null) b.setToolTipText(tip);
        b.addActionListener(e -> action.run());
        return b;
    }

    private static GridBagConstraints gbc() {
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(4, 6, 4, 6);
        g.anchor = GridBagConstraints.WEST;
        return g;
    }

    private static void row(JPanel p, GridBagConstraints g, int y, String label, JComponent field, JComponent extra) {
        g.gridy = y;
        g.gridwidth = 1;
        g.weighty = 0;
        g.gridx = 0;
        g.fill = GridBagConstraints.NONE;
        g.weightx = 0;
        p.add(new JLabel(label), g);
        g.gridx = 1;
        g.fill = field instanceof JTextField ? GridBagConstraints.HORIZONTAL : GridBagConstraints.NONE;
        g.weightx = field instanceof JTextField ? 1 : 0;
        p.add(field, g);
        if (extra != null) {
            g.gridx = 2;
            g.fill = GridBagConstraints.NONE;
            g.weightx = 0;
            p.add(extra, g);
        }
    }
}
