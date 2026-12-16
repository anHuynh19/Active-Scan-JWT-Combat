package io.activescan.jwtkeeper.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import io.activescan.jwtkeeper.burp.BurpFlows;
import io.activescan.jwtkeeper.burp.ConfigStore;
import io.activescan.jwtkeeper.burp.KeeperHttpHandler;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.Jwt;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.RequestQueue;
import io.activescan.jwtkeeper.core.TokenLocation;
import io.activescan.jwtkeeper.core.TokenManager;

import javax.swing.BorderFactory;
import javax.swing.DefaultCellEditor;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSeparator;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** The "JWT Keeper" suite tab. */
public final class KeeperTab {

    private static final String[] TOOL_NAMES = {"SCANNER", "INTRUDER", "REPEATER", "SEQUENCER", "PROXY", "TARGET", "EXTENSIONS"};
    private static final int LOG_LIMIT = 300_000;
    private static final Gson PRETTY_GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final DateTimeFormatter UTC_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    private final MontoyaApi api;
    private final ConfigStore store;
    private final TokenManager tokens;
    private final KeeperHttpHandler handler;
    private final RequestQueue queue;
    private final Font monoFont;

    private final JPanel root = new JPanel(new BorderLayout());
    private final JCheckBox enabled = new JCheckBox("Enabled");
    private final JLabel status = new JLabel();
    private JButton saveButton;
    private JButton resumeButton;

    // Status tab widgets
    private final JLabel expiryValue = new JLabel("-");
    private final JLabel countersValue = new JLabel("-");
    private final JLabel statusScopeLabel = new JLabel();
    private final JButton statusAddScopeButton = new JButton("Add host to Target Scope");
    private final JLabel statusQueueLabel = new JLabel("-");
    private final JLabel errorLabelTitle = new JLabel("Last error:");
    private final JLabel errorValue = new JLabel();
    private final JTextField accessField;
    private final JTextField refreshField;
    private final JTextArea headerJsonArea;
    private final JTextArea payloadJsonArea;
    private final JTextField manualAccess = new JTextField();
    private final JTextField manualRefresh = new JTextField();
    private static final String UNSET = "\0";
    private String lastRenderedAccess = UNSET;
    private String lastRenderedRefresh = UNSET;

    // Flow tabs
    private final FlowPanel refreshPanel;
    private final FlowPanel loginPanel;

    // Token placement tab
    private final DefaultTableModel locModel = new DefaultTableModel(
            new Object[]{"Enabled", "Type", "Name", "Prefix (e.g. 'Bearer ')"}, 0) {
        @Override
        public Class<?> getColumnClass(int c) {
            return c == 0 ? Boolean.class : c == 1 ? TokenLocation.Type.class : String.class;
        }
    };
    private final JTable locTable = new JTable(locModel);
    private final JComboBox<Config.ReplaceMode> replaceMode = new JComboBox<>(Config.ReplaceMode.values());
    private final JCheckBox addIfMissing = new JCheckBox("Add the token to requests that don't already contain one");
    private final JLabel placementScopeLabel = new JLabel();
    private final JButton placementAddScopeButton = new JButton("Add host to Target Scope");
    private final Map<String, JCheckBox> toolBoxes = new LinkedHashMap<>();

    // Expiry & retry tab
    private final JSpinner skew = UiKit.intSpinner(60, 0, 3600, 90);
    private final JSpinner fallbackTtl = UiKit.intSpinner(300, 10, 86_400, 90);
    private final JCheckBox retry = new JCheckBox("Retry a request once with a renewed token when the session looks expired");
    private final JCheckBox retryMissingToken = new JCheckBox("Also add the current token and retry when a 401/expired request had no token at all");
    private final JTextField statuses = new JTextField();
    private final JTextField regex = new JTextField();
    private final JSpinner minInterval = UiKit.intSpinner(15, 0, 600, 90);
    private final JSpinner maxFailures = UiKit.intSpinner(5, 1, 100, 90);

    // Request queue tab
    private final JCheckBox queueEnabled = new JCheckBox("Enable request queue (throttle requests instead of sending all at once)");
    private final JSpinner queueMaxConcurrent = UiKit.intSpinner(1, 1, 50, 90);
    private final JSpinner queueDelayMs = new JSpinner(new javax.swing.SpinnerNumberModel(200, 0, 60_000, 50));
    private final JSpinner queueLeaseTimeout = UiKit.intSpinner(60, 5, 600, 90);
    private final JLabel queueLiveState = new JLabel("-");
    private final JLabel queueLiveInFlight = new JLabel("0 / 1");
    private final JLabel queueLiveWaiting = new JLabel("0");
    private final JLabel queueLiveDispatched = new JLabel("0");
    private final JLabel queueLiveExpired = new JLabel("0");
    private JButton flushQueueButton;

    // Log tab
    private final JTextArea logArea;
    private final JCheckBox autoScrollLog = new JCheckBox("Auto-scroll", true);

    private final Timer timer;
    private final Registration scopeRegistration;

    public KeeperTab(MontoyaApi api, ConfigStore store, TokenManager tokens, BurpFlows flows,
                     KeeperHttpHandler handler, RequestQueue queue, KeeperLog log) {
        this.api = api;
        this.store = store;
        this.tokens = tokens;
        this.handler = handler;
        this.queue = queue;
        this.monoFont = UiKit.editorFont(api);
        Dimension dq = queueDelayMs.getPreferredSize();
        queueDelayMs.setPreferredSize(new Dimension(Math.max(dq.width, 90), dq.height));

        this.accessField = UiKit.readOnlyField(monoFont);
        this.refreshField = UiKit.readOnlyField(monoFont);
        this.headerJsonArea = UiKit.monoArea(monoFont, false, false);
        this.payloadJsonArea = UiKit.monoArea(monoFont, false, false);
        this.logArea = UiKit.monoArea(monoFont, false, true);

        java.util.function.BiConsumer<String, String> useTokens = (a, r) -> {
            tokens.seed(a, r, 0);
            tokens.resetCircuit();
        };
        refreshPanel = new FlowPanel(api,
                "Exchanges your refresh token for a new access token. "
                        + "Tip: right-click the refresh call in Proxy history -> Extensions -> JWT Session Keeper -> Use as REFRESH request.",
                f -> flows.run(f, tokens.refreshToken(), tokens.accessToken()), useTokens);
        loginPanel = new FlowPanel(api,
                "Fallback used if the refresh request fails (for example, when the refresh token expires): a single login request. "
                        + "Tip: right-click your login call in Proxy history -> Extensions -> JWT Session Keeper -> Use as LOGIN request.",
                f -> flows.run(f, tokens.refreshToken(), tokens.accessToken()), useTokens);

        root.add(buildHeader(), BorderLayout.NORTH);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Status", buildStatus());
        tabs.addTab("Refresh request", refreshPanel);
        tabs.addTab("Login request", loginPanel);
        tabs.addTab("Token placement", buildPlacement());
        tabs.addTab("Expiry & retry", buildExpiry());
        tabs.addTab("Request queue", buildQueue());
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

    // ------------------------------------------------------------------ header

    private JPanel buildHeader() {
        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, UiKit.dividerColor()),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));

        // Left: Enabled checkbox + divider
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        left.setOpaque(false);
        enabled.setFont(enabled.getFont().deriveFont(Font.BOLD));
        enabled.addActionListener(e -> saveFromUi(false));
        left.add(enabled);
        JSeparator sep = new JSeparator(SwingConstants.VERTICAL);
        sep.setPreferredSize(new Dimension(2, 20));
        left.add(sep);
        header.add(left, BorderLayout.WEST);

        // Center: Live status text (stretches/truncates cleanly without pushing buttons)
        status.setFont(status.getFont().deriveFont(Font.BOLD));
        header.add(status, BorderLayout.CENTER);

        // Right: Action buttons pinned cleanly on the right
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        right.setOpaque(false);
        saveButton = UiKit.button("Save settings", "Apply and store all settings in the Burp project", () -> saveFromUi(true));
        saveButton.setFont(saveButton.getFont().deriveFont(Font.BOLD));
        right.add(saveButton);
        right.add(asyncButton("Refresh now", "Run the refresh request now (falls back to login if it fails)", tokens::forceRenewNow));
        right.add(asyncButton("Re-login now", "Run the login request now", tokens::forceLoginNow));
        resumeButton = UiKit.button("Resume", "Reset failure counter and resume auto-renewal", tokens::resetCircuit);
        right.add(resumeButton);
        header.add(right, BorderLayout.EAST);

        return header;
    }

    // ------------------------------------------------------------------ Status tab

    private JPanel buildStatus() {
        JPanel page = new JPanel(new BorderLayout(0, 10));
        page.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        // Top: Session overview card
        JPanel overview = new JPanel(new GridBagLayout());
        overview.setBorder(UiKit.sectionBorder("Session Overview"));

        UiKit.addFormRow(overview, 0, "Expiry:", expiryValue, true, null);
        UiKit.addFormRow(overview, 1, "Activity:", countersValue, true, null);

        statusAddScopeButton.setToolTipText("Adds the configured refresh/login host to Burp Suite's Target > Scope");
        statusAddScopeButton.addActionListener(e -> addConfiguredHostToScope());
        JPanel scopeRow = UiKit.hRow(8, statusScopeLabel, statusAddScopeButton);
        UiKit.addFormRow(overview, 2, "Target scope:", scopeRow, true, null);
        UiKit.addFormRow(overview, 3, "Request queue:", statusQueueLabel, true, null);

        errorValue.setForeground(UiKit.RED);
        GridBagConstraints eg = UiKit.gbc();
        eg.gridy = 4;
        eg.gridx = 0;
        overview.add(errorLabelTitle, eg);
        eg.gridx = 1;
        eg.gridwidth = 2;
        eg.weightx = 1.0;
        eg.fill = GridBagConstraints.HORIZONTAL;
        overview.add(errorValue, eg);

        UiKit.addFormRow(overview, 5, "Access token:", accessField, true, UiKit.copyButton(() -> tokens.accessToken()));
        UiKit.addFormRow(overview, 6, "Refresh token:", refreshField, true, UiKit.copyButton(() -> tokens.refreshToken()));

        page.add(overview, BorderLayout.NORTH);

        // Center: Decoded JWT header & claims split pane
        JScrollPane headerScroll = new JScrollPane(headerJsonArea);
        headerScroll.setBorder(UiKit.sectionBorder("Decoded JWT Header"));
        JScrollPane payloadScroll = new JScrollPane(payloadJsonArea);
        payloadScroll.setBorder(UiKit.sectionBorder("Decoded JWT Claims (Payload)"));

        JSplitPane jwtSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, headerScroll, payloadScroll);
        jwtSplit.setResizeWeight(0.32);
        jwtSplit.setBorder(null);
        jwtSplit.setContinuousLayout(true);
        page.add(jwtSplit, BorderLayout.CENTER);

        // Bottom: Manual token override card
        JPanel manual = new JPanel(new GridBagLayout());
        manual.setBorder(UiKit.sectionBorder("Set Tokens Manually (Optional)"));
        JButton setAccessBtn = UiKit.button("Set", null, () -> {
            if (!manualAccess.getText().isBlank()) {
                tokens.seed(manualAccess.getText(), null, 0);
                manualAccess.setText("");
            }
        });
        JButton setRefreshBtn = UiKit.button("Set", null, () -> {
            if (!manualRefresh.getText().isBlank()) {
                tokens.seed(null, manualRefresh.getText(), 0);
                manualRefresh.setText("");
            }
        });
        JButton clearAllBtn = UiKit.button("Clear all", "Clear stored access and refresh tokens", tokens::clear);
        UiKit.addFormRow(manual, 0, "Access token:", manualAccess, true, setAccessBtn);
        UiKit.addFormRow(manual, 1, "Refresh token:", manualRefresh, true, setRefreshBtn);
        GridBagConstraints cg = UiKit.gbc();
        cg.gridy = 1;
        cg.gridx = 3;
        cg.insets = new Insets(4, 2, 4, 4);
        manual.add(clearAllBtn, cg);
        page.add(manual, BorderLayout.SOUTH);

        return page;
    }

    // ------------------------------------------------------------------ Token placement tab

    private JPanel buildPlacement() {
        JPanel page = new JPanel(new BorderLayout(0, 10));
        page.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        page.add(UiKit.wrapText(
                "Configure where the access token is carried in outgoing requests (custom header, cookie, URL parameter, or body parameter). "
                        + "Tip: right-click any authenticated API request -> Extensions -> JWT Session Keeper -> Detect token placement.",
                true), BorderLayout.NORTH);

        // Center: Token locations table card
        locTable.setRowHeight(Math.max(24, locTable.getRowHeight() + 6));
        locTable.setFillsViewportHeight(true);
        locTable.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);
        locTable.getColumnModel().getColumn(0).setMaxWidth(70);
        locTable.getColumnModel().getColumn(0).setPreferredWidth(65);
        locTable.getColumnModel().getColumn(1).setPreferredWidth(140);
        locTable.getColumnModel().getColumn(2).setPreferredWidth(220);
        locTable.getColumnModel().getColumn(3).setPreferredWidth(180);
        locTable.getColumnModel().getColumn(1).setCellEditor(new DefaultCellEditor(new JComboBox<>(TokenLocation.Type.values())));

        JScrollPane tableScroll = new JScrollPane(locTable);
        tableScroll.setPreferredSize(new Dimension(650, 160));
        tableScroll.setMinimumSize(new Dimension(300, 100));

        JPanel tableButtons = UiKit.hRow(6,
                UiKit.button("+ Bearer Header", "Add Authorization: Bearer header",
                        () -> addLocationRow(TokenLocation.Type.HEADER, "Authorization", "Bearer ")),
                UiKit.button("+ Header", null, () -> addLocationRow(TokenLocation.Type.HEADER, "", "")),
                UiKit.button("+ Cookie", null, () -> addLocationRow(TokenLocation.Type.COOKIE, "", "")),
                UiKit.button("+ URL param", null, () -> addLocationRow(TokenLocation.Type.URL_PARAM, "", "")),
                UiKit.button("+ Body param", null, () -> addLocationRow(TokenLocation.Type.BODY_PARAM, "", "")),
                UiKit.button("Remove", "Remove selected rows", () -> {
                    stopEditing();
                    int[] rows = locTable.getSelectedRows();
                    for (int i = rows.length - 1; i >= 0; i--) locModel.removeRow(rows[i]);
                }));

        JPanel tableCard = new JPanel(new BorderLayout(0, 8));
        tableCard.setBorder(UiKit.sectionBorder("Token Locations"));
        tableCard.add(tableScroll, BorderLayout.CENTER);
        tableCard.add(tableButtons, BorderLayout.SOUTH);
        page.add(tableCard, BorderLayout.CENTER);

        // South: Behaviour & Scope card
        JPanel opts = new JPanel(new GridBagLayout());
        opts.setBorder(UiKit.sectionBorder("Behaviour & Scope"));

        UiKit.addFormRow(opts, 0, "Replace mode:", replaceMode, false, null);

        GridBagConstraints g = UiKit.gbc();
        g.gridy = 1;
        g.gridx = 1;
        g.gridwidth = 2;
        g.weightx = 1.0;
        g.fill = GridBagConstraints.HORIZONTAL;
        opts.add(UiKit.wrapText(
                "Smart mode only replaces tokens issued by JWT Keeper or older copies of the same session; scanner-tampered tokens "
                        + "(alg=none, modified signature, changed headers/claims) are left untouched. Use 'Always' for opaque (non-JWT) tokens.",
                true), g);

        g.gridy = 2;
        opts.add(addIfMissing, g);

        placementAddScopeButton.setToolTipText("Adds the configured refresh/login host to Burp Suite's Target > Scope");
        placementAddScopeButton.addActionListener(e -> addConfiguredHostToScope());
        JPanel scopePanel = UiKit.hRow(8, placementScopeLabel, placementAddScopeButton);
        UiKit.addFormRow(opts, 3, "Target scope:", scopePanel, true, null);

        List<JComponent> toolCheckboxes = new ArrayList<>();
        for (String t : TOOL_NAMES) {
            JCheckBox b = new JCheckBox(t.charAt(0) + t.substring(1).toLowerCase());
            toolBoxes.put(t, b);
            toolCheckboxes.add(b);
        }
        JPanel toolsPanel = UiKit.hRow(10, toolCheckboxes.toArray(JComponent[]::new));
        UiKit.addFormRow(opts, 4, "Apply to tools:", toolsPanel, true, null);

        page.add(opts, BorderLayout.SOUTH);
        return page;
    }

    private void addLocationRow(TokenLocation.Type type, String name, String prefix) {
        stopEditing();
        locModel.addRow(new Object[]{true, type, name, prefix});
        int row = locModel.getRowCount() - 1;
        locTable.setRowSelectionInterval(row, row);
        if (name.isEmpty()) locTable.editCellAt(row, 2);
    }

    // ------------------------------------------------------------------ Expiry & retry tab

    private JPanel buildExpiry() {
        JPanel content = new JPanel(new GridBagLayout());
        content.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        // Card 1: Proactive renewal
        final int labelColW = 260;
        JPanel proactive = new JPanel(new GridBagLayout());
        proactive.setBorder(UiKit.sectionBorder("Proactive Renewal"));
        UiKit.addFormRow(proactive, 0, "Refresh before JWT 'exp' (seconds):", labelColW, skew, false,
                UiKit.hintLabel("Refreshes ahead of expiry so requests never stall (default: 60s)"));
        UiKit.addFormRow(proactive, 1, "Fallback lifetime without 'exp' (seconds):", labelColW, fallbackTtl, false,
                UiKit.hintLabel("Assumed token lifetime for opaque / non-JWT tokens"));

        // Card 2: Expired-session retry & circuit breaker
        JPanel reactive = new JPanel(new GridBagLayout());
        reactive.setBorder(UiKit.sectionBorder("Expired-Session Retry & Safety"));

        GridBagConstraints rg = UiKit.gbc();
        rg.gridy = 0;
        rg.gridx = 0;
        rg.gridwidth = 3;
        rg.weightx = 1.0;
        rg.fill = GridBagConstraints.HORIZONTAL;
        retry.setFont(retry.getFont().deriveFont(Font.BOLD));
        retry.addActionListener(e -> updateRetryFieldStates());
        reactive.add(retry, rg);

        GridBagConstraints mg = UiKit.gbc();
        mg.gridy = 1;
        mg.gridx = 0;
        mg.gridwidth = 3;
        mg.weightx = 1.0;
        mg.fill = GridBagConstraints.HORIZONTAL;
        mg.insets = new Insets(2, 22, 0, 4);
        reactive.add(retryMissingToken, mg);

        GridBagConstraints mh = UiKit.gbc();
        mh.gridy = 2;
        mh.gridx = 0;
        mh.gridwidth = 3;
        mh.weightx = 1.0;
        mh.fill = GridBagConstraints.HORIZONTAL;
        mh.insets = new Insets(0, 44, 6, 4);
        reactive.add(UiKit.wrapText(
                "Off by default so unauthenticated-access checks keep seeing 401; enable to replay missing-auth 401s with your current token.",
                true), mh);

        UiKit.addFormRow(reactive, 3, "Expired-session HTTP status codes:", labelColW, statuses, true, null);
        addSubHint(reactive, 4, "Comma-separated status codes that trigger a renew + retry (e.g. 401 or 401, 403)");

        UiKit.addFormRow(reactive, 5, "Expired-session response regex (optional):", labelColW, regex, true, null);
        addSubHint(reactive, 6, "Matches raw HTTP response when the app uses HTTP 200 for errors, e.g. (?i)token (is )?expired|invalid_token");

        UiKit.addFormRow(reactive, 7, "Ignore rejections of tokens younger than (s):", labelColW, minInterval, false,
                UiKit.hintLabel("Avoids refresh loops when a fresh token gets an authorization denial (401/403)"));
        UiKit.addFormRow(reactive, 8, "Pause after consecutive failures:", labelColW, maxFailures, false,
                UiKit.hintLabel("Circuit breaker to prevent account lockout during scan"));

        GridBagConstraints cg = new GridBagConstraints();
        cg.gridx = 0;
        cg.weightx = 1.0;
        cg.fill = GridBagConstraints.HORIZONTAL;
        cg.anchor = GridBagConstraints.NORTH;

        cg.gridy = 0;
        cg.insets = new Insets(0, 0, 10, 0);
        content.add(proactive, cg);

        cg.gridy = 1;
        cg.insets = new Insets(0, 0, 0, 0);
        content.add(reactive, cg);

        cg.gridy = 2;
        cg.weighty = 1.0;
        cg.fill = GridBagConstraints.BOTH;
        JPanel spacer = new JPanel();
        spacer.setOpaque(false);
        content.add(spacer, cg);

        JScrollPane scroll = new JScrollPane(content);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(scroll, BorderLayout.CENTER);
        return wrapper;
    }

    private static void addSubHint(JPanel panel, int y, String text) {
        GridBagConstraints g = UiKit.gbc();
        g.gridy = y;
        g.gridx = 1;
        g.gridwidth = 2;
        g.weightx = 1.0;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.insets = new Insets(0, 4, 6, 4);
        panel.add(UiKit.wrapText(text, true), g);
    }

    private void updateRetryFieldStates() {
        boolean on = retry.isSelected();
        retryMissingToken.setEnabled(on);
        statuses.setEnabled(on);
        regex.setEnabled(on);
        minInterval.setEnabled(on);
    }

    // ------------------------------------------------------------------ Request queue tab

    private JPanel buildQueue() {
        JPanel content = new JPanel(new GridBagLayout());
        content.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        final int labelColW = 240;

        // Card 1: Queue settings
        JPanel settings = new JPanel(new GridBagLayout());
        settings.setBorder(UiKit.sectionBorder("Queue & Throttling Settings"));

        GridBagConstraints qg = UiKit.gbc();
        qg.gridy = 0;
        qg.gridx = 0;
        qg.gridwidth = 3;
        qg.weightx = 1.0;
        qg.fill = GridBagConstraints.HORIZONTAL;
        queueEnabled.setFont(queueEnabled.getFont().deriveFont(Font.BOLD));
        queueEnabled.addActionListener(e -> updateQueueFieldStates());
        settings.add(queueEnabled, qg);

        UiKit.addFormRow(settings, 1, "Max concurrent requests:", labelColW, queueMaxConcurrent, false,
                UiKit.hintLabel("1 = strict one-by-one FIFO queue; increase for limited parallelism"));
        UiKit.addFormRow(settings, 2, "Delay between requests (ms):", labelColW, queueDelayMs, false,
                UiKit.hintLabel("Pause between queued requests to avoid rate limits / WAF blocks (0 = no delay)"));
        UiKit.addFormRow(settings, 3, "Stuck-request timeout (seconds):", labelColW, queueLeaseTimeout, false,
                UiKit.hintLabel("Auto-releases a slot if Burp never receives a response (prevents deadlocks)"));

        GridBagConstraints ng = UiKit.gbc();
        ng.gridy = 4;
        ng.gridx = 0;
        ng.gridwidth = 3;
        ng.weightx = 1.0;
        ng.fill = GridBagConstraints.HORIZONTAL;
        ng.insets = new Insets(6, 4, 2, 4);
        settings.add(UiKit.wrapText(
                "Applies to in-scope requests from the Burp tools selected on 'Token placement'. "
                        + "Refresh, login, and 401-retry requests bypass the queue so authentication never deadlocks, "
                        + "and each queued request receives a fresh JWT right before it is sent.",
                true), ng);

        // Card 2: Live queue status
        JPanel live = new JPanel(new GridBagLayout());
        live.setBorder(UiKit.sectionBorder("Live Queue Status"));
        UiKit.addFormRow(live, 0, "Status:", labelColW, queueLiveState, true, null);
        UiKit.addFormRow(live, 1, "In-flight requests:", labelColW, queueLiveInFlight, true, null);
        UiKit.addFormRow(live, 2, "Waiting in queue:", labelColW, queueLiveWaiting, true, null);
        UiKit.addFormRow(live, 3, "Total queued & dispatched:", labelColW, queueLiveDispatched, true, null);
        UiKit.addFormRow(live, 4, "Auto-released (timed out):", labelColW, queueLiveExpired, true, null);

        flushQueueButton = UiKit.button("Release stuck slots now",
                "Clears active slot tracking and immediately wakes any waiting requests", () -> {
                    queue.flush();
                    refreshStatus();
                });
        GridBagConstraints fg = UiKit.gbc();
        fg.gridy = 5;
        fg.gridx = 0;
        fg.gridwidth = 3;
        fg.insets = new Insets(8, 4, 2, 4);
        live.add(flushQueueButton, fg);

        GridBagConstraints cg = new GridBagConstraints();
        cg.gridx = 0;
        cg.weightx = 1.0;
        cg.fill = GridBagConstraints.HORIZONTAL;
        cg.anchor = GridBagConstraints.NORTH;

        cg.gridy = 0;
        cg.insets = new Insets(0, 0, 10, 0);
        content.add(settings, cg);

        cg.gridy = 1;
        cg.insets = new Insets(0, 0, 0, 0);
        content.add(live, cg);

        cg.gridy = 2;
        cg.weighty = 1.0;
        cg.fill = GridBagConstraints.BOTH;
        JPanel spacer = new JPanel();
        spacer.setOpaque(false);
        content.add(spacer, cg);

        JScrollPane scroll = new JScrollPane(content);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);

        JPanel wrapper = new JPanel(new BorderLayout());
        wrapper.add(scroll, BorderLayout.CENTER);
        return wrapper;
    }

    private void updateQueueFieldStates() {
        boolean on = queueEnabled.isSelected();
        queueMaxConcurrent.setEnabled(on);
        queueDelayMs.setEnabled(on);
        queueLeaseTimeout.setEnabled(on);
    }

    // ------------------------------------------------------------------ Log tab

    private JPanel buildLog() {
        JPanel page = new JPanel(new BorderLayout(0, 8));
        page.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        page.add(new JScrollPane(logArea), BorderLayout.CENTER);

        JPanel bar = UiKit.hRow(8,
                UiKit.button("Copy log", null, () -> {
                    String t = logArea.getText();
                    if (!t.isEmpty()) Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(t), null);
                }),
                UiKit.button("Clear log", null, () -> logArea.setText("")),
                autoScrollLog);
        page.add(bar, BorderLayout.SOUTH);
        return page;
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
        retryMissingToken.setSelected(c.retryMissingToken);
        statuses.setText(c.invalidStatusCodes);
        regex.setText(c.invalidResponseRegex);
        minInterval.setValue(c.minRefreshIntervalSeconds);
        maxFailures.setValue(c.maxConsecutiveFailures);
        queueEnabled.setSelected(c.queueEnabled);
        queueMaxConcurrent.setValue(Math.max(1, c.queueMaxConcurrent));
        queueDelayMs.setValue(Math.max(0, c.queueDelayMs));
        queueLeaseTimeout.setValue(Math.max(5, c.queueLeaseTimeoutSeconds));
        updateRetryFieldStates();
        updateQueueFieldStates();
        refreshStatus();
    }

    private void saveFromUi(boolean flashSave) {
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
        c.retryMissingToken = retryMissingToken.isSelected();
        c.invalidStatusCodes = statuses.getText().trim();
        c.invalidResponseRegex = regex.getText().trim();
        c.minRefreshIntervalSeconds = (Integer) minInterval.getValue();
        c.maxConsecutiveFailures = (Integer) maxFailures.getValue();
        c.queueEnabled = queueEnabled.isSelected();
        c.queueMaxConcurrent = (Integer) queueMaxConcurrent.getValue();
        c.queueDelayMs = (Integer) queueDelayMs.getValue();
        c.queueLeaseTimeoutSeconds = (Integer) queueLeaseTimeout.getValue();

        if (!c.invalidResponseRegex.isEmpty() && c.invalidPattern() == null) {
            enabled.setSelected(store.get().enabled);
            JOptionPane.showMessageDialog(root, "The expired-session regex is invalid.",
                    "JWT Session Keeper", JOptionPane.WARNING_MESSAGE);
            return;
        }
        store.update(c);
        tokens.resetCircuit();
        if (flashSave && saveButton != null) UiKit.flashButtonText(saveButton, "Saved", "Save settings");
        appendLog("Settings saved.");
    }

    // ------------------------------------------------------------------ live status updates

    private void refreshStatus() {
        Config c = store.get();
        TokenManager.Snapshot s = tokens.snapshot();
        long now = System.currentTimeMillis() / 1000;

        // Header status banner
        String text;
        Color color;
        if (!c.enabled) {
            text = "Disabled";
            color = UiKit.mutedColor();
        } else if (s.circuitOpen()) {
            text = "PAUSED after " + s.consecutiveFailures() + " failures — fix settings, then click 'Refresh now' or 'Resume'";
            color = UiKit.RED;
        } else if (s.accessToken() == null) {
            text = "Active — no token yet (will fetch on first in-scope request)";
            color = UiKit.AMBER;
        } else if (s.expiresAtEpochSec() != null) {
            long left = s.expiresAtEpochSec() - now;
            text = left > 0
                    ? "Active — token expires in " + duration(left)
                    : "Active — token expired " + duration(-left) + " ago (renews on next request)";
            color = left > c.refreshSkewSeconds ? UiKit.GREEN : UiKit.AMBER;
        } else {
            text = "Active";
            color = UiKit.GREEN;
        }
        if (c.enabled && !c.refreshFlow.isUsable() && !c.loginFlow.isUsable()) {
            text += "  |  no refresh/login request configured";
            color = UiKit.AMBER;
        }
        status.setText(text);
        status.setForeground(color);
        if (resumeButton != null) {
            resumeButton.setEnabled(s.circuitOpen() || s.consecutiveFailures() > 0 || s.lastError() != null);
        }

        // Expiry line
        if (s.expiresAtEpochSec() != null) {
            long left = s.expiresAtEpochSec() - now;
            String utc = UTC_FMT.format(Instant.ofEpochSecond(s.expiresAtEpochSec()));
            expiryValue.setText(left > 0
                    ? "In " + duration(left) + "  (" + utc + ")"
                    : "Expired " + duration(-left) + " ago  (" + utc + ")");
            expiryValue.setForeground(left > c.refreshSkewSeconds ? UiKit.GREEN : UiKit.AMBER);
        } else {
            expiryValue.setText("-");
            expiryValue.setForeground(UiKit.mutedColor());
        }

        // Activity counters
        countersValue.setText("Refreshes: " + s.refreshCount()
                + "   |   Logins: " + s.loginCount()
                + "   |   Requests updated: " + handler.injectedCount()
                + "   |   401 retries: " + handler.retriedCount()
                + "   |   Skipped (out of scope): " + handler.skippedOutOfScopeCount());

        // Target scope status
        updateScopeIndicators(c);

        // Request queue live status
        updateQueueIndicators(c);

        // Last error row
        boolean hasErr = s.lastError() != null && !s.lastError().isBlank();
        if (errorLabelTitle.isVisible() != hasErr) {
            errorLabelTitle.setVisible(hasErr);
            errorValue.setVisible(hasErr);
            if (errorValue.getParent() != null) {
                errorValue.getParent().revalidate();
                errorValue.getParent().repaint();
            }
        }
        if (hasErr) errorValue.setText(s.lastError());

        // Update token fields & decoded JSON ONLY when token value actually changes (preserves scroll & selection!)
        if (!Objects.equals(s.accessToken(), lastRenderedAccess)) {
            lastRenderedAccess = s.accessToken();
            accessField.setText(s.accessToken() == null ? "-" : s.accessToken());
            accessField.setCaretPosition(0);

            Jwt j = Jwt.parse(s.accessToken());
            if (j != null) {
                headerJsonArea.setText(PRETTY_GSON.toJson(j.header()));
                payloadJsonArea.setText(PRETTY_GSON.toJson(j.payload()));
            } else if (s.accessToken() != null) {
                headerJsonArea.setText("(Opaque / non-JWT token)");
                payloadJsonArea.setText("(No JWT claims to decode; using fallback lifetime of " + c.fallbackTtlSeconds + "s)");
            } else {
                headerJsonArea.setText("(No token yet)");
                payloadJsonArea.setText("(No token yet)");
            }
            headerJsonArea.setCaretPosition(0);
            payloadJsonArea.setCaretPosition(0);
        }
        if (!Objects.equals(s.refreshToken(), lastRenderedRefresh)) {
            lastRenderedRefresh = s.refreshToken();
            refreshField.setText(s.refreshToken() == null ? "-" : s.refreshToken());
            refreshField.setCaretPosition(0);
        }
    }

    private void updateQueueIndicators(Config c) {
        RequestQueue.Snapshot q = queue.snapshot();
        if (!q.enabled()) {
            statusQueueLabel.setText("Off (requests run concurrently)");
            statusQueueLabel.setForeground(UiKit.mutedColor());
            queueLiveState.setText("Disabled");
            queueLiveState.setForeground(UiKit.mutedColor());
        } else {
            String summary = "Active  —  In-flight: " + q.inFlight() + "/" + q.maxConcurrent()
                    + "   |   Waiting: " + q.waiting()
                    + "   |   Dispatched: " + q.dispatched()
                    + (c.queueDelayMs > 0 ? "   |   Delay: " + c.queueDelayMs + "ms" : "");
            statusQueueLabel.setText(summary);
            statusQueueLabel.setForeground(q.waiting() > 0 ? UiKit.AMBER : UiKit.GREEN);
            queueLiveState.setText(q.waiting() > 0 ? "Active (throttling " + q.waiting() + " queued request(s))" : "Active (idle)");
            queueLiveState.setForeground(q.waiting() > 0 ? UiKit.AMBER : UiKit.GREEN);
        }
        queueLiveInFlight.setText(q.inFlight() + " / " + q.maxConcurrent());
        queueLiveWaiting.setText(String.valueOf(q.waiting()));
        queueLiveDispatched.setText(String.valueOf(q.dispatched()));
        queueLiveExpired.setText(String.valueOf(q.expiredLeases()));
        if (flushQueueButton != null) {
            flushQueueButton.setEnabled(q.inFlight() > 0 || q.waiting() > 0);
        }
    }

    private void updateScopeIndicators(Config c) {
        String origin = configuredOrigin(c);
        if (origin != null) {
            boolean inScope = isOriginInScope(origin);
            String msg = inScope
                    ? "Burp Target > Scope  (" + origin + " is IN scope)"
                    : "Burp Target > Scope  (" + origin + " is NOT in scope)";
            Color col = inScope ? UiKit.GREEN : UiKit.AMBER;
            statusScopeLabel.setText(msg);
            statusScopeLabel.setForeground(col);
            placementScopeLabel.setText(msg);
            placementScopeLabel.setForeground(col);
            String btnText = "Add " + origin + " to Target Scope";
            statusAddScopeButton.setText(btnText);
            placementAddScopeButton.setText(btnText);
            setVisibleAndRelayout(statusAddScopeButton, !inScope);
            setVisibleAndRelayout(placementAddScopeButton, !inScope);
        } else {
            String msg = "Burp Suite Target > Scope (always enforced)";
            statusScopeLabel.setText(msg);
            statusScopeLabel.setForeground(UiKit.mutedColor());
            placementScopeLabel.setText(msg);
            placementScopeLabel.setForeground(UiKit.mutedColor());
            setVisibleAndRelayout(statusAddScopeButton, false);
            setVisibleAndRelayout(placementAddScopeButton, false);
        }
    }

    private static void setVisibleAndRelayout(JComponent c, boolean visible) {
        if (c.isVisible() != visible) {
            c.setVisible(visible);
            if (c.getParent() != null) {
                c.getParent().revalidate();
                c.getParent().repaint();
            }
        }
    }

    private void appendLog(String line) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(line + "\n");
            int len = logArea.getDocument().getLength();
            if (len > LOG_LIMIT) logArea.replaceRange("", 0, len - LOG_LIMIT / 2);
            if (autoScrollLog.isSelected()) logArea.setCaretPosition(logArea.getDocument().getLength());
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
}
