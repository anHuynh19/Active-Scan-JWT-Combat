package io.activescan.jwtkeeper.ui;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import io.activescan.jwtkeeper.burp.BurpFlows;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.ExtractionRule;
import io.activescan.jwtkeeper.core.RawHttp;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.function.BiConsumer;
import java.util.function.Function;

/** Editor for one recorded request (refresh or login) plus its extraction rules. */
final class FlowPanel extends JPanel {

    private final MontoyaApi api;
    private final JCheckBox enabled = new JCheckBox("Enabled");
    private final JTextField host = new JTextField();
    private final JSpinner port = UiKit.intSpinner(443, 1, 65535, 80);
    private final JCheckBox https = new JCheckBox("HTTPS", true);
    private final HttpRequestEditor requestEditor;
    private final JComboBox<ExtractionRule.Source> accessSource = new JComboBox<>(ExtractionRule.Source.values());
    private final JTextField accessExpr = new JTextField();
    private final JComboBox<ExtractionRule.Source> refreshSource = new JComboBox<>(ExtractionRule.Source.values());
    private final JTextField refreshExpr = new JTextField();

    FlowPanel(MontoyaApi api, String intro, Function<Config.Flow, BurpFlows.FlowResult> tester,
              BiConsumer<String, String> useTokens) {
        super(new BorderLayout(0, 10));
        this.api = api;
        this.requestEditor = api.userInterface().createHttpRequestEditor();
        setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        // Top: guidance + target service bar
        JPanel top = new JPanel(new BorderLayout(0, 8));
        top.add(UiKit.wrapText(intro
                + "\nPlaceholders: {{refresh_token}} and {{access_token}} are substituted before sending; Content-Length is updated automatically.",
                true), BorderLayout.NORTH);
        top.add(buildTargetBar(), BorderLayout.SOUTH);
        add(top, BorderLayout.NORTH);

        // Center: Burp native HTTP Request Editor
        JPanel editorCard = new JPanel(new BorderLayout());
        editorCard.setBorder(UiKit.sectionBorder("HTTP Request"));
        Component editorComp = requestEditor.uiComponent();
        editorComp.setPreferredSize(new Dimension(700, 260));
        editorCard.add(editorComp, BorderLayout.CENTER);
        add(editorCard, BorderLayout.CENTER);

        // Bottom: response extraction rules + test button
        add(buildExtractionCard(tester, useTokens), BorderLayout.SOUTH);
    }

    private JPanel buildTargetBar() {
        JPanel bar = new JPanel(new GridBagLayout());
        bar.setBorder(UiKit.sectionBorder("Target Endpoint"));
        GridBagConstraints g = UiKit.gbc();
        g.gridy = 0;

        g.gridx = 0;
        g.weightx = 0;
        enabled.setFont(enabled.getFont().deriveFont(Font.BOLD));
        bar.add(enabled, g);

        g.gridx = 1;
        g.insets = new Insets(4, 16, 4, 6);
        bar.add(new JLabel("Host:"), g);

        g.gridx = 2;
        g.weightx = 1.0;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.insets = new Insets(4, 0, 4, 12);
        bar.add(host, g);

        g.gridx = 3;
        g.weightx = 0;
        g.fill = GridBagConstraints.NONE;
        g.insets = new Insets(4, 0, 4, 6);
        bar.add(new JLabel("Port:"), g);

        g.gridx = 4;
        g.insets = new Insets(4, 0, 4, 12);
        bar.add(port, g);

        g.gridx = 5;
        g.insets = new Insets(4, 0, 4, 4);
        bar.add(https, g);

        return bar;
    }

    private JPanel buildExtractionCard(Function<Config.Flow, BurpFlows.FlowResult> tester,
                                       BiConsumer<String, String> useTokens) {
        JPanel card = new JPanel(new BorderLayout(0, 6));
        card.setBorder(UiKit.sectionBorder("Extract Tokens from Response"));

        JPanel grid = new JPanel(new GridBagLayout());
        addRuleRow(grid, 0, "Access token (required):", accessSource, accessExpr);
        addRuleRow(grid, 1, "New refresh token (optional):", refreshSource, refreshExpr);

        GridBagConstraints g = UiKit.gbc();
        g.gridy = 2;
        g.gridx = 1;
        g.gridwidth = 2;
        g.weightx = 1.0;
        g.fill = GridBagConstraints.HORIZONTAL;
        grid.add(UiKit.wrapText(
                "Examples: JSON path $.data.accessToken  |  Response header Authorization  |  Set-Cookie access_token  |  Regex \"token\":\"([^\"]+)\"",
                true), g);

        JButton test = new JButton("Test this request");
        test.setToolTipText("Sends the request now and shows extracted tokens without changing the active session unless you confirm");
        test.addActionListener(e -> runTest(tester, useTokens, test));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        actions.setOpaque(false);
        actions.add(test);

        card.add(grid, BorderLayout.CENTER);
        card.add(actions, BorderLayout.SOUTH);
        return card;
    }

    private static void addRuleRow(JPanel p, int y, String label, JComboBox<?> src, JTextField expr) {
        GridBagConstraints g = UiKit.gbc();
        g.gridy = y;

        g.gridx = 0;
        g.weightx = 0;
        g.fill = GridBagConstraints.NONE;
        p.add(new JLabel(label), g);

        g.gridx = 1;
        p.add(src, g);

        g.gridx = 2;
        g.weightx = 1.0;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.insets = new Insets(4, 4, 4, 4);
        p.add(expr, g);
    }

    void load(Config.Flow f) {
        enabled.setSelected(f.enabled);
        host.setText(f.host == null ? "" : f.host);
        port.setValue(f.port <= 0 ? 443 : f.port);
        https.setSelected(f.https);
        if (f.rawRequest == null || f.rawRequest.isBlank()) {
            requestEditor.setRequest(HttpRequest.httpRequest());
        } else {
            String normalized = RawHttp.normalizeRequest(f.rawRequest);
            try {
                HttpRequest req = (f.host != null && !f.host.isBlank())
                        ? HttpRequest.httpRequest(HttpService.httpService(f.host.trim(), f.port > 0 ? f.port : 443, f.https), normalized)
                        : HttpRequest.httpRequest(normalized);
                requestEditor.setRequest(req);
            } catch (RuntimeException e) {
                requestEditor.setRequest(HttpRequest.httpRequest(f.rawRequest));
            }
        }
        accessSource.setSelectedItem(f.accessTokenRule.source);
        accessExpr.setText(f.accessTokenRule.expression);
        refreshSource.setSelectedItem(f.refreshTokenRule.source);
        refreshExpr.setText(f.refreshTokenRule.expression);
    }

    void save(Config.Flow f) {
        f.enabled = enabled.isSelected();
        f.host = host.getText().trim();
        f.port = (Integer) port.getValue();
        f.https = https.isSelected();
        HttpRequest req = requestEditor.getRequest();
        f.rawRequest = req == null ? "" : req.toString();
        f.accessTokenRule = new ExtractionRule((ExtractionRule.Source) accessSource.getSelectedItem(), accessExpr.getText().trim());
        f.refreshTokenRule = new ExtractionRule((ExtractionRule.Source) refreshSource.getSelectedItem(), refreshExpr.getText().trim());
    }

    private void runTest(Function<Config.Flow, BurpFlows.FlowResult> tester, BiConsumer<String, String> useTokens, JButton button) {
        Config.Flow f = new Config.Flow();
        save(f);
        f.enabled = true;
        if (f.host.isBlank() || f.rawRequest.isBlank()) {
            JOptionPane.showMessageDialog(dialogParent(), "Host and HTTP request are required.",
                    "JWT Session Keeper", JOptionPane.WARNING_MESSAGE);
            return;
        }
        button.setEnabled(false);
        button.setText("Sending...");
        new SwingWorker<BurpFlows.FlowResult, Void>() {
            @Override
            protected BurpFlows.FlowResult doInBackground() {
                return tester.apply(f);
            }

            @Override
            protected void done() {
                button.setEnabled(true);
                button.setText("Test this request");
                try {
                    showResult(get(), useTokens);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(dialogParent(), "Test failed: " + ex,
                            "JWT Session Keeper", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void showResult(BurpFlows.FlowResult r, BiConsumer<String, String> useTokens) {
        Font mono = UiKit.editorFont(api);
        JPanel panel = new JPanel(new BorderLayout(0, 10));
        panel.setPreferredSize(new Dimension(860, 520));

        JPanel summary = new JPanel(new GridBagLayout());
        summary.setBorder(UiKit.sectionBorder("Result"));

        JLabel outcome = new JLabel(r.ok() ? "SUCCESS (HTTP " + r.status() + ")" : "FAILED: " + r.error());
        outcome.setFont(outcome.getFont().deriveFont(Font.BOLD));
        outcome.setForeground(r.ok() ? UiKit.GREEN : UiKit.RED);
        GridBagConstraints g = UiKit.gbc();
        g.gridy = 0;
        g.gridx = 0;
        g.gridwidth = 3;
        g.weightx = 1.0;
        g.fill = GridBagConstraints.HORIZONTAL;
        summary.add(outcome, g);

        JTextField accessField = UiKit.readOnlyField(mono);
        accessField.setText(r.accessToken() == null ? "-" : r.accessToken());
        accessField.setCaretPosition(0);
        UiKit.addFormRow(summary, 1, "Access token:", accessField, true, UiKit.copyButton(r::accessToken));

        JTextField refreshField = UiKit.readOnlyField(mono);
        refreshField.setText(r.refreshToken() == null ? "- (unchanged)" : r.refreshToken());
        refreshField.setCaretPosition(0);
        UiKit.addFormRow(summary, 2, "Refresh token:", refreshField, true, UiKit.copyButton(r::refreshToken));

        panel.add(summary, BorderLayout.NORTH);

        JPanel respCard = new JPanel(new BorderLayout());
        respCard.setBorder(UiKit.sectionBorder("HTTP Response"));
        if (r.rawResponse() != null) {
            HttpResponseEditor respEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
            respEditor.setResponse(HttpResponse.httpResponse(r.rawResponse()));
            respCard.add(respEditor.uiComponent(), BorderLayout.CENTER);
        } else {
            respCard.add(UiKit.hintLabel("No response received."), BorderLayout.CENTER);
        }
        panel.add(respCard, BorderLayout.CENTER);
        api.userInterface().applyThemeToComponent(panel);

        if (r.ok()) {
            int choice = JOptionPane.showConfirmDialog(dialogParent(), panel,
                    "Test Result — Adopt These Tokens Now?", JOptionPane.YES_NO_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (choice == JOptionPane.YES_OPTION) useTokens.accept(r.accessToken(), r.refreshToken());
        } else {
            JOptionPane.showMessageDialog(dialogParent(), panel, "Test Result", JOptionPane.PLAIN_MESSAGE);
        }
    }

    private Component dialogParent() {
        try {
            Component frame = api.userInterface().swingUtils().suiteFrame();
            if (frame != null) return frame;
        } catch (RuntimeException ignored) {
            // fallback
        }
        return this;
    }
}
