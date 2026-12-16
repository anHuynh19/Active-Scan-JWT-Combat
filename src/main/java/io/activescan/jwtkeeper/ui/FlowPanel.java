package io.activescan.jwtkeeper.ui;

import io.activescan.jwtkeeper.burp.BurpFlows;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.ExtractionRule;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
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

    private final JCheckBox enabled = new JCheckBox("Enabled");
    private final JTextField host = new JTextField(28);
    private final JSpinner port = new JSpinner(new SpinnerNumberModel(443, 1, 65535, 1));
    private final JCheckBox https = new JCheckBox("HTTPS", true);
    private final JTextArea raw = new JTextArea(14, 80);
    private final JComboBox<ExtractionRule.Source> accessSource = new JComboBox<>(ExtractionRule.Source.values());
    private final JTextField accessExpr = new JTextField(30);
    private final JComboBox<ExtractionRule.Source> refreshSource = new JComboBox<>(ExtractionRule.Source.values());
    private final JTextField refreshExpr = new JTextField(30);

    FlowPanel(String intro, Function<Config.Flow, BurpFlows.FlowResult> tester,
              BiConsumer<String, String> useTokens) {
        super(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JLabel help = new JLabel("<html>" + intro + "<br>Placeholders: <b>{{refresh_token}}</b> and <b>{{access_token}}</b>"
                + " are replaced with the current values before sending. Content-Length is recalculated automatically.</html>");
        add(help, BorderLayout.NORTH);

        raw.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        raw.setLineWrap(false);
        JScrollPane rawScroll = new JScrollPane(raw);
        rawScroll.setBorder(BorderFactory.createTitledBorder("Raw HTTP request"));

        JPanel target = new JPanel(new FlowLayout(FlowLayout.LEFT));
        target.add(enabled);
        target.add(new JLabel("   Host:"));
        target.add(host);
        target.add(new JLabel("Port:"));
        target.add(port);
        target.add(https);

        JPanel rules = new JPanel(new GridBagLayout());
        rules.setBorder(BorderFactory.createTitledBorder("Extract tokens from the response"));
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(3, 5, 3, 5);
        g.anchor = GridBagConstraints.WEST;
        g.gridy = 0;
        addRule(rules, g, "Access token (required):", accessSource, accessExpr);
        g.gridy = 1;
        addRule(rules, g, "New refresh token (optional):", refreshSource, refreshExpr);
        g.gridy = 2;
        g.gridx = 1;
        g.gridwidth = 2;
        rules.add(new JLabel("<html><i>Examples: JSON path <code>$.data.accessToken</code>, header <code>Authorization</code>, "
                + "cookie <code>access_token</code>, regex <code>\"token\":\"([^\"]+)\"</code></i></html>"), g);

        JButton test = new JButton("Test this request");
        test.setToolTipText("Sends the request now and shows what the extraction rules find (does not change the current token)");
        test.addActionListener(e -> runTest(tester, useTokens, test));
        JPanel testRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        testRow.add(test);

        JPanel south = new JPanel(new BorderLayout());
        south.add(rules, BorderLayout.CENTER);
        south.add(testRow, BorderLayout.SOUTH);

        JPanel center = new JPanel(new BorderLayout());
        center.add(target, BorderLayout.NORTH);
        center.add(rawScroll, BorderLayout.CENTER);
        center.add(south, BorderLayout.SOUTH);
        add(center, BorderLayout.CENTER);
    }

    private static void addRule(JPanel p, GridBagConstraints g, String label, JComboBox<?> src, JTextField expr) {
        g.gridx = 0;
        g.gridwidth = 1;
        g.fill = GridBagConstraints.NONE;
        g.weightx = 0;
        p.add(new JLabel(label), g);
        g.gridx = 1;
        p.add(src, g);
        g.gridx = 2;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.weightx = 1;
        p.add(expr, g);
    }

    void load(Config.Flow f) {
        enabled.setSelected(f.enabled);
        host.setText(f.host == null ? "" : f.host);
        port.setValue(f.port <= 0 ? 443 : f.port);
        https.setSelected(f.https);
        raw.setText(f.rawRequest == null ? "" : f.rawRequest.replace("\r\n", "\n"));
        raw.setCaretPosition(0);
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
        f.rawRequest = raw.getText();
        f.accessTokenRule = new ExtractionRule((ExtractionRule.Source) accessSource.getSelectedItem(), accessExpr.getText().trim());
        f.refreshTokenRule = new ExtractionRule((ExtractionRule.Source) refreshSource.getSelectedItem(), refreshExpr.getText().trim());
    }

    private void runTest(Function<Config.Flow, BurpFlows.FlowResult> tester, BiConsumer<String, String> useTokens, JButton button) {
        Config.Flow f = new Config.Flow();
        save(f);
        f.enabled = true;
        if (f.host.isBlank() || f.rawRequest.isBlank()) {
            JOptionPane.showMessageDialog(this, "Host and raw request are required.", "JWT Session Keeper", JOptionPane.WARNING_MESSAGE);
            return;
        }
        button.setEnabled(false);
        new SwingWorker<BurpFlows.FlowResult, Void>() {
            @Override
            protected BurpFlows.FlowResult doInBackground() {
                return tester.apply(f);
            }

            @Override
            protected void done() {
                button.setEnabled(true);
                try {
                    showResult(get(), useTokens);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(FlowPanel.this, "Test failed: " + ex, "JWT Session Keeper", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private void showResult(BurpFlows.FlowResult r, BiConsumer<String, String> useTokens) {
        StringBuilder sb = new StringBuilder();
        sb.append(r.ok() ? "SUCCESS" : "FAILED: " + r.error()).append("\n\n");
        sb.append("HTTP status: ").append(r.status()).append('\n');
        sb.append("Access token: ").append(r.accessToken() == null ? "-" : r.accessToken()).append('\n');
        sb.append("Refresh token: ").append(r.refreshToken() == null ? "- (unchanged)" : r.refreshToken()).append("\n\n");
        sb.append("---- Response ----\n");
        String resp = r.rawResponse() == null ? "(none)" : r.rawResponse();
        sb.append(resp.length() > 20_000 ? resp.substring(0, 20_000) + "\n...[truncated]" : resp);

        JTextArea area = new JTextArea(sb.toString(), 22, 90);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setEditable(false);
        area.setCaretPosition(0);
        JScrollPane sp = new JScrollPane(area);
        sp.setPreferredSize(new Dimension(900, 450));
        Component parent = this;
        if (r.ok()) {
            int choice = JOptionPane.showConfirmDialog(parent, sp, "Test result - use these tokens now?",
                    JOptionPane.YES_NO_OPTION, JOptionPane.INFORMATION_MESSAGE);
            if (choice == JOptionPane.YES_OPTION) useTokens.accept(r.accessToken(), r.refreshToken());
        } else {
            JOptionPane.showMessageDialog(parent, sp, "Test result", JOptionPane.ERROR_MESSAGE);
        }
    }
}
