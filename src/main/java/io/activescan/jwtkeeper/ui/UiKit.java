package io.activescan.jwtkeeper.ui;

import burp.api.montoya.MontoyaApi;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.border.Border;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;

/** Shared Swing helpers for consistent, theme-aware Burp UI layout. */
final class UiKit {

    static final Color GREEN = new Color(46, 184, 92);
    static final Color AMBER = new Color(224, 150, 24);
    static final Color RED = new Color(224, 72, 72);

    private UiKit() {}

    static Color mutedColor() {
        Color c = UIManager.getColor("Label.disabledForeground");
        return c != null ? c : new Color(140, 140, 140);
    }

    static Color dividerColor() {
        Color c = UIManager.getColor("Separator.foreground");
        return c != null ? c : new Color(128, 128, 128, 110);
    }

    static Font editorFont(MontoyaApi api) {
        try {
            Font f = api.userInterface().currentEditorFont();
            if (f != null) return f;
        } catch (RuntimeException ignored) {
            // fallback below
        }
        return new Font(Font.MONOSPACED, Font.PLAIN, 12);
    }

    /** Creates a cleanly padded titled card border. */
    static Border sectionBorder(String title) {
        return BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder(title),
                BorderFactory.createEmptyBorder(6, 10, 8, 10));
    }

    /**
     * Multi-line wrapping text styled like a JLabel. Unlike HTML JLabels, JTextArea wraps cleanly
     * inside BorderLayout/GridBagLayout without blowing out preferred width.
     */
    static JTextArea wrapText(String text, boolean muted) {
        JTextArea area = new JTextArea(text, 1, 20);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(false);
        area.setFocusable(false);
        area.setOpaque(false);
        area.setBorder(null);
        area.setMinimumSize(new Dimension(100, 16));
        Font base = UIManager.getFont("Label.font");
        if (base != null) area.setFont(muted ? base.deriveFont(Font.PLAIN, Math.max(11f, base.getSize2D() - 1f)) : base);
        if (muted) area.setForeground(mutedColor());
        return area;
    }

    static JLabel hintLabel(String text) {
        JLabel l = new JLabel(text);
        Font base = l.getFont();
        if (base != null) l.setFont(base.deriveFont(Font.PLAIN, Math.max(11f, base.getSize2D() - 1f)));
        l.setForeground(mutedColor());
        return l;
    }

    static JTextField readOnlyField(Font font) {
        JTextField f = new JTextField();
        f.setEditable(false);
        f.setFont(font);
        return f;
    }

    static JTextArea monoArea(Font font, boolean editable, boolean wrap) {
        JTextArea a = new JTextArea();
        a.setFont(font);
        a.setEditable(editable);
        a.setLineWrap(wrap);
        a.setWrapStyleWord(false);
        a.setMargin(new Insets(6, 8, 6, 8));
        return a;
    }

    static JSpinner intSpinner(int value, int min, int max, int widthPx) {
        JSpinner s = new JSpinner(new SpinnerNumberModel(value, min, max, 1));
        Dimension d = s.getPreferredSize();
        Dimension fixed = new Dimension(Math.max(d.width, widthPx), d.height);
        s.setPreferredSize(fixed);
        s.setMaximumSize(fixed);
        return s;
    }

    static JButton button(String label, String tip, Runnable action) {
        JButton b = new JButton(label);
        if (tip != null) b.setToolTipText(tip);
        b.addActionListener(e -> action.run());
        return b;
    }

    static JButton copyButton(java.util.function.Supplier<String> textSupplier) {
        JButton b = new JButton("Copy");
        b.addActionListener(e -> {
            String t = textSupplier.get();
            if (t == null || t.isEmpty() || "-".equals(t)) return;
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(t), null);
            flashButtonText(b, "Copied", "Copy");
        });
        return b;
    }

    static void flashButtonText(JButton b, String temp, String original) {
        b.setText(temp);
        Timer t = new Timer(1200, e -> SwingUtilities.invokeLater(() -> b.setText(original)));
        t.setRepeats(false);
        t.start();
    }

    static GridBagConstraints gbc() {
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(4, 4, 4, 8);
        g.anchor = GridBagConstraints.WEST;
        return g;
    }

    /** Horizontal row with zero leading indent and fixed spacing between children. */
    static JPanel hRow(int gapPx, JComponent... items) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.X_AXIS));
        p.setOpaque(false);
        for (int i = 0; i < items.length; i++) {
            if (i > 0) p.add(Box.createHorizontalStrut(gapPx));
            p.add(items[i]);
        }
        p.add(Box.createHorizontalGlue());
        return p;
    }

    /** Adds a label + expanding field (+ optional right-side component) row to a GridBagLayout panel. */
    static void addFormRow(JPanel panel, int y, String label, JComponent field, boolean stretchField, JComponent trailing) {
        addFormRow(panel, y, label, 0, field, stretchField, trailing);
    }

    static void addFormRow(JPanel panel, int y, String label, int minLabelWidth, JComponent field,
                           boolean stretchField, JComponent trailing) {
        GridBagConstraints g = gbc();
        g.gridy = y;
        g.gridx = 0;
        g.weightx = 0;
        g.fill = GridBagConstraints.NONE;
        JLabel lbl = new JLabel(label);
        if (minLabelWidth > 0) {
            Dimension d = lbl.getPreferredSize();
            lbl.setPreferredSize(new Dimension(Math.max(d.width, minLabelWidth), d.height));
        }
        panel.add(lbl, g);

        g.gridx = 1;
        g.weightx = stretchField ? 1.0 : 0.0;
        g.fill = stretchField ? GridBagConstraints.HORIZONTAL : GridBagConstraints.NONE;
        if (trailing == null) g.gridwidth = 2;
        panel.add(field, g);

        if (trailing != null) {
            g.gridx = 2;
            g.gridwidth = 1;
            g.weightx = stretchField ? 0.0 : 1.0;
            g.fill = stretchField ? GridBagConstraints.NONE : GridBagConstraints.HORIZONTAL;
            g.insets = new Insets(4, 4, 4, 4);
            panel.add(trailing, g);
        }
    }
}
