package io.activescan.jwtkeeper.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.Detector;
import io.activescan.jwtkeeper.core.ExtractionRule;
import io.activescan.jwtkeeper.core.Jwt;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.ScanQueue;
import io.activescan.jwtkeeper.core.TokenLocation;
import io.activescan.jwtkeeper.core.TokenManager;

import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/** Right-click menu: multi-select Active Scan queueing + one-click token setup from Proxy / Repeater / Target. */
public final class KeeperContextMenu implements ContextMenuItemsProvider {

    private final MontoyaApi api;
    private final ConfigStore store;
    private final TokenManager tokens;
    private final ScanQueue scanQueue;
    private final KeeperLog log;

    public KeeperContextMenu(MontoyaApi api, ConfigStore store, TokenManager tokens, ScanQueue scanQueue, KeeperLog log) {
        this.api = api;
        this.store = store;
        this.tokens = tokens;
        this.scanQueue = scanQueue;
        this.log = log;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = collectSelected(event);
        if (selected.isEmpty()) return List.of();

        JMenu menu = new JMenu("JWT Session Keeper");

        String queueLabel = selected.size() == 1
                ? "Add to Active Scan queue"
                : "Add " + selected.size() + " requests to Active Scan queue";
        JMenuItem addScan = new JMenuItem(queueLabel);
        addScan.addActionListener(e -> enqueueForScan(selected));
        menu.add(addScan);

        if (selected.size() == 1) {
            HttpRequestResponse rr = selected.get(0);
            menu.addSeparator();
            JMenuItem refresh = new JMenuItem("Use as REFRESH request");
            refresh.addActionListener(e -> useAsFlow(rr, true));
            JMenuItem login = new JMenuItem("Use as LOGIN request (re-login fallback)");
            login.addActionListener(e -> useAsFlow(rr, false));
            JMenuItem detect = new JMenuItem("Detect token placement from this API request");
            detect.addActionListener(e -> detectLocations(rr));
            menu.add(refresh);
            menu.add(login);
            menu.add(detect);
        }

        List<Component> out = new ArrayList<>();
        out.add(menu);
        return out;
    }

    private static List<HttpRequestResponse> collectSelected(ContextMenuEvent event) {
        List<HttpRequestResponse> out = new ArrayList<>();
        List<HttpRequestResponse> multi = event.selectedRequestResponses();
        if (multi != null && !multi.isEmpty()) {
            for (HttpRequestResponse rr : multi) {
                if (rr != null && rr.request() != null) out.add(rr);
            }
            return out;
        }
        event.messageEditorRequestResponse().ifPresent(m -> {
            HttpRequestResponse rr = m.requestResponse();
            if (rr != null && rr.request() != null) out.add(rr);
        });
        return out;
    }

    private void enqueueForScan(List<HttpRequestResponse> selected) {
        List<ScanQueue.QueuedRequest> batch = new ArrayList<>(selected.size());
        int outOfScope = 0;
        for (HttpRequestResponse rr : selected) {
            HttpRequest req = rr.request();
            if (req == null) continue;
            String host = req.httpService() != null ? req.httpService().host() : "";
            String url = safeUrl(req);
            if (!isUrlInScope(url)) outOfScope++;
            batch.add(new ScanQueue.QueuedRequest(req.method(), host, req.path(), url, req));
        }
        ScanQueue.EnqueueResult res = scanQueue.enqueue(batch);
        StringBuilder msg = new StringBuilder();
        msg.append("Added ").append(res.added()).append(" request(s) to the Active Scan queue.");
        if (res.duplicatesSkipped() > 0) {
            msg.append("\nSkipped ").append(res.duplicatesSkipped()).append(" duplicate(s) already in the queue.");
        }
        if (outOfScope > 0) {
            msg.append("\nNote: ").append(outOfScope).append(" queued request(s) are currently NOT in Burp Target > Scope "
                    + "(add them to Target Scope if JWT Keeper should manage their JWTs during the scan).");
        }
        if (res.added() > 0 && !scanQueue.snapshot().running()) {
            msg.append("\n\nStart scanning the queue now?");
            String text = msg.toString();
            SwingUtilities.invokeLater(() -> {
                int choice = JOptionPane.showConfirmDialog(
                        api.userInterface().swingUtils().suiteFrame(), text,
                        "JWT Session Keeper - Active Scan Queue", JOptionPane.YES_NO_OPTION, JOptionPane.QUESTION_MESSAGE);
                if (choice == JOptionPane.YES_OPTION) scanQueue.start();
            });
        } else {
            show("Active Scan Queue", msg.toString());
        }
    }

    private static String safeUrl(HttpRequest req) {
        try {
            String u = req.url();
            if (u != null) return u;
        } catch (RuntimeException ignored) {
            // fallback
        }
        return req.path();
    }

    private boolean isUrlInScope(String url) {
        if (url == null || url.isBlank()) return false;
        try {
            return api.scope().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void useAsFlow(HttpRequestResponse rr, boolean isRefresh) {
        HttpService svc = rr.request().httpService();
        String rawReq = rr.request().toString();
        String rawResp = rr.response() != null ? rr.response().toString() : null;
        StringBuilder report = new StringBuilder();

        String templ = rawReq;
        String capturedRefresh = null;
        if (isRefresh) {
            Detector.RefreshTokenInRequest rt = Detector.findRefreshTokenInRequest(rawReq);
            if (rt != null) {
                capturedRefresh = rt.value();
                templ = Detector.templatize(rawReq, rt.value(), "refresh_token");
                report.append("Refresh token found in ").append(rt.description())
                        .append(" -> replaced with {{refresh_token}}\n");
            } else {
                report.append("No refresh token detected in the request - it will be replayed as-is\n")
                        .append("(fine if the refresh token is in a cookie Burp's cookie jar keeps up to date).\n");
            }
        }

        Detector.ExtractionSuggestion s = Detector.suggestExtraction(rawResp);
        final String template = templ;
        // Prefer the refresh token from the response (newest if rotating) over the one in the request.
        final String seedRefresh = s.refreshValue() != null ? s.refreshValue() : capturedRefresh;
        final boolean hasResp = rawResp != null;
        store.edit(c -> {
            Config.Flow f = isRefresh ? c.refreshFlow : c.loginFlow;
            f.enabled = true;
            f.host = svc.host();
            f.port = svc.port();
            f.https = svc.secure();
            f.rawRequest = template;
            if (s.accessRule() != null) f.accessTokenRule = s.accessRule();
            if (hasResp) f.refreshTokenRule = s.refreshRule() != null ? s.refreshRule() : new ExtractionRule();
        });

        if (rawResp == null) {
            report.append("No response captured - set the extraction rules manually on the tab.\n");
        } else {
            report.append("Access token rule: ").append(s.accessRule() == null ? "NOT FOUND - set it manually" : s.accessRule()).append('\n');
            report.append("Refresh token rule: ").append(s.refreshRule() == null ? "(none - refresh token stays the same)" : s.refreshRule()).append('\n');
        }

        // Seed tokens so the session is usable right away.
        String access = s.accessValue();
        boolean accessUsable = access != null && (Jwt.parse(access) == null || !Jwt.parse(access).isExpired(System.currentTimeMillis() / 1000));
        tokens.seed(accessUsable ? access : null, seedRefresh, 0);
        if (seedRefresh != null) report.append("Refresh token stored.\n");
        if (accessUsable) report.append("Access token from the captured response stored.\n");

        String title = isRefresh ? "Refresh request configured" : "Login request configured";
        log.info(title + " (" + svc.host() + rr.request().path() + ")");
        appendScopeNote(safeUrl(rr.request()), report);
        if (!store.get().enabled) report.append("\nRemember to tick 'Enabled' on the JWT Keeper tab.");
        show(title, report.toString());
    }

    private void detectLocations(HttpRequestResponse rr) {
        String raw = rr.request().toString();
        List<TokenLocation> locs = Detector.suggestLocations(raw);
        if (locs.isEmpty()) {
            show("No JWT found", "No JWT-shaped token found in headers, cookies or parameters of this request.\n"
                    + "Configure the location manually on the 'Token placement' tab.");
            return;
        }
        store.edit(c -> c.locations = new ArrayList<>(locs));
        StringBuilder sb = new StringBuilder("Token placement set to:\n");
        for (TokenLocation l : locs) sb.append("  - ").append(l).append('\n');
        if (tokens.accessToken() == null) {
            long now = System.currentTimeMillis() / 1000;
            for (String t : Jwt.findAll(raw)) {
                Jwt j = Jwt.parse(t);
                if (j != null && !j.isExpired(now)) {
                    tokens.seed(t, null, 0);
                    sb.append("\nThe (still valid) token in this request is now the current access token.");
                    break;
                }
            }
        }
        log.info("Token placement detected: " + locs);
        appendScopeNote(safeUrl(rr.request()), sb);
        show("Token placement detected", sb.toString());
    }

    private void appendScopeNote(String url, StringBuilder sb) {
        if (url == null || url.isBlank()) return;
        try {
            if (api.scope().isInScope(url)) {
                sb.append("\nBurp Target Scope: this URL is in scope.");
            } else {
                sb.append("\nNote: this URL is currently NOT in Burp Target > Scope. "
                        + "JWT Keeper only modifies requests that are in Burp's Target Scope.");
            }
        } catch (RuntimeException ignored) {
            // ignore if URL cannot be parsed
        }
    }

    private void show(String title, String msg) {
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                api.userInterface().swingUtils().suiteFrame(), msg, "JWT Session Keeper - " + title,
                JOptionPane.INFORMATION_MESSAGE));
    }
}
