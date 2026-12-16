package io.activescan.jwtkeeper.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.ScanQueue;

/** Launches Burp Suite Pro Active Audits for queued requests via the Montoya Scanner API. */
public final class BurpScanLauncher implements ScanQueue.ScanLauncher {

    private final MontoyaApi api;
    private final ConfigStore store;
    private final TokenInjector injector;
    private final KeeperLog log;

    public BurpScanLauncher(MontoyaApi api, ConfigStore store, TokenInjector injector, KeeperLog log) {
        this.api = api;
        this.store = store;
        this.injector = injector;
        this.log = log;
    }

    @Override
    public ScanQueue.ScanHandle startActiveScan(ScanQueue.QueuedRequest item) {
        if (!(item.payload() instanceof HttpRequest original)) {
            throw new IllegalStateException("Queued item has no Burp HttpRequest");
        }
        HttpRequest req = original;
        Config c = store.get();
        boolean inScope = isInScope(req);
        if (!inScope) {
            log.warn("Queued scan URL is outside Burp Target > Scope: " + req.url()
                    + " (add it in Target > Scope if JWT Keeper should refresh tokens for its scanner traffic).");
        }
        // Refresh & inject a valid JWT into the seed request so Burp's baseline probe starts authenticated.
        if (c.enabled && inScope) {
            try {
                req = injector.inject(req, c);
            } catch (RuntimeException e) {
                log.warn("Could not pre-inject token into queued request: " + e.getMessage());
            }
        }

        Audit audit = api.scanner().startAudit(
                AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        audit.addRequest(req);
        return new MontoyaAuditHandle(audit);
    }

    private boolean isInScope(HttpRequest req) {
        try {
            String url = req.url();
            if (url != null && !url.isBlank()) return api.scope().isInScope(url);
        } catch (RuntimeException ignored) {
            // fallback
        }
        try {
            return req.isInScope();
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static final class MontoyaAuditHandle implements ScanQueue.ScanHandle {
        private final Audit audit;

        MontoyaAuditHandle(Audit audit) {
            this.audit = audit;
        }

        @Override public int requestCount() { return audit.requestCount(); }
        @Override public int errorCount() { return audit.errorCount(); }
        @Override public int insertionPointCount() { return audit.insertionPointCount(); }

        @Override
        public int issueCount() {
            try {
                return audit.issues().size();
            } catch (RuntimeException e) {
                return 0;
            }
        }

        @Override public String statusMessage() { return audit.statusMessage(); }
        @Override public void delete() { audit.delete(); }
    }
}
