package io.activescan.jwtkeeper.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.RequestQueue;
import io.activescan.jwtkeeper.core.TokenLocation;
import io.activescan.jwtkeeper.core.TokenManager;

import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Injects the current token into outgoing in-scope requests (per Burp Suite's Target &gt; Scope),
 * and transparently retries once (with a renewed token) when the server says the session expired.
 */
public final class KeeperHttpHandler implements HttpHandler {

    private final MontoyaApi api;
    private final ConfigStore store;
    private final TokenManager tokens;
    private final TokenInjector injector;
    private final RequestQueue queue;
    private final KeeperLog log;

    /** Tracks message IDs of our own refresh/login/retry requests so we never intercept or re-retry them. */
    private final ConcurrentHashMap<Integer, Long> internalMessageIds = new ConcurrentHashMap<>();
    /** Hosts we already logged an out-of-scope hint for (avoids spamming the log). */
    private final Set<String> loggedOutOfScopeHosts = ConcurrentHashMap.newKeySet();
    private final AtomicLong injected = new AtomicLong();
    private final AtomicLong retried = new AtomicLong();
    private final AtomicLong skippedOutOfScope = new AtomicLong();

    public KeeperHttpHandler(MontoyaApi api, ConfigStore store, TokenManager tokens, TokenInjector injector, KeeperLog log) {
        this(api, store, tokens, injector, null, log);
    }

    public KeeperHttpHandler(MontoyaApi api, ConfigStore store, TokenManager tokens, TokenInjector injector,
                             RequestQueue queue, KeeperLog log) {
        this.api = api;
        this.store = store;
        this.tokens = tokens;
        this.injector = injector;
        this.queue = queue;
        this.log = log;
    }

    public long injectedCount() { return injected.get(); }
    public long retriedCount() { return retried.get(); }
    public long skippedOutOfScopeCount() { return skippedOutOfScope.get(); }

    public void resetOutOfScopeHints() {
        loggedOutOfScopeHosts.clear();
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
        if (request.hasHeader(BurpFlows.INTERNAL_HEADER)) {
            trackInternal(request.messageId());
            return RequestToBeSentAction.continueWith(request.withRemovedHeader(BurpFlows.INTERNAL_HEADER));
        }
        Config c = store.get();
        if (!matchesTool(c, request.toolSource())) return RequestToBeSentAction.continueWith(request);
        if (!isInTargetScope(request)) {
            onOutOfScope(request, c);
            return RequestToBeSentAction.continueWith(request);
        }
        if (queue != null) {
            queue.acquire(request.messageId());
            c = store.get(); // re-read after waiting in queue so a freshly disabled config is honoured
            if (!c.enabled) {
                queue.release(request.messageId());
                return RequestToBeSentAction.continueWith(request);
            }
        }
        try {
            HttpRequest out = injector.inject(request, c);
            if (out != request) injected.incrementAndGet();
            return RequestToBeSentAction.continueWith(out);
        } catch (RuntimeException e) {
            log.error("Injection failed: " + e);
            return RequestToBeSentAction.continueWith(request);
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
        if (internalMessageIds.remove(response.messageId()) != null) {
            return ResponseReceivedAction.continueWith(response);
        }
        try {
            Config c = store.get();
            if (!c.retryOnInvalid) return ResponseReceivedAction.continueWith(response);
            HttpRequest req = response.initiatingRequest();
            if (req == null || !matchesTool(c, response.toolSource()) || !isInTargetScope(req)) {
                return ResponseReceivedAction.continueWith(response);
            }
            if (!looksExpired(c, response.statusCode(), response)) return ResponseReceivedAction.continueWith(response);

            List<TokenInjector.Found> found = injector.find(req, TokenInjector.enabledLocations(c));
            HttpRequest retry;
            boolean addedMissing = false;
            if (found.isEmpty()) {
                if (!c.retryMissingToken) return ResponseReceivedAction.continueWith(response);
                List<TokenLocation> locs = TokenInjector.enabledLocations(c);
                if (locs.isEmpty()) return ResponseReceivedAction.continueWith(response);
                String token = tokens.getValidAccessToken();
                if (token == null) return ResponseReceivedAction.continueWith(response);
                retry = injector.addToken(req, c, token);
                addedMissing = true;
            } else {
                // Only retry requests carrying session tokens we manage - never "fix" a tampered token.
                for (TokenInjector.Found f : found) {
                    if (!tokens.shouldReplace(f.token(), c.replaceMode)) return ResponseReceivedAction.continueWith(response);
                }

                String used = found.get(0).token();
                String fresh = tokens.onTokenRejected(used);
                if (fresh == null || fresh.equals(used)) return ResponseReceivedAction.continueWith(response);

                retry = req;
                for (TokenInjector.Found f : found) {
                    retry = injector.swap(retry, c, f.token(), fresh);
                }
            }
            retry = retry.withHeader(BurpFlows.INTERNAL_HEADER, "retry");
            HttpRequestResponse rr = api.http().sendRequest(retry);
            if (rr == null || rr.response() == null) return ResponseReceivedAction.continueWith(response);
            long n = retried.incrementAndGet();
            if (n <= 5 || n % 50 == 0) {
                String prefix = addedMissing
                        ? "Missing-token HTTP " + response.statusCode() + " on " + req.method() + " " + req.path()
                        + " -> added token and retried (HTTP " + rr.response().statusCode() + ")"
                        : "Session-expired response on " + req.method() + " " + req.path()
                        + " -> retried with renewed token (HTTP " + rr.response().statusCode() + ")";
                log.info(prefix + (n > 5 ? " [total retries: " + n + "]" : ""));
            }
            Annotations a = response.annotations();
            return a == null
                    ? ResponseReceivedAction.continueWith(rr.response())
                    : ResponseReceivedAction.continueWith(rr.response(), a);
        } catch (RuntimeException e) {
            log.error("Retry failed: " + e);
            return ResponseReceivedAction.continueWith(response);
        } finally {
            if (queue != null) queue.release(response.messageId());
        }
    }

    /** Evaluates the request directly against Burp Suite's Target &gt; Scope. */
    boolean isInTargetScope(HttpRequest request) {
        if (request == null) return false;
        try {
            String url = request.url();
            if (url != null && !url.isBlank()) {
                return api.scope().isInScope(url);
            }
        } catch (RuntimeException ignored) {
            // Fall through to request.isInScope() if url() fails on a malformed request.
        }
        try {
            return request.isInScope();
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private void onOutOfScope(HttpRequest request, Config c) {
        skippedOutOfScope.incrementAndGet();
        if (loggedOutOfScopeHosts.size() >= 25) return;
        try {
            String host = request.httpService() != null ? request.httpService().host() : null;
            if (host == null || loggedOutOfScopeHosts.contains(host)) return;
            if (!injector.find(request, TokenInjector.enabledLocations(c)).isEmpty() && loggedOutOfScopeHosts.add(host)) {
                log.info("Skipped out-of-scope request to " + host
                        + " (add it in Burp Target > Scope if JWT Keeper should manage it)");
            }
        } catch (RuntimeException ignored) {
            // Best-effort diagnostic hint only.
        }
    }

    private void trackInternal(int messageId) {
        long now = System.currentTimeMillis();
        internalMessageIds.put(messageId, now);
        if (internalMessageIds.size() > 1000) {
            long cutoff = now - 300_000L;
            internalMessageIds.entrySet().removeIf(e -> e.getValue() < cutoff);
        }
    }

    private static boolean looksExpired(Config c, int status, HttpResponseReceived response) {
        if (c.invalidStatusSet().contains(status)) return true;
        Pattern p = c.invalidPattern();
        return p != null && response.contains(p);
    }

    static boolean matchesTool(Config c, ToolSource source) {
        if (!c.enabled) return false;
        ToolType t = source == null ? null : source.toolType();
        return t != null && c.tools.contains(t.name());
    }

    static boolean applies(Config c, ToolSource source, boolean inTargetScope) {
        return inTargetScope && matchesTool(c, source);
    }
}
