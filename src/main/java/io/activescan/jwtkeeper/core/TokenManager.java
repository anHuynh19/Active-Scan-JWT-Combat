package io.activescan.jwtkeeper.core;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Owns the token lifecycle. Thread-safe; designed for dozens of scanner threads calling
 * {@link #getValidAccessToken()} concurrently.
 *
 * <ul>
 *   <li>Proactive renewal: refresh {@code refreshSkewSeconds} before the JWT exp claim.</li>
 *   <li>Single-flight: only one thread renews; the others wait and reuse its result.</li>
 *   <li>Fallback: refresh flow first, then login flow.</li>
 *   <li>Circuit breaker + backoff: stops hammering the auth endpoints after repeated failures.</li>
 * </ul>
 */
public final class TokenManager {

    /** A pair of tokens obtained from a flow. {@code refreshToken} may be null (unchanged). */
    public record TokenPair(String accessToken, String refreshToken) {}

    /** Thrown by flows when they cannot obtain a token. */
    public static final class FlowException extends Exception {
        public FlowException(String message) { super(message); }
    }

    /** Executes the configured refresh/login requests. Implemented against Burp in the burp package. */
    public interface Flows {
        boolean hasRefresh();
        boolean hasLogin();
        TokenPair refresh(String currentRefreshToken, String currentAccessToken) throws FlowException;
        TokenPair login() throws FlowException;
    }

    /** Immutable view of the current state for the UI. */
    public record Snapshot(String accessToken, String refreshToken, long obtainedAtMillis, Long expiresAtEpochSec,
                           int refreshCount, int loginCount, int consecutiveFailures, boolean circuitOpen,
                           String lastError) {}

    private final Supplier<Config> config;
    private final Flows flows;
    private final KeeperLog log;
    private final Clock clock;

    private final ReentrantLock lock = new ReentrantLock();
    private final Set<String> issued = ConcurrentHashMap.newKeySet();
    /** Tracks header.payload of issued JWTs so signature-tampered variants of them are never overwritten. */
    private final Set<String> issuedSigningInputs = ConcurrentHashMap.newKeySet();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    private volatile String accessToken;
    private volatile String refreshToken;
    private volatile long obtainedAtMillis;
    private volatile long nextAttemptAtMillis;
    private volatile boolean circuitOpen;
    private volatile String lastError;
    private final AtomicInteger consecutiveFailures = new AtomicInteger();
    private final AtomicInteger refreshCount = new AtomicInteger();
    private final AtomicInteger loginCount = new AtomicInteger();

    public TokenManager(Supplier<Config> config, Flows flows, KeeperLog log, Clock clock) {
        this.config = config;
        this.flows = flows;
        this.log = log;
        this.clock = clock;
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }

    // ------------------------------------------------------------------ public API

    /**
     * Returns a token that is valid for at least the configured skew, renewing if needed.
     * May return a stale token (or null) if renewal is impossible right now.
     */
    public String getValidAccessToken() {
        if (!needsRenewal()) return accessToken;
        return renew(accessToken, false);
    }

    /**
     * Called when the server rejected {@code rejectedToken}. Renews unless another thread already did,
     * or unless the rejected token is so fresh that the rejection can't be an expiry (authz denial).
     *
     * @return the token to retry with; equal to {@code rejectedToken} means "don't retry".
     */
    public String onTokenRejected(String rejectedToken) {
        return renew(rejectedToken, true);
    }

    /** Manual "Refresh now" from the UI (bypasses freshness checks, resets the circuit breaker). */
    public String forceRenewNow() {
        resetCircuit();
        lock.lock();
        try {
            doRenew(false);
            return accessToken;
        } finally {
            lock.unlock();
        }
    }

    /** Manual "Re-login now" from the UI. */
    public String forceLoginNow() {
        resetCircuit();
        lock.lock();
        try {
            doRenew(true);
            return accessToken;
        } finally {
            lock.unlock();
        }
    }

    public void resetCircuit() {
        circuitOpen = false;
        consecutiveFailures.set(0);
        nextAttemptAtMillis = 0;
        lastError = null;
        fire();
    }

    /** Seeds tokens (e.g. captured from a request, or restored from the project file). */
    public void seed(String access, String refresh, long obtainedAt) {
        if (access != null && !access.isBlank()) {
            accessToken = access.trim();
            recordIssued(accessToken);
            obtainedAtMillis = obtainedAt > 0 ? obtainedAt : clock.millis();
        }
        if (refresh != null && !refresh.isBlank()) refreshToken = refresh.trim();
        fire();
    }

    public void clear() {
        accessToken = null;
        refreshToken = null;
        obtainedAtMillis = 0;
        issued.clear();
        issuedSigningInputs.clear();
        resetCircuit();
    }

    public String accessToken() { return accessToken; }
    public String refreshToken() { return refreshToken; }

    /** True if this exact token was issued/seeded by us. */
    public boolean isIssued(String token) {
        return token != null && issued.contains(token.trim());
    }

    /**
     * Decides whether a token found in an outgoing request should be overwritten.
     * In SMART mode we only overwrite tokens we issued, or stale copies of the same session
     * (same iss/sub/alg/kid with a non-empty signature). Anything else is probably a scanner
     * payload targeting the token itself and must be left alone.
     */
    public boolean shouldReplace(String existing, Config.ReplaceMode mode) {
        if (existing == null || existing.isBlank()) return true;
        if (mode == Config.ReplaceMode.ALWAYS) return true;
        String e = existing.trim();
        if (isIssued(e)) return true;
        Jwt candidate = Jwt.parse(e);
        if (candidate == null) return false;
        // Same header.payload as a token we issued, but not in `issued` -> signature was altered.
        if (issuedSigningInputs.contains(candidate.signingInput())) return false;
        Jwt ref = Jwt.parse(accessToken);
        return ref != null && ref.sameSessionFamily(candidate);
    }

    public Snapshot snapshot() {
        Jwt j = Jwt.parse(accessToken);
        Long exp = j != null ? j.exp() : null;
        if (exp == null && accessToken != null && obtainedAtMillis > 0) {
            exp = obtainedAtMillis / 1000 + config.get().fallbackTtlSeconds;
        }
        return new Snapshot(accessToken, refreshToken, obtainedAtMillis, exp, refreshCount.get(), loginCount.get(),
                consecutiveFailures.get(), circuitOpen, lastError);
    }

    // ------------------------------------------------------------------ internals

    boolean needsRenewal() {
        String t = accessToken;
        if (t == null) return true;
        Config c = config.get();
        long nowSec = clock.millis() / 1000;
        Jwt j = Jwt.parse(t);
        Long exp = j != null ? j.exp() : null;
        if (exp != null) return nowSec >= exp - c.refreshSkewSeconds;
        long expiresAt = obtainedAtMillis / 1000 + c.fallbackTtlSeconds;
        return nowSec >= expiresAt - c.refreshSkewSeconds;
    }

    private String renew(String observed, boolean rejected) {
        if (circuitOpen) return accessToken;
        if (clock.millis() < nextAttemptAtMillis) return accessToken;
        if (lock.isHeldByCurrentThread()) return accessToken; // re-entrancy from our own flow requests
        boolean locked;
        try {
            locked = lock.tryLock(60, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return accessToken;
        }
        if (!locked) return accessToken;
        try {
            String current = accessToken;
            if (rejected) {
                // Someone else already swapped the token while we were waiting/sending.
                if (current != null && !Objects.equals(current, observed)) return current;
                // A token that was just issued and still rejected => authorization denial, not expiry.
                long ageMs = clock.millis() - obtainedAtMillis;
                if (current != null && ageMs < config.get().minRefreshIntervalSeconds * 1000L) return current;
            } else if (!needsRenewal()) {
                return current;
            }
            if (circuitOpen || clock.millis() < nextAttemptAtMillis) return current;
            doRenew(false);
            return accessToken;
        } finally {
            lock.unlock();
        }
    }

    /** Must be called with the lock held. */
    private void doRenew(boolean loginOnly) {
        String err = null;
        if (!loginOnly && flows.hasRefresh()) {
            try {
                TokenPair p = flows.refresh(refreshToken, accessToken);
                apply(p);
                refreshCount.incrementAndGet();
                log.info("Token refreshed via refresh request" + expiryNote());
                fire();
                return;
            } catch (FlowException | RuntimeException e) {
                err = "Refresh failed: " + e.getMessage();
                log.warn(err + (flows.hasLogin() ? " - falling back to login" : ""));
            }
        }
        if (flows.hasLogin()) {
            try {
                TokenPair p = flows.login();
                apply(p);
                loginCount.incrementAndGet();
                log.info("New session obtained via login request" + expiryNote());
                fire();
                return;
            } catch (FlowException | RuntimeException e) {
                err = (err == null ? "" : err + "; ") + "Login failed: " + e.getMessage();
            }
        }
        if (err == null) err = "No refresh or login request configured";
        fail(err);
    }

    private void apply(TokenPair p) throws FlowException {
        if (p == null || p.accessToken() == null || p.accessToken().isBlank()) {
            throw new FlowException("no access token extracted from response");
        }
        accessToken = p.accessToken().trim();
        recordIssued(accessToken);
        if (p.refreshToken() != null && !p.refreshToken().isBlank()) refreshToken = p.refreshToken().trim();
        obtainedAtMillis = clock.millis();
        consecutiveFailures.set(0);
        nextAttemptAtMillis = 0;
        lastError = null;
    }

    private void recordIssued(String token) {
        issued.add(token);
        Jwt j = Jwt.parse(token);
        if (j != null) issuedSigningInputs.add(j.signingInput());
    }

    private void fail(String err) {
        lastError = err;
        int n = consecutiveFailures.incrementAndGet();
        int max = Math.max(1, config.get().maxConsecutiveFailures);
        // Exponential-ish backoff so 50 scanner threads don't each fire a login request.
        long backoffMs = Math.min(60_000L, 2_000L * (1L << Math.min(n - 1, 5)));
        nextAttemptAtMillis = clock.millis() + backoffMs;
        if (n >= max) {
            circuitOpen = true;
            log.error(err + " - " + n + " failures in a row, auto-renewal PAUSED. Fix the config and press 'Refresh now'.");
        } else {
            log.error(err + " (attempt " + n + "/" + max + ", next try in " + backoffMs / 1000 + "s)");
        }
        fire();
    }

    private String expiryNote() {
        Jwt j = Jwt.parse(accessToken);
        Long exp = j != null ? j.exp() : null;
        if (exp == null) return " (no exp claim; assuming " + config.get().fallbackTtlSeconds + "s lifetime)";
        long left = exp - clock.millis() / 1000;
        return " (expires in " + left + "s)";
    }

    private void fire() {
        for (Runnable r : listeners) {
            try {
                r.run();
            } catch (RuntimeException ignored) {
                // listeners must not break token handling
            }
        }
    }
}
