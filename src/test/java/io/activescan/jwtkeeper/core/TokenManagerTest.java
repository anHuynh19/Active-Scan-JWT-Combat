package io.activescan.jwtkeeper.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static io.activescan.jwtkeeper.core.TestJwts.jwt;
import static org.junit.jupiter.api.Assertions.*;

class TokenManagerTest {

    /** Mutable clock for tests. */
    static final class FakeClock extends Clock {
        final AtomicLong millis = new AtomicLong(1_000_000_000_000L);
        @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(java.time.ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(millis.get()); }
        @Override public long millis() { return millis.get(); }
        long sec() { return millis.get() / 1000; }
        void advance(long seconds) { millis.addAndGet(seconds * 1000); }
    }

    /** Fake auth server: every refresh issues a new 5-minute token. */
    static final class FakeFlows implements TokenManager.Flows {
        final FakeClock clock;
        final AtomicInteger refreshes = new AtomicInteger();
        final AtomicInteger logins = new AtomicInteger();
        final AtomicInteger loginAttempts = new AtomicInteger();
        final List<String> refreshTokensSeen = new ArrayList<>();
        volatile boolean refreshWorks = true;
        volatile boolean loginWorks = true;
        volatile boolean hasLogin = true;
        volatile long delayMs = 0;

        FakeFlows(FakeClock clock) { this.clock = clock; }

        @Override public boolean hasRefresh() { return true; }
        @Override public boolean hasLogin() { return hasLogin; }

        @Override
        public TokenManager.TokenPair refresh(String rt, String at) throws TokenManager.FlowException {
            sleep();
            synchronized (refreshTokensSeen) { refreshTokensSeen.add(rt); }
            if (!refreshWorks) throw new TokenManager.FlowException("HTTP 401");
            int n = refreshes.incrementAndGet();
            return new TokenManager.TokenPair(jwt("alice", clock.sec() + 300 + n), null);
        }

        @Override
        public TokenManager.TokenPair login() throws TokenManager.FlowException {
            sleep();
            loginAttempts.incrementAndGet();
            if (!loginWorks) throw new TokenManager.FlowException("HTTP 403");
            int n = logins.incrementAndGet();
            return new TokenManager.TokenPair(jwt("alice", clock.sec() + 300 + 1000 + n), "rt-login-" + n);
        }

        private void sleep() {
            if (delayMs > 0) {
                try { Thread.sleep(delayMs); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
        }
    }

    private final FakeClock clock = new FakeClock();
    private final FakeFlows flows = new FakeFlows(clock);
    private final Config config = new Config();
    private final TokenManager tm = new TokenManager(() -> config, flows, new KeeperLog(), clock);

    @Test
    void firstCallObtainsTokenAndCachesIt() {
        tm.seed(null, "rt-1", 0);
        String t1 = tm.getValidAccessToken();
        assertNotNull(t1);
        assertEquals(t1, tm.getValidAccessToken());
        assertEquals(1, flows.refreshes.get());
        assertEquals("rt-1", flows.refreshTokensSeen.get(0));
    }

    @Test
    void refreshesProactivelyBeforeExp() {
        tm.seed(null, "rt-1", 0);
        String t1 = tm.getValidAccessToken();
        clock.advance(200); // 301s token, skew 60 -> still fine
        assertEquals(t1, tm.getValidAccessToken());
        clock.advance(45);  // now inside the skew window
        String t2 = tm.getValidAccessToken();
        assertNotEquals(t1, t2);
        assertEquals(2, flows.refreshes.get());
    }

    @Test
    void singleFlightUnderConcurrency() throws Exception {
        flows.delayMs = 150;
        tm.seed(null, "rt-1", 0);
        int threads = 40;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<String>> results = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            results.add(pool.submit(() -> { start.await(); return tm.getValidAccessToken(); }));
        }
        start.countDown();
        Set<String> distinct = ConcurrentHashMap.newKeySet();
        for (Future<String> f : results) distinct.add(f.get(10, TimeUnit.SECONDS));
        pool.shutdown();
        assertEquals(1, flows.refreshes.get(), "only one refresh for 40 concurrent callers");
        assertEquals(1, distinct.size());
    }

    @Test
    void rejectionRenewsOnceForConcurrentRequests() throws Exception {
        tm.seed(null, "rt-1", 0);
        String t1 = tm.getValidAccessToken();
        clock.advance(config.minRefreshIntervalSeconds + 1);
        flows.delayMs = 100;
        ExecutorService pool = Executors.newFixedThreadPool(10);
        List<Future<String>> res = new ArrayList<>();
        for (int i = 0; i < 10; i++) res.add(pool.submit(() -> tm.onTokenRejected(t1)));
        Set<String> distinct = ConcurrentHashMap.newKeySet();
        for (Future<String> f : res) distinct.add(f.get(10, TimeUnit.SECONDS));
        pool.shutdown();
        assertEquals(2, flows.refreshes.get(), "initial + exactly one renewal");
        assertEquals(1, distinct.size());
        assertFalse(distinct.contains(t1));
    }

    @Test
    void freshTokenRejectedIsNotRefreshed() {
        tm.seed(null, "rt-1", 0);
        String t1 = tm.getValidAccessToken();
        clock.advance(2);
        assertEquals(t1, tm.onTokenRejected(t1), "authz denial on a brand-new token must not trigger refresh");
        assertEquals(1, flows.refreshes.get());
    }

    @Test
    void fallsBackToLoginAndStoresNewRefreshToken() {
        tm.seed(null, "rt-old", 0);
        flows.refreshWorks = false;
        String t = tm.getValidAccessToken();
        assertNotNull(t);
        assertEquals(1, flows.logins.get());
        assertEquals("rt-login-1", tm.refreshToken());
        flows.refreshWorks = true;
        clock.advance(2000);
        tm.getValidAccessToken();
        assertEquals("rt-login-1", flows.refreshTokensSeen.get(flows.refreshTokensSeen.size() - 1));
    }

    @Test
    void circuitBreakerStopsHammering() {
        flows.refreshWorks = false;
        flows.loginWorks = false;
        config.maxConsecutiveFailures = 3;
        for (int i = 0; i < 20; i++) {
            tm.getValidAccessToken();
            clock.advance(120); // past any backoff
        }
        assertEquals(3, flows.loginAttempts.get(), "stops after 3 failed attempts");
        assertEquals(3, flows.refreshTokensSeen.size(), "stops refresh attempts too");
        assertTrue(tm.snapshot().circuitOpen());
        flows.loginWorks = true;
        assertNotNull(tm.forceLoginNow());
        assertFalse(tm.snapshot().circuitOpen());
    }

    @Test
    void backoffBetweenFailures() {
        flows.refreshWorks = false;
        flows.hasLogin = false;
        tm.getValidAccessToken();
        tm.getValidAccessToken();
        tm.getValidAccessToken();
        assertEquals(1, flows.refreshTokensSeen.size(), "no retry storm during backoff");
        clock.advance(3);
        tm.getValidAccessToken();
        assertEquals(2, flows.refreshTokensSeen.size());
    }

    @Test
    void smartReplaceKeepsTamperedTokens() {
        tm.seed(null, "rt", 0);
        String ours = tm.getValidAccessToken();
        assertTrue(tm.shouldReplace(ours, Config.ReplaceMode.SMART));
        assertTrue(tm.shouldReplace(jwt("alice", 123), Config.ReplaceMode.SMART), "stale browser token of same session");
        assertFalse(tm.shouldReplace(jwt("none", "alice", 123, ""), Config.ReplaceMode.SMART));
        assertFalse(tm.shouldReplace(jwt("admin", 123), Config.ReplaceMode.SMART));
        assertFalse(tm.shouldReplace(ours + "'", Config.ReplaceMode.SMART), "SQLi payload appended");
        // Signature bit-flip on our token (same header.payload, altered signature)
        String flippedSig = ours.substring(0, ours.lastIndexOf('.') + 1) + "dGFtcGVyZWRzaWc";
        assertFalse(tm.shouldReplace(flippedSig, Config.ReplaceMode.SMART), "tampered signature on current token");
        // Signature bit-flip on an older token we issued earlier
        clock.advance(400);
        String second = tm.getValidAccessToken();
        assertNotEquals(ours, second);
        assertTrue(tm.shouldReplace(ours, Config.ReplaceMode.SMART), "unmodified earlier issued token still replaced");
        assertFalse(tm.shouldReplace(flippedSig, Config.ReplaceMode.SMART), "tampered signature on earlier issued token");
        // Claim escalation / header injection / exp extension
        assertFalse(tm.shouldReplace(TestJwts.jwtWithExtraClaim("alice", "\"role\":\"admin\"", 123, "sig12345"), Config.ReplaceMode.SMART));
        assertFalse(tm.shouldReplace(TestJwts.jwtWithExtraHeader("\"jku\":\"https://evil/jwks\"", "alice", 123, "sig12345"), Config.ReplaceMode.SMART));
        assertFalse(tm.shouldReplace(jwt("alice", 9_999_999_999L), Config.ReplaceMode.SMART), "extended exp");
        assertTrue(tm.shouldReplace(ours + "'", Config.ReplaceMode.ALWAYS));
    }

    @Test
    void opaqueTokensUseFallbackTtl() {
        TokenManager.Flows opaque = new TokenManager.Flows() {
            int n;
            public boolean hasRefresh() { return true; }
            public boolean hasLogin() { return false; }
            public TokenManager.TokenPair refresh(String r, String a) { return new TokenManager.TokenPair("opaque-" + (++n), null); }
            public TokenManager.TokenPair login() { return null; }
        };
        config.fallbackTtlSeconds = 120;
        config.refreshSkewSeconds = 20;
        TokenManager m = new TokenManager(() -> config, opaque, new KeeperLog(), clock);
        assertEquals("opaque-1", m.getValidAccessToken());
        clock.advance(90);
        assertEquals("opaque-1", m.getValidAccessToken());
        clock.advance(15);
        assertEquals("opaque-2", m.getValidAccessToken());
    }
}
