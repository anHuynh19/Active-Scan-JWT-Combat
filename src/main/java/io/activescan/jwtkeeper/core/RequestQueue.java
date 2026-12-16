package io.activescan.jwtkeeper.core;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * Fair FIFO request queue &amp; throttler for outgoing HTTP requests.
 *
 * <ul>
 *   <li>Limits in-flight concurrency ({@code queueMaxConcurrent}, 1 = strict one-at-a-time queue).</li>
 *   <li>Optional delay between requests ({@code queueDelayMs}) to avoid rate limits / WAF blocks.</li>
 *   <li>Lease-based timeout ({@code queueLeaseTimeoutSeconds}) so dropped/cancelled requests can never deadlock the queue.</li>
 *   <li>Instantly unblocks waiting threads when disabled, flushed, or disposed.</li>
 * </ul>
 */
public final class RequestQueue {

    /** Live metrics snapshot for the UI. */
    public record Snapshot(boolean enabled, int inFlight, int maxConcurrent, int waiting,
                           long dispatched, long expiredLeases) {}

    private static final class Waiter {
        final Condition cond;
        boolean cancelled;
        Waiter(Condition cond) { this.cond = cond; }
    }

    private final Supplier<Config> config;
    private final KeeperLog log;
    private final Clock clock;

    private final ReentrantLock lock = new ReentrantLock(true);
    private final Map<Integer, Long> activeLeases = new LinkedHashMap<>();
    private final Deque<Waiter> waiters = new ArrayDeque<>();
    private long nextDispatchAtMillis = 0;
    private volatile boolean disposed = false;

    private final AtomicLong dispatched = new AtomicLong();
    private final AtomicLong expiredLeases = new AtomicLong();

    public RequestQueue(Supplier<Config> config, KeeperLog log, Clock clock) {
        this.config = config;
        this.log = log;
        this.clock = clock;
    }

    /**
     * Waits in FIFO order for a slot and pacing delay, then records an active lease for {@code messageId}.
     *
     * @return {@code true} if a lease was acquired (caller must later call {@link #release(int)});
     *         {@code false} if queueing is disabled, disposed, or the thread was interrupted.
     */
    public boolean acquire(int messageId) {
        if (disposed || !config.get().queueEnabled) return false;

        lock.lock();
        try {
            Config cur = config.get();
            if (disposed || !cur.queueEnabled) return false;
            pruneExpiredLocked(clock.millis(), cur);

            int max = Math.max(1, cur.queueMaxConcurrent);
            long now = clock.millis();
            if (waiters.isEmpty() && activeLeases.size() < max && now >= nextDispatchAtMillis) {
                grantLocked(messageId, now, cur);
                return true;
            }

            Waiter me = new Waiter(lock.newCondition());
            waiters.addLast(me);
            try {
                while (true) {
                    cur = config.get();
                    if (disposed || !cur.queueEnabled || me.cancelled) {
                        waiters.remove(me);
                        signalHeadLocked();
                        return false;
                    }
                    now = clock.millis();
                    pruneExpiredLocked(now, cur);
                    max = Math.max(1, cur.queueMaxConcurrent);

                    if (waiters.peekFirst() == me && activeLeases.size() < max) {
                        long waitMs = nextDispatchAtMillis - now;
                        if (waitMs <= 0) {
                            waiters.removeFirst();
                            grantLocked(messageId, now, cur);
                            return true;
                        }
                        me.cond.await(Math.min(waitMs, 500L), TimeUnit.MILLISECONDS);
                    } else {
                        long waitMs = nextLeaseExpiryWaitMsLocked(now, cur);
                        me.cond.await(Math.min(waitMs, 500L), TimeUnit.MILLISECONDS);
                    }
                }
            } catch (InterruptedException e) {
                waiters.remove(me);
                signalHeadLocked();
                Thread.currentThread().interrupt();
                return false;
            }
        } finally {
            lock.unlock();
        }
    }

    /** Releases the slot held by {@code messageId} and wakes the next queued request. Safe to call multiple times. */
    public void release(int messageId) {
        lock.lock();
        try {
            if (activeLeases.remove(messageId) != null) {
                Config cur = config.get();
                long now = clock.millis();
                int delayMs = Math.max(0, cur.queueDelayMs);
                // For strict serial queueing (maxConcurrent == 1), enforce the cool-down after response completion.
                if (delayMs > 0 && cur.queueMaxConcurrent <= 1) {
                    nextDispatchAtMillis = Math.max(nextDispatchAtMillis, now + delayMs);
                }
                signalHeadLocked();
            }
        } finally {
            lock.unlock();
        }
    }

    /** Call after settings change so waiting threads immediately see updated limits/delays or disable state. */
    public void onConfigChanged() {
        lock.lock();
        try {
            Config cur = config.get();
            if (!cur.queueEnabled) {
                activeLeases.clear();
                nextDispatchAtMillis = 0;
            } else {
                long now = clock.millis();
                pruneExpiredLocked(now, cur);
                nextDispatchAtMillis = Math.min(nextDispatchAtMillis, now + Math.max(0, cur.queueDelayMs));
            }
            signalAllLocked();
        } finally {
            lock.unlock();
        }
    }

    /** Manually clears all tracked in-flight slots and wakes queued requests. */
    public void flush() {
        lock.lock();
        try {
            int cleared = activeLeases.size();
            activeLeases.clear();
            nextDispatchAtMillis = 0;
            signalAllLocked();
            if (cleared > 0) log.info("Request queue flushed (" + cleared + " active slot(s) released).");
        } finally {
            lock.unlock();
        }
    }

    /** Unblocks all waiting threads cleanly on extension unload. */
    public void dispose() {
        disposed = true;
        lock.lock();
        try {
            activeLeases.clear();
            nextDispatchAtMillis = 0;
            for (Waiter w : waiters) w.cancelled = true;
            signalAllLocked();
        } finally {
            lock.unlock();
        }
    }

    public Snapshot snapshot() {
        Config cur = config.get();
        lock.lock();
        try {
            pruneExpiredLocked(clock.millis(), cur);
            return new Snapshot(cur.queueEnabled, activeLeases.size(), Math.max(1, cur.queueMaxConcurrent),
                    waiters.size(), dispatched.get(), expiredLeases.get());
        } finally {
            lock.unlock();
        }
    }

    // ------------------------------------------------------------------ internals (lock held)

    private void grantLocked(int messageId, long now, Config cur) {
        activeLeases.put(messageId, now);
        int delayMs = Math.max(0, cur.queueDelayMs);
        if (delayMs > 0) {
            nextDispatchAtMillis = Math.max(now, nextDispatchAtMillis) + delayMs;
        }
        dispatched.incrementAndGet();
        if (!waiters.isEmpty() && activeLeases.size() < Math.max(1, cur.queueMaxConcurrent)) {
            signalHeadLocked();
        }
    }

    private void pruneExpiredLocked(long now, Config cur) {
        if (activeLeases.isEmpty()) return;
        long timeoutMs = Math.max(5, cur.queueLeaseTimeoutSeconds) * 1000L;
        int expiredNow = 0;
        Iterator<Map.Entry<Integer, Long>> it = activeLeases.entrySet().iterator();
        while (it.hasNext()) {
            if (now - it.next().getValue() >= timeoutMs) {
                it.remove();
                expiredNow++;
            }
        }
        if (expiredNow > 0) {
            long total = expiredLeases.addAndGet(expiredNow);
            if (total <= 5 || total % 25 == 0) {
                log.warn("Request queue auto-released " + expiredNow + " timed-out slot(s) after "
                        + Math.max(5, cur.queueLeaseTimeoutSeconds) + "s without a response.");
            }
            signalHeadLocked();
        }
    }

    private long nextLeaseExpiryWaitMsLocked(long now, Config cur) {
        if (activeLeases.isEmpty()) return 250L;
        long timeoutMs = Math.max(5, cur.queueLeaseTimeoutSeconds) * 1000L;
        long oldest = activeLeases.values().iterator().next();
        return Math.max(50L, (oldest + timeoutMs) - now);
    }

    private void signalHeadLocked() {
        Waiter head = waiters.peekFirst();
        if (head != null) head.cond.signal();
    }

    private void signalAllLocked() {
        for (Waiter w : waiters) w.cond.signal();
    }
}
