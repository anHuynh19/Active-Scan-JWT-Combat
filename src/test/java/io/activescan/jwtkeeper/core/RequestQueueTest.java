package io.activescan.jwtkeeper.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class RequestQueueTest {

    static final class MutableClock extends Clock {
        final AtomicLong ms = new AtomicLong(1_000_000_000_000L);
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(ms.get()); }
        @Override public long millis() { return ms.get(); }
        void advanceMillis(long delta) { ms.addAndGet(delta); }
    }

    @Test
    void disabledPassesThroughImmediately() {
        Config c = new Config();
        c.queueEnabled = false;
        RequestQueue q = new RequestQueue(() -> c, new KeeperLog(), Clock.systemUTC());
        assertFalse(q.acquire(1));
        assertEquals(0, q.snapshot().inFlight());
        assertEquals(0, q.snapshot().dispatched());
    }

    @Test
    void serialQueueLimitsConcurrencyToOne() throws Exception {
        Config c = new Config();
        c.queueEnabled = true;
        c.queueMaxConcurrent = 1;
        c.queueDelayMs = 0;
        RequestQueue q = new RequestQueue(() -> c, new KeeperLog(), Clock.systemUTC());

        AtomicInteger current = new AtomicInteger();
        AtomicInteger maxObserved = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();
        for (int i = 1; i <= 8; i++) {
            final int id = i;
            futures.add(pool.submit(() -> {
                start.await();
                assertTrue(q.acquire(id));
                try {
                    int n = current.incrementAndGet();
                    maxObserved.accumulateAndGet(n, Math::max);
                    Thread.sleep(25);
                } finally {
                    current.decrementAndGet();
                    q.release(id);
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) f.get(10, TimeUnit.SECONDS);
        pool.shutdown();

        assertEquals(1, maxObserved.get(), "never more than 1 request in flight");
        assertEquals(0, q.snapshot().inFlight());
        assertEquals(8, q.snapshot().dispatched());
    }

    @Test
    void boundedConcurrencyRespectsLimit() throws Exception {
        Config c = new Config();
        c.queueEnabled = true;
        c.queueMaxConcurrent = 3;
        c.queueDelayMs = 0;
        RequestQueue q = new RequestQueue(() -> c, new KeeperLog(), Clock.systemUTC());

        AtomicInteger current = new AtomicInteger();
        AtomicInteger maxObserved = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(10);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();
        for (int i = 1; i <= 10; i++) {
            final int id = i;
            futures.add(pool.submit(() -> {
                start.await();
                assertTrue(q.acquire(id));
                try {
                    int n = current.incrementAndGet();
                    maxObserved.accumulateAndGet(n, Math::max);
                    Thread.sleep(40);
                } finally {
                    current.decrementAndGet();
                    q.release(id);
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) f.get(10, TimeUnit.SECONDS);
        pool.shutdown();

        assertTrue(maxObserved.get() <= 3, "never exceeds maxConcurrent=3, saw " + maxObserved.get());
        assertTrue(maxObserved.get() >= 2, "allows concurrent requests up to limit");
        assertEquals(10, q.snapshot().dispatched());
    }

    @Test
    void delaySpacesOutConsecutiveRequests() {
        Config c = new Config();
        c.queueEnabled = true;
        c.queueMaxConcurrent = 1;
        c.queueDelayMs = 80;
        RequestQueue q = new RequestQueue(() -> c, new KeeperLog(), Clock.systemUTC());

        long t0 = System.nanoTime();
        for (int i = 1; i <= 3; i++) {
            assertTrue(q.acquire(i));
            q.release(i);
        }
        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        assertTrue(elapsedMs >= 140, "expected >=140ms across 3 delayed requests, got " + elapsedMs + "ms");
    }

    @Test
    void stuckLeaseAutoExpiresSoQueueNeverDeadlocks() throws Exception {
        MutableClock clock = new MutableClock();
        Config c = new Config();
        c.queueEnabled = true;
        c.queueMaxConcurrent = 1;
        c.queueDelayMs = 0;
        c.queueLeaseTimeoutSeconds = 5;
        RequestQueue q = new RequestQueue(() -> c, new KeeperLog(), clock);

        // Acquire slot 1 and never call release(1) (simulates a dropped/cancelled request)
        assertTrue(q.acquire(1));
        assertEquals(1, q.snapshot().inFlight());

        ExecutorService pool = Executors.newSingleThreadExecutor();
        Future<Boolean> second = pool.submit(() -> q.acquire(2));

        // Wait briefly until thread 2 is queued
        long deadline = System.currentTimeMillis() + 2000;
        while (q.snapshot().waiting() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10);
        assertEquals(1, q.snapshot().waiting());

        // Advance clock past lease timeout -> thread 2 auto-prunes stuck slot 1 and acquires!
        clock.advanceMillis(6000);
        assertTrue(second.get(5, TimeUnit.SECONDS));
        assertEquals(1, q.snapshot().expiredLeases());
        q.release(2);
        pool.shutdown();
    }

    @Test
    void disablingOrFlushingImmediatelyUnblocksWaiters() throws Exception {
        Config c = new Config();
        c.queueEnabled = true;
        c.queueMaxConcurrent = 1;
        c.queueDelayMs = 0;
        RequestQueue q = new RequestQueue(() -> c, new KeeperLog(), Clock.systemUTC());

        assertTrue(q.acquire(1));
        ExecutorService pool = Executors.newFixedThreadPool(2);
        Future<Boolean> waiter = pool.submit(() -> q.acquire(2));
        long deadline = System.currentTimeMillis() + 2000;
        while (q.snapshot().waiting() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10);

        // Flush unblocks waiter and grants it the slot
        q.flush();
        assertTrue(waiter.get(3, TimeUnit.SECONDS));

        // Now queue another waiter and disable queue -> returns false immediately
        Future<Boolean> waiter2 = pool.submit(() -> q.acquire(3));
        deadline = System.currentTimeMillis() + 2000;
        while (q.snapshot().waiting() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10);
        c.queueEnabled = false;
        q.onConfigChanged();
        assertFalse(waiter2.get(3, TimeUnit.SECONDS));

        q.dispose();
        pool.shutdown();
    }
}
