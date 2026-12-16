package io.activescan.jwtkeeper.core;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class ScanQueueTest {

    static final class FakeClock extends Clock {
        final AtomicLong ms = new AtomicLong(1_000_000_000_000L);
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return Instant.ofEpochMilli(ms.get()); }
        @Override public long millis() { return ms.get(); }
        void advanceSec(long s) { ms.addAndGet(s * 1000L); }
    }

    static final class FakeHandle implements ScanQueue.ScanHandle {
        int requests;
        int errors;
        int insertionPoints;
        int issues;
        String status = "Auditing";
        boolean deleted;
        boolean throwOnPoll;

        @Override public int requestCount() { check(); return requests; }
        @Override public int errorCount() { check(); return errors; }
        @Override public int insertionPointCount() { check(); return insertionPoints; }
        @Override public int issueCount() { check(); return issues; }
        @Override public String statusMessage() { check(); return status; }
        @Override public void delete() { deleted = true; }
        private void check() { if (throwOnPoll) throw new RuntimeException("deleted externally"); }
    }

    private static ScanQueue.QueuedRequest req(String method, String path) {
        return new ScanQueue.QueuedRequest(method, "api.example.com", path, "https://api.example.com" + path, path);
    }

    @Test
    void sequentialScanOneAtATimeWithCooldown() {
        FakeClock clock = new FakeClock();
        Config cfg = new Config();
        cfg.scanMaxConcurrent = 1;
        cfg.scanDelaySeconds = 5;
        cfg.scanIdleCompleteSeconds = 30;

        List<FakeHandle> handles = new ArrayList<>();
        List<String> launchedPaths = new ArrayList<>();
        ScanQueue q = new ScanQueue(() -> cfg, item -> {
            launchedPaths.add(item.path());
            FakeHandle h = new FakeHandle();
            handles.add(h);
            return h;
        }, new KeeperLog(), clock, false);

        q.enqueue(List.of(req("GET", "/a"), req("POST", "/b"), req("GET", "/c")));
        assertEquals(3, q.snapshot().pending());

        // Start -> launches only #1
        q.start();
        q.tick();
        assertEquals(List.of("/a"), launchedPaths);
        assertEquals(1, q.snapshot().scanning());
        assertEquals(2, q.snapshot().pending());

        // Progress on #1 -> still scanning, #2 does not start yet
        handles.get(0).requests = 42;
        handles.get(0).issues = 2;
        clock.advanceSec(10);
        q.tick();
        assertEquals(List.of("/a"), launchedPaths);
        assertEquals(42, q.snapshot().items().get(0).requestCount());
        assertEquals(2, q.snapshot().totalIssues());

        // #1 explicitly finishes -> cooldown prevents #2 from starting immediately
        handles.get(0).status = "Audit finished";
        clock.advanceSec(2);
        q.tick();
        assertEquals(ScanQueue.Status.DONE, q.snapshot().items().get(0).status());
        assertEquals(List.of("/a"), launchedPaths, "cooldown 5s not yet elapsed");
        assertEquals(5, q.snapshot().cooldownRemainingSec());

        // After 5s cooldown -> #2 launches
        clock.advanceSec(5);
        q.tick();
        assertEquals(List.of("/a", "/b"), launchedPaths);
        assertEquals(ScanQueue.Status.SCANNING, q.snapshot().items().get(1).status());

        // #2 finishes via idle timeout (statusMessage stays empty like live Burp audits)
        handles.get(1).requests = 15;
        handles.get(1).status = "";
        clock.advanceSec(2);
        q.tick();
        clock.advanceSec(30);
        q.tick();
        assertEquals(ScanQueue.Status.DONE, q.snapshot().items().get(1).status());

        // After cooldown -> #3 launches; finishes -> queue stops running automatically
        clock.advanceSec(5);
        q.tick();
        assertEquals(List.of("/a", "/b", "/c"), launchedPaths);
        handles.get(2).requests = 10;
        handles.get(2).status = "finished";
        clock.advanceSec(1);
        q.tick();
        q.tick();
        assertFalse(q.snapshot().running(), "stops running once all items finish");
        assertEquals(3, q.snapshot().done());
    }

    @Test
    void deduplicatesActiveEntriesAndSupportsConcurrencyLimit() {
        FakeClock clock = new FakeClock();
        Config cfg = new Config();
        cfg.scanMaxConcurrent = 2;
        cfg.scanDelaySeconds = 0;
        cfg.scanDeduplicate = true;

        List<String> launched = new ArrayList<>();
        ScanQueue q = new ScanQueue(() -> cfg, item -> {
            launched.add(item.path());
            return new FakeHandle();
        }, new KeeperLog(), clock, false);

        ScanQueue.EnqueueResult r1 = q.enqueue(List.of(req("GET", "/a"), req("GET", "/a"), req("GET", "/b"), req("GET", "/c")));
        assertEquals(3, r1.added());
        assertEquals(1, r1.duplicatesSkipped());

        q.start();
        q.tick();
        assertEquals(List.of("/a", "/b"), launched, "launches up to maxConcurrent=2");
        assertEquals(2, q.snapshot().scanning());
        assertEquals(1, q.snapshot().pending());
    }

    @Test
    void skipPauseMoveRequeueAndAutoDeleteWork() {
        FakeClock clock = new FakeClock();
        Config cfg = new Config();
        cfg.scanMaxConcurrent = 1;
        cfg.scanDelaySeconds = 0;
        cfg.scanDeleteFinishedTasks = true;

        List<FakeHandle> handles = new ArrayList<>();
        ScanQueue q = new ScanQueue(() -> cfg, item -> {
            FakeHandle h = new FakeHandle();
            handles.add(h);
            return h;
        }, new KeeperLog(), clock, false);

        q.enqueue(List.of(req("GET", "/1"), req("GET", "/2"), req("GET", "/3")));
        // Move /3 up before /2
        int id3 = q.snapshot().items().get(2).id();
        q.moveUp(id3);
        assertEquals("/3", q.snapshot().items().get(1).path());

        q.start();
        q.tick();
        assertEquals(1, handles.size());

        // Skip /1 -> deletes Burp handle, advances straight to /3
        q.skipActive();
        q.tick();
        assertTrue(handles.get(0).deleted);
        assertEquals(ScanQueue.Status.SKIPPED, q.snapshot().items().get(0).status());
        assertEquals(ScanQueue.Status.SCANNING, q.snapshot().items().get(1).status());
        assertEquals(2, handles.size());

        // Pause -> /3 completes and deletes its Dashboard task, /2 stays PENDING
        q.pause();
        handles.get(1).requests = 5;
        handles.get(1).status = "Audit finished";
        clock.advanceSec(1);
        q.tick();
        assertTrue(handles.get(1).deleted);
        assertEquals(ScanQueue.Status.DONE, q.snapshot().items().get(1).status());
        assertEquals(ScanQueue.Status.PENDING, q.snapshot().items().get(2).status());
        assertEquals(2, handles.size(), "paused queue must not launch /2");

        // Re-queue /1 back to PENDING
        int id1 = q.snapshot().items().get(0).id();
        q.requeue(Set.of(id1));
        assertEquals(ScanQueue.Status.PENDING, q.snapshot().items().get(0).status());

        // Clear finished removes /3 (DONE) only
        q.clearFinished();
        assertEquals(2, q.snapshot().items().size());
    }

    @Test
    void failedLaunchDoesNotStallQueue() {
        FakeClock clock = new FakeClock();
        Config cfg = new Config();
        cfg.scanMaxConcurrent = 1;
        cfg.scanDelaySeconds = 0;

        ScanQueue q = new ScanQueue(() -> cfg, item -> {
            if ("/bad".equals(item.path())) throw new IllegalStateException("bad request");
            return new FakeHandle();
        }, new KeeperLog(), clock, false);

        q.enqueue(List.of(req("GET", "/bad"), req("GET", "/good")));
        q.start();
        q.tick();

        assertEquals(ScanQueue.Status.FAILED, q.snapshot().items().get(0).status());
        assertEquals("bad request", q.snapshot().items().get(0).detail());
        assertEquals(ScanQueue.Status.SCANNING, q.snapshot().items().get(1).status());
    }
}
