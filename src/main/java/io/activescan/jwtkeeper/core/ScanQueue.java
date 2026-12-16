package io.activescan.jwtkeeper.core;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * Sequential / bounded-concurrency Active Scan job queue.
 *
 * <p>Users enqueue requests (from Proxy history, Site map, Repeater, etc.) and this queue
 * launches Burp Suite Pro Active Audits one-by-one (or up to {@code scanMaxConcurrent} at a time),
 * polling each audit until it completes before starting the next.
 */
public final class ScanQueue {

    public enum Status {
        PENDING("Pending"),
        SCANNING("Scanning"),
        DONE("Done"),
        SKIPPED("Skipped"),
        FAILED("Failed");

        private final String label;
        Status(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    /** Abstraction over Burp's Montoya {@code Audit} handle so the queue can be unit-tested. */
    public interface ScanHandle {
        int requestCount();
        int errorCount();
        int insertionPointCount();
        int issueCount();
        String statusMessage();
        void delete();
    }

    /** Launches an active scan for a queued item. */
    @FunctionalInterface
    public interface ScanLauncher {
        ScanHandle startActiveScan(QueuedRequest item) throws Exception;
    }

    /** Input describing a request to enqueue. {@code payload} holds the Burp request object. */
    public record QueuedRequest(String method, String host, String path, String url, Object payload) {}

    /** Result of enqueueing a batch of requests. */
    public record EnqueueResult(int added, int duplicatesSkipped) {}

    /** Immutable view of one item in the queue for the UI table. */
    public record ItemView(int id, Status status, String method, String host, String path, String url,
                           int requestCount, int errorCount, int issueCount, String detail) {}

    /** Immutable summary of the whole queue. */
    public record Snapshot(boolean running, int pending, int scanning, int done, int skipped, int failed,
                           int totalIssues, int maxConcurrent, long cooldownRemainingSec, List<ItemView> items) {}

    private static final class Entry {
        final int id;
        final QueuedRequest req;
        Status status = Status.PENDING;
        int requestCount;
        int errorCount;
        int insertionPointCount;
        int issueCount;
        String detail = "";
        long startedAtMillis;
        long lastActivityAtMillis;
        ScanHandle handle;

        Entry(int id, QueuedRequest req) {
            this.id = id;
            this.req = req;
        }

        String dedupKey() {
            return (req.method() == null ? "" : req.method().toUpperCase(Locale.ROOT)) + " "
                    + (req.url() == null ? "" : req.url());
        }

        ItemView view() {
            return new ItemView(id, status, req.method(), req.host(), req.path(), req.url(),
                    requestCount, errorCount, issueCount, detail);
        }
    }

    private final Supplier<Config> config;
    private final ScanLauncher launcher;
    private final KeeperLog log;
    private final Clock clock;

    private final Object lock = new Object();
    private final AtomicInteger nextId = new AtomicInteger(1);
    private final List<Entry> entries = new ArrayList<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

    private boolean running = false;
    private long nextLaunchAtMillis = 0;

    private final ScheduledExecutorService poller;

    public ScanQueue(Supplier<Config> config, ScanLauncher launcher, KeeperLog log, Clock clock) {
        this(config, launcher, log, clock, true);
    }

    /** Package-private constructor allowing tests to drive {@link #tick()} deterministically without a background timer. */
    ScanQueue(Supplier<Config> config, ScanLauncher launcher, KeeperLog log, Clock clock, boolean autoPoll) {
        this.config = config;
        this.launcher = launcher;
        this.log = log;
        this.clock = clock;
        if (autoPoll) {
            this.poller = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "jwt-keeper-scan-queue");
                t.setDaemon(true);
                return t;
            });
            this.poller.scheduleWithFixedDelay(this::safeTick, 1, 1, TimeUnit.SECONDS);
        } else {
            this.poller = null;
        }
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }

    // ------------------------------------------------------------------ queue operations

    public EnqueueResult enqueue(List<QueuedRequest> requests) {
        if (requests == null || requests.isEmpty()) return new EnqueueResult(0, 0);
        boolean dedup = config.get().scanDeduplicate;
        int added = 0;
        int skipped = 0;
        synchronized (lock) {
            for (QueuedRequest r : requests) {
                if (r == null) continue;
                Entry candidate = new Entry(0, r);
                if (dedup && hasActiveKeyLocked(candidate.dedupKey())) {
                    skipped++;
                    continue;
                }
                entries.add(new Entry(nextId.getAndIncrement(), r));
                added++;
            }
        }
        if (added > 0) {
            log.info("Added " + added + " request(s) to Active Scan queue"
                    + (skipped > 0 ? " (" + skipped + " duplicate(s) skipped)" : "") + ".");
            fire();
            triggerAsyncTick();
        }
        return new EnqueueResult(added, skipped);
    }

    public void start() {
        synchronized (lock) {
            if (running) return;
            running = true;
            nextLaunchAtMillis = 0; // start immediately on user click
        }
        log.info("Active Scan queue started.");
        fire();
        triggerAsyncTick();
    }

    public void pause() {
        synchronized (lock) {
            if (!running) return;
            running = false;
        }
        log.info("Active Scan queue paused (active scan(s) will finish; no new scans will start).");
        fire();
    }

    /** Skips currently scanning item(s), deletes their Burp audit task, and immediately moves on if running. */
    public void skipActive() {
        List<ScanHandle> toDelete = new ArrayList<>();
        synchronized (lock) {
            for (Entry e : entries) {
                if (e.status == Status.SCANNING) {
                    e.status = Status.SKIPPED;
                    e.detail = "Skipped by user";
                    if (e.handle != null) {
                        toDelete.add(e.handle);
                        e.handle = null;
                    }
                }
            }
            nextLaunchAtMillis = 0;
        }
        deleteQuietly(toDelete);
        if (!toDelete.isEmpty()) log.info("Skipped " + toDelete.size() + " active scan(s).");
        fire();
        triggerAsyncTick();
    }

    public void moveUp(int id) {
        synchronized (lock) {
            int idx = indexOfLocked(id);
            if (idx > 0) {
                Entry cur = entries.get(idx);
                entries.set(idx, entries.get(idx - 1));
                entries.set(idx - 1, cur);
            }
        }
        fire();
    }

    public void moveDown(int id) {
        synchronized (lock) {
            int idx = indexOfLocked(id);
            if (idx >= 0 && idx < entries.size() - 1) {
                Entry cur = entries.get(idx);
                entries.set(idx, entries.get(idx + 1));
                entries.set(idx + 1, cur);
            }
        }
        fire();
    }

    public void requeue(Set<Integer> ids) {
        if (ids == null || ids.isEmpty()) return;
        synchronized (lock) {
            for (Entry e : entries) {
                if (ids.contains(e.id) && e.status != Status.SCANNING) {
                    e.status = Status.PENDING;
                    e.requestCount = 0;
                    e.errorCount = 0;
                    e.insertionPointCount = 0;
                    e.issueCount = 0;
                    e.detail = "";
                    e.startedAtMillis = 0;
                    e.lastActivityAtMillis = 0;
                    e.handle = null;
                }
            }
        }
        fire();
        triggerAsyncTick();
    }

    public void remove(Set<Integer> ids) {
        if (ids == null || ids.isEmpty()) return;
        List<ScanHandle> toDelete = new ArrayList<>();
        synchronized (lock) {
            entries.removeIf(e -> {
                if (!ids.contains(e.id)) return false;
                if (e.status == Status.SCANNING && e.handle != null) {
                    toDelete.add(e.handle);
                    e.handle = null;
                }
                return true;
            });
        }
        deleteQuietly(toDelete);
        fire();
        triggerAsyncTick();
    }

    public void clearFinished() {
        synchronized (lock) {
            entries.removeIf(e -> e.status == Status.DONE || e.status == Status.SKIPPED || e.status == Status.FAILED);
        }
        fire();
    }

    public void clearAll() {
        List<ScanHandle> toDelete = new ArrayList<>();
        synchronized (lock) {
            running = false;
            nextLaunchAtMillis = 0;
            for (Entry e : entries) {
                if (e.status == Status.SCANNING && e.handle != null) toDelete.add(e.handle);
            }
            entries.clear();
        }
        deleteQuietly(toDelete);
        fire();
    }

    public void dispose() {
        if (poller != null) poller.shutdownNow();
    }

    public Snapshot snapshot() {
        Config c = config.get();
        long now = clock.millis();
        synchronized (lock) {
            int pending = 0, scanning = 0, done = 0, skipped = 0, failed = 0, issues = 0;
            List<ItemView> views = new ArrayList<>(entries.size());
            for (Entry e : entries) {
                switch (e.status) {
                    case PENDING -> pending++;
                    case SCANNING -> scanning++;
                    case DONE -> done++;
                    case SKIPPED -> skipped++;
                    case FAILED -> failed++;
                }
                issues += e.issueCount;
                views.add(e.view());
            }
            long cooldown = (running && pending > 0 && nextLaunchAtMillis > now)
                    ? Math.max(0, (nextLaunchAtMillis - now + 999) / 1000)
                    : 0;
            return new Snapshot(running, pending, scanning, done, skipped, failed, issues,
                    Math.max(1, c.scanMaxConcurrent), cooldown, views);
        }
    }

    // ------------------------------------------------------------------ poll & dispatch loop

    /** Advances queue state once: polls running audits, marks completed ones, and starts next pending items. */
    public void tick() {
        Config c = config.get();
        long now = clock.millis();
        boolean changed = false;

        // 1) Poll currently scanning entries (outside lock while calling Burp Audit methods)
        List<Entry> active;
        synchronized (lock) {
            active = new ArrayList<>();
            for (Entry e : entries) {
                if (e.status == Status.SCANNING && e.handle != null) active.add(e);
            }
        }
        List<ScanHandle> handlesToDelete = new ArrayList<>();
        long idleMs = Math.max(5, c.scanIdleCompleteSeconds) * 1000L;
        long delayMs = Math.max(0, c.scanDelaySeconds) * 1000L;

        for (Entry e : active) {
            ScanHandle h = e.handle;
            if (h == null) continue;
            int rc, ec, ip, ic;
            String msg;
            try {
                rc = h.requestCount();
                ec = h.errorCount();
                ip = h.insertionPointCount();
                ic = h.issueCount();
                msg = h.statusMessage();
            } catch (RuntimeException ex) {
                // Audit task was manually deleted on the Burp Dashboard
                synchronized (lock) {
                    if (e.status == Status.SCANNING) {
                        e.status = Status.DONE;
                        e.detail = "Removed from Dashboard";
                        e.handle = null;
                        nextLaunchAtMillis = Math.max(nextLaunchAtMillis, now + delayMs);
                        changed = true;
                    }
                }
                continue;
            }

            synchronized (lock) {
                if (e.status != Status.SCANNING) continue;
                boolean progressed = rc != e.requestCount || ec != e.errorCount
                        || ip != e.insertionPointCount || ic != e.issueCount;
                if (progressed) {
                    e.requestCount = rc;
                    e.errorCount = ec;
                    e.insertionPointCount = ip;
                    e.issueCount = ic;
                    e.lastActivityAtMillis = now;
                    changed = true;
                }
                String cleanMsg = msg == null ? "" : msg.trim();
                if (!cleanMsg.equals(e.detail) && !cleanMsg.isEmpty()) {
                    e.detail = cleanMsg;
                    changed = true;
                }

                long elapsed = now - e.startedAtMillis;
                long idle = now - e.lastActivityAtMillis;
                boolean explicitFinish = isFinishedMessage(cleanMsg) && (rc > 0 || elapsed >= 5_000L);
                boolean idleFinish = (rc > 0 && idle >= idleMs)
                        || (rc == 0 && ip == 0 && elapsed >= Math.max(idleMs, 15_000L));

                if (explicitFinish || idleFinish) {
                    e.status = Status.DONE;
                    if (cleanMsg.isEmpty() || !explicitFinish) {
                        e.detail = rc > 0
                                ? "Completed (" + rc + " reqs, " + ic + " issues)"
                                : "Completed (0 requests / no insertion points)";
                    }
                    if (c.scanDeleteFinishedTasks) handlesToDelete.add(h);
                    e.handle = null;
                    nextLaunchAtMillis = Math.max(nextLaunchAtMillis, now + delayMs);
                    changed = true;
                    log.info("Active scan finished: " + e.req.method() + " " + e.req.path()
                            + " (" + rc + " requests, " + ic + " issues)");
                }
            }
        }
        deleteQuietly(handlesToDelete);

        // 2) Launch pending items up to scanMaxConcurrent
        int max = Math.max(1, c.scanMaxConcurrent);
        while (true) {
            Entry toStart = null;
            synchronized (lock) {
                if (!running) break;
                int scanningCount = 0;
                for (Entry e : entries) {
                    if (e.status == Status.SCANNING) scanningCount++;
                }
                if (scanningCount >= max) break;
                for (Entry e : entries) {
                    if (e.status == Status.PENDING) {
                        toStart = e;
                        break;
                    }
                }
                if (toStart == null) {
                    if (scanningCount == 0 && running) {
                        running = false;
                        nextLaunchAtMillis = 0;
                        changed = true;
                        log.info("Active Scan queue completed all queued requests.");
                    }
                    break;
                }
                if (now < nextLaunchAtMillis) break;
                toStart.status = Status.SCANNING;
                toStart.startedAtMillis = now;
                toStart.lastActivityAtMillis = now;
                toStart.detail = "Starting...";
                changed = true;
            }

            // Launch outside lock so Burp's startAudit / JWT refresh never blocks UI reads.
            try {
                ScanHandle handle = launcher.startActiveScan(toStart.req);
                synchronized (lock) {
                    if (toStart.status == Status.SCANNING) {
                        toStart.handle = handle;
                        toStart.detail = "Scanning";
                        if (max > 1 && delayMs > 0) {
                            nextLaunchAtMillis = Math.max(nextLaunchAtMillis, clock.millis() + delayMs);
                        }
                    } else if (handle != null) {
                        // User cancelled/skipped while launching
                        deleteQuietly(List.of(handle));
                    }
                }
                log.info("Started active scan #" + toStart.id + ": " + toStart.req.method() + " " + toStart.req.url());
                changed = true;
            } catch (Exception ex) {
                synchronized (lock) {
                    toStart.status = Status.FAILED;
                    toStart.detail = ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage();
                    toStart.handle = null;
                }
                log.error("Failed to start active scan #" + toStart.id + " (" + toStart.req.url() + "): " + toStart.detail);
                changed = true;
            }
        }

        if (changed) fire();
    }

    // ------------------------------------------------------------------ internals

    private void safeTick() {
        try {
            tick();
        } catch (RuntimeException e) {
            log.error("Scan queue poll error: " + e.getMessage());
        }
    }

    private void triggerAsyncTick() {
        if (poller != null && !poller.isShutdown()) {
            poller.execute(this::safeTick);
        }
    }

    private boolean hasActiveKeyLocked(String key) {
        for (Entry e : entries) {
            if ((e.status == Status.PENDING || e.status == Status.SCANNING) && e.dedupKey().equals(key)) {
                return true;
            }
        }
        return false;
    }

    private int indexOfLocked(int id) {
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i).id == id) return i;
        }
        return -1;
    }

    private static boolean isFinishedMessage(String msg) {
        if (msg == null || msg.isBlank()) return false;
        String lower = msg.toLowerCase(Locale.ROOT);
        return lower.contains("finished") || lower.contains("complete");
    }

    private static void deleteQuietly(List<ScanHandle> handles) {
        for (ScanHandle h : handles) {
            try {
                h.delete();
            } catch (RuntimeException ignored) {
                // already deleted on Burp Dashboard
            }
        }
    }

    private void fire() {
        for (Runnable r : listeners) {
            try {
                r.run();
            } catch (RuntimeException ignored) {
                // listener error must not break scan queue
            }
        }
    }
}
