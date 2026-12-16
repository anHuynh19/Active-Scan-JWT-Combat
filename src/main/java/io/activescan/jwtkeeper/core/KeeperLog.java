package io.activescan.jwtkeeper.core;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** Small log fan-out: Burp output pane + the extension's Log tab. */
public final class KeeperLog {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private final List<Consumer<String>> sinks = new CopyOnWriteArrayList<>();

    public void addSink(Consumer<String> sink) {
        sinks.add(sink);
    }

    public void info(String msg) {
        emit("INFO ", msg);
    }

    public void warn(String msg) {
        emit("WARN ", msg);
    }

    public void error(String msg) {
        emit("ERROR", msg);
    }

    private void emit(String level, String msg) {
        String line = LocalTime.now().format(TS) + " [" + level + "] " + msg;
        for (Consumer<String> s : sinks) {
            try {
                s.accept(line);
            } catch (RuntimeException ignored) {
                // a broken sink must never break request processing
            }
        }
    }
}
