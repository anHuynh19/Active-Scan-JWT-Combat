package io.activescan.jwtkeeper.burp;

import burp.api.montoya.persistence.PersistedObject;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.TokenManager;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Holds the live {@link Config} and persists config + tokens inside the Burp project file. */
public final class ConfigStore {

    private static final String KEY_CONFIG = "jwtkeeper.config";
    private static final String KEY_TOKENS = "jwtkeeper.tokens";

    private final PersistedObject storage;
    private final KeeperLog log;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private volatile Config current;

    public ConfigStore(PersistedObject storage, KeeperLog log) {
        this.storage = storage;
        this.log = log;
        String json = safeGet(KEY_CONFIG);
        this.current = Config.fromJson(json);
        if (json != null) log.info("Settings restored from project");
    }

    public Config get() {
        return current;
    }

    /** Replaces the config (callers should pass a copy they own). */
    public void update(Config c) {
        current = c;
        try {
            storage.setString(KEY_CONFIG, c.toJson());
        } catch (RuntimeException e) {
            log.warn("Could not persist settings: " + e.getMessage());
        }
        for (Runnable r : listeners) r.run();
    }

    /** Mutates a copy of the current config and stores it. */
    public void edit(java.util.function.Consumer<Config> mutation) {
        Config c = current.copy();
        mutation.accept(c);
        update(c);
    }

    public void addListener(Runnable r) {
        listeners.add(r);
    }

    public void saveTokens(TokenManager tm) {
        TokenManager.Snapshot s = tm.snapshot();
        JsonObject o = new JsonObject();
        if (s.accessToken() != null) o.addProperty("access", s.accessToken());
        if (s.refreshToken() != null) o.addProperty("refresh", s.refreshToken());
        o.addProperty("obtainedAt", s.obtainedAtMillis());
        try {
            storage.setString(KEY_TOKENS, o.toString());
        } catch (RuntimeException ignored) {
            // persistence unavailable (e.g. temporary project) - not fatal
        }
    }

    public void restoreTokens(TokenManager tm) {
        String json = safeGet(KEY_TOKENS);
        if (json == null || json.isBlank()) return;
        try {
            JsonObject o = JsonParser.parseString(json).getAsJsonObject();
            String a = o.has("access") ? o.get("access").getAsString() : null;
            String r = o.has("refresh") ? o.get("refresh").getAsString() : null;
            long at = o.has("obtainedAt") ? o.get("obtainedAt").getAsLong() : 0;
            tm.seed(a, r, at);
            log.info("Tokens restored from project");
        } catch (RuntimeException e) {
            log.warn("Could not restore tokens: " + e.getMessage());
        }
    }

    private String safeGet(String key) {
        try {
            return storage.getString(key);
        } catch (RuntimeException e) {
            return null;
        }
    }
}
