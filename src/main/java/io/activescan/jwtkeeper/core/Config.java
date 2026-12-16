package io.activescan.jwtkeeper.core;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** All user settings. Serialised to JSON and stored in the Burp project file. */
public final class Config {

    public enum ReplaceMode {
        /** Replace only tokens we issued or stale copies of the same session; leave tampered tokens alone. */
        SMART("Smart (keep scanner-tampered tokens)"),
        /** Always overwrite the token location with the current token. */
        ALWAYS("Always replace");

        private final String label;
        ReplaceMode(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    /** A recorded request used to obtain tokens (refresh call or login call). */
    public static final class Flow {
        public boolean enabled = false;
        public String host = "";
        public int port = 443;
        public boolean https = true;
        /** Raw HTTP request; may contain {{refresh_token}} / {{access_token}} placeholders. */
        public String rawRequest = "";
        public ExtractionRule accessTokenRule = new ExtractionRule(ExtractionRule.Source.JSON_PATH, "");
        /** Optional: where a (new) refresh token appears in the response. */
        public ExtractionRule refreshTokenRule = new ExtractionRule(ExtractionRule.Source.JSON_PATH, "");

        public boolean isUsable() {
            return enabled && host != null && !host.isBlank() && rawRequest != null && !rawRequest.isBlank()
                    && accessTokenRule != null && accessTokenRule.isConfigured();
        }
    }

    public boolean enabled = false;

    public Flow refreshFlow = new Flow();
    public Flow loginFlow = new Flow();

    public List<TokenLocation> locations = new ArrayList<>(List.of(TokenLocation.bearer()));

    /** Burp tool names (ToolType enum names) the extension acts on. Scope is always Burp's Target > Scope. */
    public Set<String> tools = new LinkedHashSet<>(List.of("SCANNER", "INTRUDER", "REPEATER"));
    public ReplaceMode replaceMode = ReplaceMode.SMART;
    public boolean addIfMissing = false;

    /** Refresh this many seconds before the JWT exp claim. */
    public int refreshSkewSeconds = 60;
    /** Lifetime assumed for tokens without an exp claim (opaque tokens). */
    public int fallbackTtlSeconds = 300;

    public boolean retryOnInvalid = true;
    /** When true, a 401/expired response on a request that had no token at all is retried with the current token added. */
    public boolean retryMissingToken = false;
    /** Comma-separated status codes that mean "session expired". */
    public String invalidStatusCodes = "401";
    /** Optional regex matched against the raw response that also means "session expired". */
    public String invalidResponseRegex = "";
    /** A token younger than this that gets rejected is treated as an authz denial, not an expiry. */
    public int minRefreshIntervalSeconds = 15;
    /** Stop trying after this many failed renewals in a row (protects against account lockout). */
    public int maxConsecutiveFailures = 5;

    /** Request queue / throttling (optional; prevents sending all requests concurrently). */
    public boolean queueEnabled = false;
    /** Maximum in-flight queued requests (1 = strict one-by-one FIFO queue). */
    public int queueMaxConcurrent = 1;
    /** Delay in milliseconds between queued requests (0 = send next immediately when a slot frees up). */
    public int queueDelayMs = 200;
    /** Safety timeout in seconds after which an uncompleted slot is auto-released (prevents deadlocks). */
    public int queueLeaseTimeoutSeconds = 60;

    // ---------------------------------------------------------------- helpers

    public Set<Integer> invalidStatusSet() {
        Set<Integer> out = new LinkedHashSet<>();
        if (invalidStatusCodes == null) return out;
        Arrays.stream(invalidStatusCodes.split("[,\\s]+"))
                .filter(s -> !s.isBlank())
                .forEach(s -> {
                    try { out.add(Integer.parseInt(s.trim())); } catch (NumberFormatException ignored) { }
                });
        return out;
    }

    /** Compiled invalid-session regex, or null if empty/invalid. */
    public Pattern invalidPattern() {
        if (invalidResponseRegex == null || invalidResponseRegex.isBlank()) return null;
        try {
            return Pattern.compile(invalidResponseRegex);
        } catch (PatternSyntaxException e) {
            return null;
        }
    }

    /** Decides whether a raw response signals an expired/invalid session. */
    public boolean isInvalidSessionResponse(int status, String rawResponse) {
        if (invalidStatusSet().contains(status)) return true;
        Pattern p = invalidPattern();
        return p != null && rawResponse != null && p.matcher(rawResponse).find();
    }

    // ---------------------------------------------------------------- (de)serialisation

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    public String toJson() {
        return GSON.toJson(this);
    }

    public static Config fromJson(String json) {
        if (json == null || json.isBlank()) return new Config();
        try {
            Config c = GSON.fromJson(json, Config.class);
            return c == null ? new Config() : c.sanitize();
        } catch (RuntimeException e) {
            return new Config();
        }
    }

    public Config copy() {
        return fromJson(toJson());
    }

    private Config sanitize() {
        if (refreshFlow == null) refreshFlow = new Flow();
        if (loginFlow == null) loginFlow = new Flow();
        for (Flow f : List.of(refreshFlow, loginFlow)) {
            if (f.accessTokenRule == null) f.accessTokenRule = new ExtractionRule();
            if (f.refreshTokenRule == null) f.refreshTokenRule = new ExtractionRule();
        }
        if (locations == null) locations = new ArrayList<>();
        if (tools == null) tools = new LinkedHashSet<>();
        if (replaceMode == null) replaceMode = ReplaceMode.SMART;
        if (queueMaxConcurrent < 1) queueMaxConcurrent = 1;
        if (queueDelayMs < 0) queueDelayMs = 0;
        if (queueLeaseTimeoutSeconds < 5) queueLeaseTimeoutSeconds = 60;
        return this;
    }
}
