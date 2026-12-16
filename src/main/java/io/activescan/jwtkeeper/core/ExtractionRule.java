package io.activescan.jwtkeeper.core;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Describes where to pull a token from in a login/refresh response. */
public final class ExtractionRule {

    public enum Source {
        JSON_PATH("JSON path"),
        HEADER("Response header"),
        SET_COOKIE("Set-Cookie"),
        REGEX("Regex (group 1)");

        private final String label;
        Source(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    public Source source = Source.JSON_PATH;
    /** JSON path, header name, cookie name or regex - depending on {@link #source}. */
    public String expression = "";

    public ExtractionRule() {}

    public ExtractionRule(Source source, String expression) {
        this.source = source;
        this.expression = expression;
    }

    public boolean isConfigured() {
        return source != null && expression != null && !expression.isBlank();
    }

    /** Extracts the token from a raw HTTP response, or returns null. */
    public String extract(String rawResponse) {
        if (!isConfigured() || rawResponse == null) return null;
        String expr = expression.trim();
        String value = switch (source) {
            case JSON_PATH -> JsonPath.read(RawHttp.body(rawResponse), expr);
            case HEADER -> stripScheme(RawHttp.header(rawResponse, expr));
            case SET_COOKIE -> RawHttp.setCookie(rawResponse, expr);
            case REGEX -> regex(rawResponse, expr);
        };
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static String stripScheme(String headerValue) {
        if (headerValue == null) return null;
        String v = headerValue.trim();
        if (v.regionMatches(true, 0, "Bearer ", 0, 7)) return v.substring(7).trim();
        return v;
    }

    private static String regex(String raw, String expr) {
        try {
            Matcher m = Pattern.compile(expr).matcher(raw);
            if (!m.find()) return null;
            return m.groupCount() >= 1 ? m.group(1) : m.group();
        } catch (PatternSyntaxException e) {
            return null;
        }
    }

    @Override
    public String toString() {
        return isConfigured() ? source + ": " + expression : "(not set)";
    }
}
