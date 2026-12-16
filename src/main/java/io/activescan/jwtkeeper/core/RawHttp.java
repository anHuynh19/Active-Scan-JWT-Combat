package io.activescan.jwtkeeper.core;

import java.util.ArrayList;
import java.util.List;

/**
 * Raw HTTP message helpers that work on plain strings, so the token logic can be unit-tested
 * without a running Burp instance.
 */
public final class RawHttp {

    private RawHttp() {}

    public static int headerEnd(String raw) {
        int i = raw.indexOf("\r\n\r\n");
        if (i >= 0) return i;
        return raw.indexOf("\n\n");
    }

    public static String body(String raw) {
        if (raw == null) return "";
        int i = raw.indexOf("\r\n\r\n");
        if (i >= 0) return raw.substring(i + 4);
        i = raw.indexOf("\n\n");
        return i >= 0 ? raw.substring(i + 2) : "";
    }

    /** Header lines (excluding the start line). */
    public static List<String> headerLines(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null) return out;
        int end = headerEnd(raw);
        String head = end >= 0 ? raw.substring(0, end) : raw;
        String[] lines = head.split("\r?\n");
        for (int i = 1; i < lines.length; i++) out.add(lines[i]);
        return out;
    }

    public static int statusCode(String rawResponse) {
        if (rawResponse == null) return -1;
        String first = rawResponse.split("\r?\n", 2)[0];
        String[] parts = first.split(" ");
        try {
            return parts.length > 1 ? Integer.parseInt(parts[1].trim()) : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** First header value with the given name (case-insensitive), or null. */
    public static String header(String raw, String name) {
        for (String line : headerLines(raw)) {
            int c = line.indexOf(':');
            if (c > 0 && line.substring(0, c).trim().equalsIgnoreCase(name)) {
                return line.substring(c + 1).trim();
            }
        }
        return null;
    }

    /** Value of a cookie set via Set-Cookie in a response, or null. */
    public static String setCookie(String rawResponse, String cookieName) {
        for (String line : headerLines(rawResponse)) {
            int c = line.indexOf(':');
            if (c <= 0 || !line.substring(0, c).trim().equalsIgnoreCase("Set-Cookie")) continue;
            String v = line.substring(c + 1).trim();
            String pair = v.split(";", 2)[0];
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).trim().equals(cookieName)) {
                return pair.substring(eq + 1).trim();
            }
        }
        return null;
    }

    /**
     * Normalises a request typed or pasted into a text box: header section uses CRLF and the
     * message has a header/body separator. The body is left untouched.
     */
    public static String normalizeRequest(String raw) {
        if (raw == null) return "";
        String r = raw;
        int end = headerEnd(r);
        String head;
        String body;
        if (end < 0) {
            head = r.stripTrailing();
            body = "";
        } else {
            head = r.substring(0, end);
            body = r.startsWith("\r\n\r\n", end) ? r.substring(end + 4) : r.substring(end + 2);
        }
        head = head.replace("\r\n", "\n").replace("\n", "\r\n");
        // Strip leading blank lines that commonly sneak in from copy/paste.
        while (head.startsWith("\r\n")) head = head.substring(2);
        return head + "\r\n\r\n" + body;
    }

    /** Replaces {{name}} placeholders. */
    public static String applyPlaceholders(String template, java.util.Map<String, String> values) {
        String out = template;
        for (var e : values.entrySet()) {
            if (e.getValue() != null) out = out.replace("{{" + e.getKey() + "}}", e.getValue());
        }
        return out;
    }
}
