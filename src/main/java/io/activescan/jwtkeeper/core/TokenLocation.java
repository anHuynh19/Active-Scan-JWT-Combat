package io.activescan.jwtkeeper.core;

/** A user-configurable place in outgoing requests where the access token lives. */
public final class TokenLocation {

    public enum Type {
        HEADER("Header"),
        COOKIE("Cookie"),
        URL_PARAM("URL parameter"),
        BODY_PARAM("Body parameter");

        private final String label;
        Type(String label) { this.label = label; }
        @Override public String toString() { return label; }
    }

    public Type type = Type.HEADER;
    /** Header / cookie / parameter name. */
    public String name = "Authorization";
    /** Text written before the token, e.g. "Bearer ". Usually only used for headers. */
    public String prefix = "Bearer ";
    public boolean enabled = true;

    public TokenLocation() {}

    public TokenLocation(Type type, String name, String prefix) {
        this.type = type;
        this.name = name;
        this.prefix = prefix == null ? "" : prefix;
    }

    public static TokenLocation bearer() {
        return new TokenLocation(Type.HEADER, "Authorization", "Bearer ");
    }

    /**
     * Returns true if {@code rawValue} matches this location's configured prefix (if any).
     * For example, prefix {@code "Bearer "} matches {@code "Bearer eyJ..."} (case-insensitively),
     * but does not match {@code "Basic ..."} or {@code "BearerFoo"}.
     */
    public boolean matchesPrefix(String rawValue) {
        if (rawValue == null) return false;
        if (prefix == null || prefix.isEmpty()) return true;
        String v = rawValue.trim();
        String p = prefix.trim();
        if (p.isEmpty()) return true;
        if (!v.regionMatches(true, 0, p, 0, p.length())) return false;
        if (Character.isWhitespace(prefix.charAt(prefix.length() - 1))) {
            return v.length() == p.length() || Character.isWhitespace(v.charAt(p.length()));
        }
        return true;
    }

    /** Strips the configured prefix from a raw location value; returns the bare token. */
    public String stripPrefix(String value) {
        if (value == null) return null;
        String v = value.trim();
        String p = prefix == null ? "" : prefix.trim();
        if (!p.isEmpty() && v.regionMatches(true, 0, p, 0, p.length())) {
            v = v.substring(p.length()).trim();
        }
        return v;
    }

    public String format(String token) {
        return (prefix == null ? "" : prefix) + token;
    }

    @Override
    public String toString() {
        return type + " " + name + (prefix == null || prefix.isEmpty() ? "" : " (prefix '" + prefix + "')");
    }
}
