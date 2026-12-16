package io.activescan.jwtkeeper.core;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal, dependency-light JWT parser. No signature verification - we only need claims
 * (exp, iss, sub) and header fields (alg, kid) for lifecycle and "is this our token" decisions.
 */
public final class Jwt {

    /** A JWT-shaped string: base64url(header).base64url(payload).base64url(signature, may be empty). */
    public static final Pattern JWT_PATTERN =
            Pattern.compile("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");

    private static final Pattern B64URL_SEGMENT = Pattern.compile("^[A-Za-z0-9_-]*={0,2}$");

    /** Claims that normally change between consecutive tokens of the same session. */
    private static final Set<String> VOLATILE_CLAIMS = Set.of(
            "exp", "iat", "nbf", "jti", "auth_time", "nonce", "sid", "at_hash", "c_hash", "s_hash"
    );

    private final String raw;
    private final String signingInput;
    private final JsonObject header;
    private final JsonObject payload;
    private final String signature;

    private Jwt(String raw, String signingInput, JsonObject header, JsonObject payload, String signature) {
        this.raw = raw;
        this.signingInput = signingInput;
        this.header = header;
        this.payload = payload;
        this.signature = signature;
    }

    /** Parses a token; returns null if it is not a structurally valid, decodable JWT. */
    public static Jwt parse(String token) {
        if (token == null) return null;
        String t = token.trim();
        String[] parts = t.split("\\.", -1);
        if (parts.length != 3) return null;
        if (parts[0].isEmpty() || parts[1].isEmpty()) return null;
        if (!B64URL_SEGMENT.matcher(parts[0]).matches()
                || !B64URL_SEGMENT.matcher(parts[1]).matches()
                || !B64URL_SEGMENT.matcher(parts[2]).matches()) {
            return null;
        }
        JsonObject h = decodeJson(parts[0]);
        JsonObject p = decodeJson(parts[1]);
        if (h == null || p == null) return null;
        return new Jwt(t, parts[0] + "." + parts[1], h, p, parts[2]);
    }

    public static boolean looksLikeJwt(String s) {
        return s != null && JWT_PATTERN.matcher(s.trim()).matches() && parse(s) != null;
    }

    /** Finds all decodable JWTs inside arbitrary text. */
    public static List<String> findAll(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        Matcher m = JWT_PATTERN.matcher(text);
        while (m.find()) {
            String candidate = m.group();
            if (parse(candidate) != null && !out.contains(candidate)) out.add(candidate);
        }
        return out;
    }

    private static JsonObject decodeJson(String part) {
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(stripPadding(part));
            JsonElement el = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8));
            return el.isJsonObject() ? el.getAsJsonObject() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String stripPadding(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '=') end--;
        return s.substring(0, end);
    }

    public String raw() { return raw; }
    /** The {@code header.payload} portion (everything before the signature dot). */
    public String signingInput() { return signingInput; }
    public JsonObject header() { return header; }
    public JsonObject payload() { return payload; }
    public String signature() { return signature; }

    public String alg() { return str(header, "alg"); }
    public String kid() { return str(header, "kid"); }
    public String iss() { return str(payload, "iss"); }
    public String sub() { return str(payload, "sub"); }

    /** Expiry in epoch seconds, or null if no numeric exp claim. */
    public Long exp() {
        JsonElement e = payload.get("exp");
        if (e == null || !e.isJsonPrimitive() || !e.getAsJsonPrimitive().isNumber()) return null;
        return e.getAsLong();
    }

    public boolean isExpired(long nowEpochSeconds) {
        Long exp = exp();
        return exp != null && nowEpochSeconds >= exp;
    }

    /**
     * True if {@code other} looks like a legitimately issued (older) token from the same session
     * rather than a token modified by a security test:
     * <ul>
     *   <li>non-empty signature and {@code alg != none}</li>
     *   <li>identical header (catches alg confusion, kid/jku/jwk injection)</li>
     *   <li>identical non-volatile payload claims (catches sub/role/scope/admin tampering)</li>
     *   <li>not the exact same payload with a swapped signature (catches signature bit-flips)</li>
     *   <li>expiry not later than ours (catches extended-exp tampering)</li>
     * </ul>
     */
    public boolean sameSessionFamily(Jwt other) {
        if (other == null) return false;
        if (other.signature.isEmpty() || "none".equalsIgnoreCase(other.alg())) return false;
        if (!header.equals(other.header)) return false;
        if (payload.equals(other.payload) && !Objects.equals(signature, other.signature)) return false;
        if (!stableClaims(payload).equals(stableClaims(other.payload))) return false;
        Long myExp = exp();
        Long otherExp = other.exp();
        if (myExp != null && otherExp != null && otherExp > myExp) return false;
        return true;
    }

    private static JsonObject stableClaims(JsonObject claims) {
        JsonObject out = new JsonObject();
        for (Map.Entry<String, JsonElement> e : claims.entrySet()) {
            if (!VOLATILE_CLAIMS.contains(e.getKey())) out.add(e.getKey(), e.getValue());
        }
        return out;
    }

    private static String str(JsonObject o, String key) {
        JsonElement e = o.get(key);
        if (e == null || e.isJsonNull()) return null;
        return e.isJsonPrimitive() ? e.getAsString() : e.toString();
    }

    @Override
    public String toString() { return raw; }
}
