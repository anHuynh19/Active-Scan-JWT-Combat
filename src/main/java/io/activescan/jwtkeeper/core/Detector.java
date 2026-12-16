package io.activescan.jwtkeeper.core;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Heuristics that turn a captured request/response into ready-to-use configuration. */
public final class Detector {

    private static final Pattern REFRESH_KEY = Pattern.compile("(?i)refresh");
    private static final Pattern STRONG_ACCESS_KEY = Pattern.compile("(?i)access");
    private static final Pattern ACCESS_KEY = Pattern.compile("(?i)(access|id_?token|^token$|jwt|auth)");

    private Detector() {}

    /** Result of analysing a login/refresh response. Either rule may be null. */
    public record ExtractionSuggestion(ExtractionRule accessRule, String accessValue,
                                       ExtractionRule refreshRule, String refreshValue) {}

    /** Where a refresh token sits in a captured refresh request. */
    public record RefreshTokenInRequest(String value, String description) {}

    // ------------------------------------------------------------------ responses

    public static ExtractionSuggestion suggestExtraction(String rawResponse) {
        ExtractionRule access = null, refresh = null;
        String accessVal = null, refreshVal = null;
        if (rawResponse == null) return new ExtractionSuggestion(null, null, null, null);

        // 1) JSON body: use key names, works for opaque tokens too.
        String body = RawHttp.body(rawResponse);
        List<String[]> pairs = new ArrayList<>(); // [path, key, value]
        try {
            collectStrings(JsonParser.parseString(body.trim()), "$", null, pairs);
        } catch (RuntimeException ignored) {
            // not JSON
        }
        // First pass: prefer fields explicitly named *access* (e.g. pick access_token over id_token).
        for (String[] p : pairs) {
            String path = p[0], key = p[1] == null ? "" : p[1], val = p[2];
            if (refresh == null && REFRESH_KEY.matcher(key).find() && val.length() >= 16) {
                refresh = new ExtractionRule(ExtractionRule.Source.JSON_PATH, path);
                refreshVal = val;
            } else if (access == null && !REFRESH_KEY.matcher(key).find()
                    && STRONG_ACCESS_KEY.matcher(key).find() && (Jwt.looksLikeJwt(val) || val.length() >= 16)) {
                access = new ExtractionRule(ExtractionRule.Source.JSON_PATH, path);
                accessVal = val;
            }
        }
        // Second pass: fall back to any JWT or generic token-named field.
        if (access == null) {
            for (String[] p : pairs) {
                String path = p[0], key = p[1] == null ? "" : p[1], val = p[2];
                if (!REFRESH_KEY.matcher(key).find()
                        && (Jwt.looksLikeJwt(val) || (ACCESS_KEY.matcher(key).find() && val.length() >= 16))) {
                    access = new ExtractionRule(ExtractionRule.Source.JSON_PATH, path);
                    accessVal = val;
                    break;
                }
            }
        }

        // 2) Set-Cookie and other headers.
        for (String line : RawHttp.headerLines(rawResponse)) {
            int c = line.indexOf(':');
            if (c <= 0) continue;
            String name = line.substring(0, c).trim();
            String value = line.substring(c + 1).trim();
            if (name.equalsIgnoreCase("Set-Cookie")) {
                String pair = value.split(";", 2)[0];
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String cname = pair.substring(0, eq).trim();
                String cval = pair.substring(eq + 1).trim();
                if (cval.isEmpty()) continue;
                if (refresh == null && REFRESH_KEY.matcher(cname).find()) {
                    refresh = new ExtractionRule(ExtractionRule.Source.SET_COOKIE, cname);
                    refreshVal = cval;
                } else if (access == null && !REFRESH_KEY.matcher(cname).find()
                        && (Jwt.looksLikeJwt(cval) || ACCESS_KEY.matcher(cname).find())) {
                    access = new ExtractionRule(ExtractionRule.Source.SET_COOKIE, cname);
                    accessVal = cval;
                }
            } else if (access == null || refresh == null) {
                List<String> jwts = Jwt.findAll(value);
                if (jwts.isEmpty()) continue;
                if (refresh == null && REFRESH_KEY.matcher(name).find()) {
                    refresh = new ExtractionRule(ExtractionRule.Source.HEADER, name);
                    refreshVal = jwts.get(0);
                } else if (access == null) {
                    access = new ExtractionRule(ExtractionRule.Source.HEADER, name);
                    accessVal = jwts.get(0);
                }
            }
        }

        // 3) Last resort: any JWT anywhere -> regex.
        if (access == null) {
            List<String> jwts = Jwt.findAll(rawResponse);
            jwts.remove(refreshVal);
            if (!jwts.isEmpty()) {
                access = new ExtractionRule(ExtractionRule.Source.REGEX, "(eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*)");
                accessVal = jwts.get(0);
            }
        }
        return new ExtractionSuggestion(access, accessVal, refresh, refreshVal);
    }

    private static void collectStrings(JsonElement el, String path, String key, List<String[]> out) {
        if (el == null || el.isJsonNull()) return;
        if (el.isJsonPrimitive()) {
            if (el.getAsJsonPrimitive().isString()) out.add(new String[]{path, key, el.getAsString()});
            return;
        }
        if (el.isJsonArray()) {
            for (int i = 0; i < el.getAsJsonArray().size(); i++) {
                collectStrings(el.getAsJsonArray().get(i), path + "[" + i + "]", key, out);
            }
            return;
        }
        JsonObject o = el.getAsJsonObject();
        for (Map.Entry<String, JsonElement> e : o.entrySet()) {
            String k = e.getKey();
            String child = k.matches("[A-Za-z_$][A-Za-z0-9_$-]*") ? path + "." + k : path + "['" + k + "']";
            collectStrings(e.getValue(), child, k, out);
        }
    }

    // ------------------------------------------------------------------ requests

    /** Finds where an access token (JWT) is carried in a normal API request. */
    public static List<TokenLocation> suggestLocations(String rawRequest) {
        List<TokenLocation> out = new ArrayList<>();
        if (rawRequest == null) return out;
        for (String line : RawHttp.headerLines(rawRequest)) {
            int c = line.indexOf(':');
            if (c <= 0) continue;
            String name = line.substring(0, c).trim();
            String value = line.substring(c + 1).trim();
            if (name.equalsIgnoreCase("Cookie")) {
                for (String part : value.split(";")) {
                    int eq = part.indexOf('=');
                    if (eq <= 0) continue;
                    String cname = part.substring(0, eq).trim();
                    String cval = part.substring(eq + 1).trim();
                    if (Jwt.looksLikeJwt(cval) && !REFRESH_KEY.matcher(cname).find()) {
                        out.add(new TokenLocation(TokenLocation.Type.COOKIE, cname, ""));
                    }
                }
                continue;
            }
            List<String> jwts = Jwt.findAll(value);
            if (!jwts.isEmpty() && !REFRESH_KEY.matcher(name).find()) {
                String prefix = value.substring(0, value.indexOf(jwts.get(0)));
                out.add(new TokenLocation(TokenLocation.Type.HEADER, name, prefix));
            }
        }
        // Query string parameters.
        String firstLine = rawRequest.split("\r?\n", 2)[0];
        String[] startParts = firstLine.split(" ");
        if (startParts.length >= 2 && startParts[1].contains("?")) {
            addParams(startParts[1].substring(startParts[1].indexOf('?') + 1), TokenLocation.Type.URL_PARAM, out);
        }
        // Form body parameters.
        String ct = RawHttp.header(rawRequest, "Content-Type");
        if (ct != null && ct.toLowerCase().contains("application/x-www-form-urlencoded")) {
            addParams(RawHttp.body(rawRequest), TokenLocation.Type.BODY_PARAM, out);
        }
        return out;
    }

    private static void addParams(String query, TokenLocation.Type type, List<TokenLocation> out) {
        for (String kv : query.split("&")) {
            int eq = kv.indexOf('=');
            if (eq <= 0) continue;
            String name = decode(kv.substring(0, eq));
            String val = decode(kv.substring(eq + 1));
            if (Jwt.looksLikeJwt(val) && !REFRESH_KEY.matcher(name).find()) {
                out.add(new TokenLocation(type, name, ""));
            }
        }
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    /** Finds the refresh token inside a captured refresh request (JSON body, form body, cookie, header). */
    public static RefreshTokenInRequest findRefreshTokenInRequest(String rawRequest) {
        if (rawRequest == null) return null;
        String body = RawHttp.body(rawRequest);
        // JSON body
        try {
            List<String[]> pairs = new ArrayList<>();
            collectStrings(JsonParser.parseString(body.trim()), "$", null, pairs);
            for (String[] p : pairs) {
                if (p[1] != null && REFRESH_KEY.matcher(p[1]).find() && p[2].length() >= 8) {
                    return new RefreshTokenInRequest(p[2], "JSON body " + p[0]);
                }
            }
        } catch (RuntimeException ignored) {
            // not JSON
        }
        // Form body
        if (!body.trim().startsWith("{")) {
            for (String kv : body.split("&")) {
                int eq = kv.indexOf('=');
                if (eq > 0 && REFRESH_KEY.matcher(decode(kv.substring(0, eq))).find()) {
                    String raw = kv.substring(eq + 1).trim();
                    if (raw.length() >= 8) return new RefreshTokenInRequest(raw, "form parameter " + decode(kv.substring(0, eq)));
                }
            }
        }
        // Query string
        String firstLine = rawRequest.split("\r?\n", 2)[0];
        String[] startParts = firstLine.split(" ");
        if (startParts.length >= 2 && startParts[1].contains("?")) {
            String query = startParts[1].substring(startParts[1].indexOf('?') + 1);
            for (String kv : query.split("&")) {
                int eq = kv.indexOf('=');
                if (eq > 0 && REFRESH_KEY.matcher(decode(kv.substring(0, eq))).find()) {
                    String raw = kv.substring(eq + 1).trim();
                    if (raw.length() >= 8) return new RefreshTokenInRequest(raw, "URL parameter " + decode(kv.substring(0, eq)));
                }
            }
        }
        // Cookies / headers
        for (String line : RawHttp.headerLines(rawRequest)) {
            int c = line.indexOf(':');
            if (c <= 0) continue;
            String name = line.substring(0, c).trim();
            String value = line.substring(c + 1).trim();
            if (name.equalsIgnoreCase("Cookie")) {
                for (String part : value.split(";")) {
                    int eq = part.indexOf('=');
                    if (eq > 0 && REFRESH_KEY.matcher(part.substring(0, eq)).find()) {
                        String v = part.substring(eq + 1).trim();
                        if (v.length() >= 8) return new RefreshTokenInRequest(v, "cookie " + part.substring(0, eq).trim());
                    }
                }
            } else if (REFRESH_KEY.matcher(name).find() && value.length() >= 8) {
                String v = value.regionMatches(true, 0, "Bearer ", 0, 7) ? value.substring(7).trim() : value;
                return new RefreshTokenInRequest(v, "header " + name);
            }
        }
        return null;
    }

    /** Replaces every occurrence of {@code token} in the request with the {{refresh_token}} placeholder. */
    public static String templatize(String rawRequest, String token, String placeholder) {
        if (rawRequest == null || token == null || token.isEmpty()) return rawRequest;
        return rawRequest.replace(token, "{{" + placeholder + "}}");
    }
}
