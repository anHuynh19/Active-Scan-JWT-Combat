package io.activescan.jwtkeeper.core;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Tiny JSON-path subset: {@code $.data.tokens[0].access}. Also accepts paths without the leading "$.". */
public final class JsonPath {

    private static final Pattern SEGMENT = Pattern.compile("([^.\\[\\]]+)|\\[(\\d+)]|\\['([^']*)']");

    private JsonPath() {}

    /** Returns the value at {@code path} as a string, or null if missing / body is not JSON. */
    public static String read(String json, String path) {
        if (json == null || path == null || path.isBlank()) return null;
        JsonElement el;
        try {
            el = JsonParser.parseString(json.trim());
        } catch (RuntimeException e) {
            return null;
        }
        String p = path.trim();
        if (p.startsWith("$")) p = p.substring(1);
        Matcher m = SEGMENT.matcher(p);
        while (m.find()) {
            if (el == null || el.isJsonNull()) return null;
            if (m.group(2) != null) {
                if (!el.isJsonArray()) return null;
                JsonArray arr = el.getAsJsonArray();
                int i = Integer.parseInt(m.group(2));
                if (i >= arr.size()) return null;
                el = arr.get(i);
            } else {
                String key = m.group(1) != null ? m.group(1) : m.group(3);
                if (!el.isJsonObject()) return null;
                el = el.getAsJsonObject().get(key);
            }
        }
        if (el == null || el.isJsonNull()) return null;
        return el.isJsonPrimitive() ? el.getAsString() : el.toString();
    }

    /** Finds the path of the first string value equal to {@code value}; null if not found or not JSON. */
    public static String findPathOf(String json, String value) {
        try {
            return find(JsonParser.parseString(json.trim()), value, "$");
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String find(JsonElement el, String value, String path) {
        if (el == null || el.isJsonNull()) return null;
        if (el.isJsonPrimitive()) {
            return value.equals(el.getAsString()) ? path : null;
        }
        if (el.isJsonArray()) {
            JsonArray arr = el.getAsJsonArray();
            for (int i = 0; i < arr.size(); i++) {
                String r = find(arr.get(i), value, path + "[" + i + "]");
                if (r != null) return r;
            }
            return null;
        }
        JsonObject obj = el.getAsJsonObject();
        for (Map.Entry<String, JsonElement> e : obj.entrySet()) {
            String key = e.getKey();
            String child = key.matches("[A-Za-z_$][A-Za-z0-9_$-]*") ? path + "." + key : path + "['" + key + "']";
            String r = find(e.getValue(), value, child);
            if (r != null) return r;
        }
        return null;
    }
}
