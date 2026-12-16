package io.activescan.jwtkeeper.burp;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.TokenLocation;
import io.activescan.jwtkeeper.core.TokenManager;

import java.util.ArrayList;
import java.util.List;

/** Reads and writes the access token at the user-configured locations of a Burp request. */
public final class TokenInjector {

    /** A token found in a request. */
    public record Found(TokenLocation location, String token) {}

    @FunctionalInterface
    interface ParamFactory {
        HttpParameter create(String name, String value, HttpParameterType type);
    }

    private final TokenManager tokens;
    private final ParamFactory paramFactory;

    public TokenInjector(TokenManager tokens) {
        this(tokens, TokenInjector::montoyaParam);
    }

    TokenInjector(TokenManager tokens, ParamFactory paramFactory) {
        this.tokens = tokens;
        this.paramFactory = paramFactory;
    }

    private static HttpParameter montoyaParam(String name, String value, HttpParameterType type) {
        return switch (type) {
            case COOKIE -> HttpParameter.cookieParameter(name, value);
            case URL -> HttpParameter.urlParameter(name, value);
            case BODY -> HttpParameter.bodyParameter(name, value);
            default -> HttpParameter.parameter(name, value, type);
        };
    }

    /** Returns the request with the current token injected, or the original request if nothing to do. */
    public HttpRequest inject(HttpRequest request, Config c) {
        List<TokenLocation> locs = enabledLocations(c);
        if (locs.isEmpty()) return request;
        List<Found> found = find(request, locs);
        if (found.isEmpty() && !c.addIfMissing) return request;

        String token = tokens.getValidAccessToken();
        if (token == null) return request;

        HttpRequest out = request;
        if (found.isEmpty()) {
            return addToken(out, c, token);
        }
        for (Found f : found) {
            if (token.equals(f.token())) continue;
            if (tokens.shouldReplace(f.token(), c.replaceMode)) {
                out = write(out, f.location(), token);
            }
        }
        return out;
    }

    /** Adds {@code token} to all enabled configured locations. */
    public HttpRequest addToken(HttpRequest request, Config c, String token) {
        HttpRequest out = request;
        for (TokenLocation loc : enabledLocations(c)) out = write(out, loc, token);
        return out;
    }

    /** Swaps every occurrence of {@code oldToken} at configured locations for {@code newToken}. */
    public HttpRequest swap(HttpRequest request, Config c, String oldToken, String newToken) {
        HttpRequest out = request;
        for (Found f : find(request, enabledLocations(c))) {
            if (f.token().equals(oldToken)) out = write(out, f.location(), newToken);
        }
        return out;
    }

    public List<Found> find(HttpRequest r, List<TokenLocation> locs) {
        List<Found> out = new ArrayList<>();
        for (TokenLocation loc : locs) {
            String v = read(r, loc);
            if (v != null && !v.isBlank()) out.add(new Found(loc, v));
        }
        return out;
    }

    public static List<TokenLocation> enabledLocations(Config c) {
        List<TokenLocation> out = new ArrayList<>();
        for (TokenLocation l : c.locations) {
            if (l != null && l.enabled && l.type != null && l.name != null && !l.name.isBlank()) out.add(l);
        }
        return out;
    }

    private static String read(HttpRequest r, TokenLocation loc) {
        String raw = switch (loc.type) {
            case HEADER -> r.headerValue(loc.name.trim());
            case COOKIE -> r.parameterValue(loc.name.trim(), HttpParameterType.COOKIE);
            case URL_PARAM -> r.parameterValue(loc.name.trim(), HttpParameterType.URL);
            case BODY_PARAM -> r.parameterValue(loc.name.trim(), HttpParameterType.BODY);
        };
        if (raw == null || !loc.matchesPrefix(raw)) return null;
        return loc.stripPrefix(raw);
    }

    private HttpRequest write(HttpRequest r, TokenLocation loc, String token) {
        String name = loc.name.trim();
        String value = loc.format(token);
        return switch (loc.type) {
            case HEADER -> r.withHeader(name, value);
            case COOKIE -> param(r, paramFactory.create(name, value, HttpParameterType.COOKIE), HttpParameterType.COOKIE);
            case URL_PARAM -> param(r, paramFactory.create(name, value, HttpParameterType.URL), HttpParameterType.URL);
            case BODY_PARAM -> param(r, paramFactory.create(name, value, HttpParameterType.BODY), HttpParameterType.BODY);
        };
    }

    private static HttpRequest param(HttpRequest r, HttpParameter p, HttpParameterType type) {
        return r.hasParameter(p.name(), type) ? r.withUpdatedParameters(p) : r.withAddedParameters(p);
    }
}
