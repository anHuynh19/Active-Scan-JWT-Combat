package io.activescan.jwtkeeper.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scope.Scope;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.TokenLocation;
import io.activescan.jwtkeeper.core.TokenManager;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class TokenInjectorAndHandlerTest {

    private static final Clock FIXED = Clock.fixed(Instant.ofEpochSecond(1_000_000_000L), ZoneOffset.UTC);

    private static String jwt(String sub, long exp) {
        String h = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String p = Base64.getUrlEncoder().withoutPadding().encodeToString(("{\"sub\":\"" + sub + "\",\"exp\":" + exp + "}").getBytes(StandardCharsets.UTF_8));
        return h + "." + p + ".c2lnbmF0dXJl" + exp;
    }

    /** Minimal immutable fake HttpRequest backed by maps of headers and typed params. */
    private static HttpRequest fakeRequest(Map<String, String> headers, Map<String, String> cookies,
                                           Map<String, String> urlParams, Map<String, String> bodyParams) {
        return (HttpRequest) Proxy.newProxyInstance(
                HttpRequest.class.getClassLoader(),
                new Class<?>[]{HttpRequest.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "headerValue" -> {
                        String target = (String) args[0];
                        yield headers.entrySet().stream()
                                .filter(e -> e.getKey().equalsIgnoreCase(target))
                                .map(Map.Entry::getValue).findFirst().orElse(null);
                    }
                    case "withHeader" -> {
                        Map<String, String> next = new LinkedHashMap<>(headers);
                        String k = (String) args[0];
                        next.keySet().removeIf(existing -> existing.equalsIgnoreCase(k));
                        next.put(k, (String) args[1]);
                        yield fakeRequest(next, cookies, urlParams, bodyParams);
                    }
                    case "parameterValue" -> mapFor((HttpParameterType) args[1], cookies, urlParams, bodyParams).get(args[0]);
                    case "hasParameter" -> mapFor((HttpParameterType) args[1], cookies, urlParams, bodyParams).containsKey(args[0]);
                    case "withUpdatedParameters", "withAddedParameters" -> {
                        HttpParameter p = ((HttpParameter[]) args[0])[0];
                        Map<String, String> c = new LinkedHashMap<>(cookies);
                        Map<String, String> u = new LinkedHashMap<>(urlParams);
                        Map<String, String> b = new LinkedHashMap<>(bodyParams);
                        mapFor(p.type(), c, u, b).put(p.name(), p.value());
                        yield fakeRequest(headers, c, u, b);
                    }
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    private static Map<String, String> mapFor(HttpParameterType t, Map<String, String> c,
                                              Map<String, String> u, Map<String, String> b) {
        return switch (t) {
            case COOKIE -> c;
            case URL -> u;
            case BODY -> b;
            default -> Map.of();
        };
    }

    private static ToolSource tool(ToolType t) {
        return (ToolSource) Proxy.newProxyInstance(
                ToolSource.class.getClassLoader(),
                new Class<?>[]{ToolSource.class},
                (proxy, method, args) -> "toolType".equals(method.getName()) ? t : false);
    }

    private static TokenManager seededManager(Config c, String accessToken) {
        TokenManager.Flows noop = new TokenManager.Flows() {
            public boolean hasRefresh() { return false; }
            public boolean hasLogin() { return false; }
            public TokenManager.TokenPair refresh(String r, String a) { return null; }
            public TokenManager.TokenPair login() { return null; }
        };
        TokenManager tm = new TokenManager(() -> c, noop, new KeeperLog(), FIXED);
        tm.seed(accessToken, null, FIXED.millis());
        return tm;
    }

    private static TokenInjector injector(TokenManager tm) {
        return new TokenInjector(tm, (name, value, type) -> (HttpParameter) Proxy.newProxyInstance(
                HttpParameter.class.getClassLoader(),
                new Class<?>[]{HttpParameter.class},
                (p, m, a) -> switch (m.getName()) {
                    case "name" -> name;
                    case "value" -> value;
                    case "type" -> type;
                    default -> throw new UnsupportedOperationException(m.getName());
                }));
    }

    @Test
    void injectsCustomHeaderAndIgnoresOtherSchemes() {
        String oldTok = jwt("alice", 1_000_000_050L);
        String newTok = jwt("alice", 1_000_000_500L);
        Config c = new Config();
        c.locations = List.of(new TokenLocation(TokenLocation.Type.HEADER, "X-Api-Auth", "Token "));
        TokenInjector inj = injector(seededManager(c, newTok));

        HttpRequest matching = fakeRequest(Map.of("X-Api-Auth", "Token " + oldTok), Map.of(), Map.of(), Map.of());
        HttpRequest updated = inj.inject(matching, c);
        assertEquals("Token " + newTok, updated.headerValue("X-Api-Auth"));

        HttpRequest basic = fakeRequest(Map.of("X-Api-Auth", "Basic dXNlcjpwYXNz"), Map.of(), Map.of(), Map.of());
        assertSame(basic, inj.inject(basic, c), "must not overwrite different auth scheme");
    }

    @Test
    void smartModeLeavesTamperedTokenUntouched() {
        String newTok = jwt("alice", 1_000_000_500L);
        String adminTok = jwt("admin", 1_000_000_050L);
        Config c = new Config();
        TokenInjector inj = injector(seededManager(c, newTok));

        HttpRequest req = fakeRequest(Map.of("Authorization", "Bearer " + adminTok), Map.of(), Map.of(), Map.of());
        assertEquals("Bearer " + adminTok, inj.inject(req, c).headerValue("Authorization"));

        c.replaceMode = Config.ReplaceMode.ALWAYS;
        assertEquals("Bearer " + newTok, inj.inject(req, c).headerValue("Authorization"));
    }

    @Test
    void addIfMissingPopulatesAllEnabledLocations() {
        String newTok = jwt("alice", 1_000_000_500L);
        Config c = new Config();
        c.addIfMissing = true;
        c.locations = List.of(
                TokenLocation.bearer(),
                new TokenLocation(TokenLocation.Type.COOKIE, "jwt", ""),
                new TokenLocation(TokenLocation.Type.URL_PARAM, "token", ""),
                new TokenLocation(TokenLocation.Type.BODY_PARAM, "access_token", "")
        );
        TokenInjector inj = injector(seededManager(c, newTok));

        HttpRequest empty = fakeRequest(Map.of(), Map.of(), Map.of(), Map.of());
        HttpRequest out = inj.inject(empty, c);
        assertEquals("Bearer " + newTok, out.headerValue("Authorization"));
        assertEquals(newTok, out.parameterValue("jwt", HttpParameterType.COOKIE));
        assertEquals(newTok, out.parameterValue("token", HttpParameterType.URL));
        assertEquals(newTok, out.parameterValue("access_token", HttpParameterType.BODY));
    }

    @Test
    void swapReplacesAcrossMultipleLocations() {
        String t1 = jwt("alice", 1_000_000_100L);
        String t2 = jwt("alice", 1_000_000_500L);
        Config c = new Config();
        c.locations = List.of(
                TokenLocation.bearer(),
                new TokenLocation(TokenLocation.Type.COOKIE, "session_jwt", "")
        );
        TokenInjector inj = injector(seededManager(c, t2));

        HttpRequest req = fakeRequest(Map.of("Authorization", "Bearer " + t1), Map.of("session_jwt", t1), Map.of(), Map.of());
        HttpRequest out = inj.swap(req, c, t1, t2);
        assertEquals("Bearer " + t2, out.headerValue("Authorization"));
        assertEquals(t2, out.parameterValue("session_jwt", HttpParameterType.COOKIE));
    }

    @Test
    void handlerAlwaysUsesBurpTargetScope() {
        Config c = new Config();
        c.enabled = false;
        assertFalse(KeeperHttpHandler.applies(c, tool(ToolType.SCANNER), true));

        c.enabled = true;
        assertTrue(KeeperHttpHandler.applies(c, tool(ToolType.SCANNER), true));
        assertFalse(KeeperHttpHandler.applies(c, tool(ToolType.SCANNER), false),
                "out-of-scope requests must always be ignored");
        assertFalse(KeeperHttpHandler.applies(c, tool(ToolType.PROXY), true));
    }

    @Test
    void handlerDelegatesScopeCheckToBurpScopeApi() {
        Scope fakeScope = (Scope) Proxy.newProxyInstance(
                Scope.class.getClassLoader(),
                new Class<?>[]{Scope.class},
                (p, m, a) -> "isInScope".equals(m.getName()) && ((String) a[0]).startsWith("https://in-scope.example/"));
        MontoyaApi fakeApi = (MontoyaApi) Proxy.newProxyInstance(
                MontoyaApi.class.getClassLoader(),
                new Class<?>[]{MontoyaApi.class},
                (p, m, a) -> "scope".equals(m.getName()) ? fakeScope : null);

        KeeperHttpHandler handler = new KeeperHttpHandler(fakeApi, null, null, null, new KeeperLog());
        HttpRequest inScopeReq = urlOnlyRequest("https://in-scope.example/api/profile");
        HttpRequest outOfScopeReq = urlOnlyRequest("https://other.example/api/profile");

        assertTrue(handler.isInTargetScope(inScopeReq));
        assertFalse(handler.isInTargetScope(outOfScopeReq));
        assertFalse(handler.isInTargetScope(null));
    }

    private static HttpRequest urlOnlyRequest(String url) {
        return (HttpRequest) Proxy.newProxyInstance(
                HttpRequest.class.getClassLoader(),
                new Class<?>[]{HttpRequest.class},
                (p, m, a) -> switch (m.getName()) {
                    case "url" -> url;
                    case "isInScope" -> false;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }
}
