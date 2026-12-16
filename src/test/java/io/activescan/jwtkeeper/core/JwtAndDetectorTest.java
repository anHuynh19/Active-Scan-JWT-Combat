package io.activescan.jwtkeeper.core;

import org.junit.jupiter.api.Test;

import java.util.List;

import static io.activescan.jwtkeeper.core.TestJwts.jwt;
import static org.junit.jupiter.api.Assertions.*;

class JwtAndDetectorTest {

    @Test
    void parsesClaims() {
        String t = jwt("alice", 2_000_000_000L);
        Jwt j = Jwt.parse(t);
        assertNotNull(j);
        assertEquals("HS256", j.alg());
        assertEquals("alice", j.sub());
        assertEquals(2_000_000_000L, j.exp());
        assertFalse(j.isExpired(1_000));
        assertTrue(j.isExpired(2_000_000_001L));
    }

    @Test
    void rejectsGarbage() {
        assertNull(Jwt.parse("abc.def"));
        assertNull(Jwt.parse("eyJhbGciOi.notjson.sig"));
        assertFalse(Jwt.looksLikeJwt("hello"));
    }

    @Test
    void sessionFamilyDetectsTampering() {
        Jwt ours = Jwt.parse(jwt("alice", 100));
        assertTrue(ours.sameSessionFamily(Jwt.parse(jwt("alice", 50))), "older copy of same session");
        assertFalse(ours.sameSessionFamily(Jwt.parse(jwt("alice", 200))), "future exp");
        assertFalse(ours.sameSessionFamily(Jwt.parse(jwt("bob", 100))), "sub changed");
        assertFalse(ours.sameSessionFamily(Jwt.parse(jwt("none", "alice", 100, ""))), "alg none");
        assertFalse(ours.sameSessionFamily(Jwt.parse(jwt("HS256", "alice", 100, ""))), "stripped signature");
        assertFalse(ours.sameSessionFamily(Jwt.parse(jwt("RS256", "alice", 100, "x"))), "alg confusion");
        assertFalse(ours.sameSessionFamily(Jwt.parse(TestJwts.jwtWithExtraClaim("alice", "\"admin\":true", 50, "sig"))), "extra claim");
        assertFalse(ours.sameSessionFamily(Jwt.parse(TestJwts.jwtWithExtraHeader("\"kid\":\"../x\"", "alice", 50, "sig"))), "extra header");
        assertNull(Jwt.parse(jwt("alice", 100) + "'"), "non-base64url char rejected");
    }

    @Test
    void jsonPath() {
        String json = "{\"data\":{\"tokens\":[{\"access\":\"A\"}],\"weird key\":\"W\"}}";
        assertEquals("A", JsonPath.read(json, "$.data.tokens[0].access"));
        assertEquals("A", JsonPath.read(json, "data.tokens[0].access"));
        assertEquals("W", JsonPath.read(json, "$.data['weird key']"));
        assertNull(JsonPath.read(json, "$.nope"));
        assertEquals("$.data.tokens[0].access", JsonPath.findPathOf(json, "A"));
    }

    @Test
    void extractionRules() {
        String at = jwt("alice", 2_000_000_000L);
        String resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Token: Bearer " + at
                + "\r\nSet-Cookie: session=" + at + "; HttpOnly; Path=/\r\n\r\n{\"access_token\":\"" + at + "\"}";
        assertEquals(at, new ExtractionRule(ExtractionRule.Source.JSON_PATH, "$.access_token").extract(resp));
        assertEquals(at, new ExtractionRule(ExtractionRule.Source.HEADER, "x-token").extract(resp));
        assertEquals(at, new ExtractionRule(ExtractionRule.Source.SET_COOKIE, "session").extract(resp));
        assertEquals(at, new ExtractionRule(ExtractionRule.Source.REGEX, "\"access_token\":\"([^\"]+)\"").extract(resp));
        assertNull(new ExtractionRule(ExtractionRule.Source.JSON_PATH, "$.missing").extract(resp));
    }

    @Test
    void suggestsJsonExtraction() {
        String at = jwt("alice", 2_000_000_000L);
        String resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"data\":{\"accessToken\":\"" + at + "\",\"refreshToken\":\"opaque-refresh-1234567890\"}}";
        Detector.ExtractionSuggestion s = Detector.suggestExtraction(resp);
        assertEquals("$.data.accessToken", s.accessRule().expression);
        assertEquals(at, s.accessValue());
        assertEquals("$.data.refreshToken", s.refreshRule().expression);
        assertEquals("opaque-refresh-1234567890", s.refreshValue());

        // Prefers access_token over id_token even when id_token appears first.
        String idt = jwt("alice", 1_900_000_000L);
        String oidc = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"id_token\":\"" + idt + "\",\"access_token\":\"" + at + "\",\"refresh_token\":\"rt-oidc-12345678\"}";
        Detector.ExtractionSuggestion os = Detector.suggestExtraction(oidc);
        assertEquals("$.access_token", os.accessRule().expression);
        assertEquals(at, os.accessValue());
    }

    @Test
    void suggestsCookieExtraction() {
        String at = jwt("alice", 2_000_000_000L);
        String resp = "HTTP/1.1 204 No Content\r\nSet-Cookie: access=" + at + "; Path=/\r\n"
                + "Set-Cookie: refresh_token=abcdefabcdefabcdef; HttpOnly\r\n\r\n";
        Detector.ExtractionSuggestion s = Detector.suggestExtraction(resp);
        assertEquals(ExtractionRule.Source.SET_COOKIE, s.accessRule().source);
        assertEquals("access", s.accessRule().expression);
        assertEquals("refresh_token", s.refreshRule().expression);
    }

    @Test
    void suggestsLocations() {
        String at = jwt("alice", 2_000_000_000L);
        String req = "GET /api/me?jwt=" + at + " HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + at
                + "\r\nCookie: a=1; token=" + at + "\r\nX-Api: " + at + "\r\n\r\n";
        List<TokenLocation> locs = Detector.suggestLocations(req);
        assertEquals(4, locs.size());
        assertEquals("Authorization", locs.get(0).name);
        assertEquals("Bearer ", locs.get(0).prefix);
        assertEquals(TokenLocation.Type.COOKIE, locs.get(1).type);
        assertEquals("token", locs.get(1).name);
        assertEquals("X-Api", locs.get(2).name);
        assertEquals("", locs.get(2).prefix);
        assertEquals(TokenLocation.Type.URL_PARAM, locs.get(3).type);
    }

    @Test
    void findsAndTemplatizesRefreshToken() {
        String req = "POST /auth/refresh HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n"
                + "{\"refresh_token\":\"rt-123456789\"}";
        Detector.RefreshTokenInRequest r = Detector.findRefreshTokenInRequest(req);
        assertNotNull(r);
        assertEquals("rt-123456789", r.value());
        String tpl = Detector.templatize(req, r.value(), "refresh_token");
        assertTrue(tpl.endsWith("{\"refresh_token\":\"{{refresh_token}}\"}"));

        String form = "POST /oauth/token HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "grant_type=refresh_token&refresh_token=abcdefgh123&client_id=web";
        assertEquals("abcdefgh123", Detector.findRefreshTokenInRequest(form).value());

        String cookie = "POST /refresh HTTP/1.1\r\nHost: x\r\nCookie: sid=1; refreshToken=zzzzzzzzzz\r\n\r\n";
        assertEquals("zzzzzzzzzz", Detector.findRefreshTokenInRequest(cookie).value());

        String query = "GET /refresh?refresh_token=qqqqqqqqqq HTTP/1.1\r\nHost: x\r\n\r\n";
        assertEquals("qqqqqqqqqq", Detector.findRefreshTokenInRequest(query).value());
    }

    @Test
    void tokenLocationPrefixMatching() {
        TokenLocation bearer = TokenLocation.bearer();
        assertTrue(bearer.matchesPrefix("Bearer abc"));
        assertTrue(bearer.matchesPrefix("bearer   abc"));
        assertFalse(bearer.matchesPrefix("Basic abc"));
        assertFalse(bearer.matchesPrefix("BearerTokenWithoutSpace"));
        assertEquals("abc", bearer.stripPrefix("Bearer abc"));
        assertEquals("Bearer abc", bearer.format("abc"));

        TokenLocation custom = new TokenLocation(TokenLocation.Type.HEADER, "X-Token", "JWT ");
        assertTrue(custom.matchesPrefix("JWT eyJ123"));
        assertFalse(custom.matchesPrefix("Bearer eyJ123"));

        TokenLocation noPrefix = new TokenLocation(TokenLocation.Type.COOKIE, "auth", "");
        assertTrue(noPrefix.matchesPrefix("anything"));
    }

    @Test
    void normalizesRequests() {
        String n = RawHttp.normalizeRequest("\nGET / HTTP/1.1\nHost: x\n\nbody\nline");
        assertEquals("GET / HTTP/1.1\r\nHost: x\r\n\r\nbody\nline", n);
        assertEquals("GET / HTTP/1.1\r\nHost: x\r\n\r\n", RawHttp.normalizeRequest("GET / HTTP/1.1\nHost: x\n"));
    }

    @Test
    void configRoundTripAndInvalidDetection() {
        Config c = new Config();
        assertFalse(c.retryMissingToken);
        c.retryMissingToken = true;
        c.invalidStatusCodes = "401, 403";
        c.invalidResponseRegex = "(?i)token expired";
        Config back = Config.fromJson(c.toJson());
        assertTrue(back.retryMissingToken);
        assertEquals(c.invalidStatusSet(), back.invalidStatusSet());
        assertTrue(back.isInvalidSessionResponse(403, ""));
        assertTrue(back.isInvalidSessionResponse(200, "HTTP/1.1 200 OK\r\n\r\n{\"error\":\"Token Expired\"}"));
        assertFalse(back.isInvalidSessionResponse(200, "ok"));
        assertEquals(1, back.locations.size());
        assertNotNull(Config.fromJson("not json"));
    }
}
