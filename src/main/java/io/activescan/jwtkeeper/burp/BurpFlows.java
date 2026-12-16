package io.activescan.jwtkeeper.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.activescan.jwtkeeper.core.Config;
import io.activescan.jwtkeeper.core.RawHttp;
import io.activescan.jwtkeeper.core.TokenManager;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/** Executes the recorded refresh / login requests through Burp's HTTP stack. */
public final class BurpFlows implements TokenManager.Flows {

    /** Marks requests sent by this extension so our own HTTP handler leaves them alone. */
    public static final String INTERNAL_HEADER = "X-JWT-Keeper-Internal";

    /** Outcome of running a flow once (also used by the "Test" buttons). */
    public record FlowResult(int status, String rawRequest, String rawResponse, String accessToken,
                             String refreshToken, String error) {
        public boolean ok() { return error == null; }
    }

    private final MontoyaApi api;
    private final Supplier<Config> config;
    private final Supplier<TokenManager> tokens;

    public BurpFlows(MontoyaApi api, Supplier<Config> config, Supplier<TokenManager> tokens) {
        this.api = api;
        this.config = config;
        this.tokens = tokens;
    }

    @Override
    public boolean hasRefresh() {
        return config.get().refreshFlow.isUsable();
    }

    @Override
    public boolean hasLogin() {
        return config.get().loginFlow.isUsable();
    }

    @Override
    public TokenManager.TokenPair refresh(String currentRefreshToken, String currentAccessToken)
            throws TokenManager.FlowException {
        return toPair(run(config.get().refreshFlow, currentRefreshToken, currentAccessToken));
    }

    @Override
    public TokenManager.TokenPair login() throws TokenManager.FlowException {
        return toPair(run(config.get().loginFlow, null, null));
    }

    /** Runs the flow using the tokens currently held by the token manager (for UI tests). */
    public FlowResult test(Config.Flow flow) {
        TokenManager tm = tokens.get();
        return run(flow, tm.refreshToken(), tm.accessToken());
    }

    private static TokenManager.TokenPair toPair(FlowResult r) throws TokenManager.FlowException {
        if (!r.ok()) throw new TokenManager.FlowException(r.error());
        return new TokenManager.TokenPair(r.accessToken(), r.refreshToken());
    }

    public FlowResult run(Config.Flow flow, String refreshToken, String accessToken) {
        Map<String, String> values = new HashMap<>();
        values.put("refresh_token", refreshToken);
        values.put("access_token", accessToken);
        String raw = RawHttp.normalizeRequest(RawHttp.applyPlaceholders(flow.rawRequest, values));
        if (raw.contains("{{refresh_token}}")) {
            return new FlowResult(-1, raw, null, null, null,
                    "refresh token is unknown - paste it on the Status tab or configure a login request");
        }
        if (raw.contains("{{access_token}}")) {
            return new FlowResult(-1, raw, null, null, null, "request uses {{access_token}} but no access token is held yet");
        }
        try {
            HttpService service = HttpService.httpService(flow.host.trim(), flow.port, flow.https);
            HttpRequest req = HttpRequest.httpRequest(service, raw);
            String body = req.bodyToString();
            if (!body.isEmpty() || req.hasHeader("Content-Length")) {
                req = req.withBody(body); // recalculates Content-Length after placeholder substitution
            }
            req = req.withHeader(INTERNAL_HEADER, "1");
            HttpRequestResponse rr = api.http().sendRequest(req, RequestOptions.requestOptions().withResponseTimeout(30_000));
            if (rr == null || rr.response() == null) {
                return new FlowResult(-1, raw, null, null, null, "no response from " + flow.host);
            }
            String rawResp = rr.response().toString();
            int status = rr.response().statusCode();
            if (status >= 400) {
                return new FlowResult(status, raw, rawResp, null, null, "HTTP " + status + " from " + req.path());
            }
            String at = flow.accessTokenRule.extract(rawResp);
            String rt = flow.refreshTokenRule.extract(rawResp);
            if (at == null) {
                return new FlowResult(status, raw, rawResp, null, rt,
                        "HTTP " + status + " but access token not found with rule [" + flow.accessTokenRule + "]");
            }
            return new FlowResult(status, raw, rawResp, at, rt, null);
        } catch (RuntimeException e) {
            return new FlowResult(-1, raw, null, null, null, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }
}
