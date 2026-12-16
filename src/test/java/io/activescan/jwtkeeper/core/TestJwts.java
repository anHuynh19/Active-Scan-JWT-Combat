package io.activescan.jwtkeeper.core;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

final class TestJwts {
    private TestJwts() {}

    static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    static String jwt(String alg, String sub, long exp, String sig) {
        return b64("{\"alg\":\"" + alg + "\",\"typ\":\"JWT\"}") + "."
                + b64("{\"iss\":\"https://idp\",\"sub\":\"" + sub + "\",\"exp\":" + exp + "}") + "." + sig;
    }

    static String jwtWithExtraClaim(String sub, String extraClaimJson, long exp, String sig) {
        return b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "."
                + b64("{\"iss\":\"https://idp\",\"sub\":\"" + sub + "\"," + extraClaimJson + ",\"exp\":" + exp + "}") + "." + sig;
    }

    static String jwtWithExtraHeader(String extraHeaderJson, String sub, long exp, String sig) {
        return b64("{\"alg\":\"HS256\",\"typ\":\"JWT\"," + extraHeaderJson + "}") + "."
                + b64("{\"iss\":\"https://idp\",\"sub\":\"" + sub + "\",\"exp\":" + exp + "}") + "." + sig;
    }

    static String jwt(String sub, long exp) {
        return jwt("HS256", sub, exp, "c2lnbmF0dXJl" + exp);
    }
}
