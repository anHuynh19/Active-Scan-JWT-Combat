# JWT Session Keeper (Burp Suite Pro Extension)

Automatically manages JWT access and refresh tokens during Burp Suite Active Scans, Intruder runs, and Repeater sessions — replacing fragile Burp macros and session handling rules.

Built on **Java 21** and **Montoya API 2026.7**.

## Features

- **3-click setup from Proxy history:** right-click your refresh (and optionally login) request to auto-detect endpoints, `{{refresh_token}}` placeholders, and JSON/header/cookie extraction rules.
- **Customizable token placement:** configure one or more places where the access token is sent — custom HTTP headers (with custom prefix such as `Bearer ` or `Token `), cookies, URL parameters, or form body parameters — or auto-detect them from an authenticated API request.
- **Proactive refresh before expiry:** reads the JWT `exp` claim (or uses a fallback TTL for opaque tokens) and renews ahead of time (default: 60s before expiry).
- **Thread-safe single-flight locking:** under multi-threaded Active Scans, only one thread calls the refresh API while other threads wait and share the new token. Works cleanly for both fixed and rotating refresh tokens.
- **Simple re-login fallback:** if the refresh request fails (e.g., refresh token expired), automatically runs a configured single-request login flow to recover the session.
- **401 retry safety net + circuit breaker:** if a request still gets a session-expired response (configurable status codes or regex), renews once and replays that request transparently. Also includes an opt-in **retry missing-token 401s** option on the *Expiry & retry* tab to inject the current token and replay when a 401 request had no token at all. Pauses after repeated consecutive failures to avoid account lockouts.
- **Preserves JWT security checks (Smart replace mode):** only replaces tokens issued by the extension or stale copies of the same session. Tampered tokens (changed claims/headers, modified/stripped signatures, `alg=none`, appended payloads) are left untouched.
- **Active Scan Job Queue (`Scan queue` tab):** select 1 or multiple requests (e.g., 10 requests in Proxy history / Site map / Repeater) → right-click **Extensions → JWT Session Keeper → Add to Active Scan queue** to run Burp Pro Active Scans **sequentially** (default `1` at a time, or configurable `1–10` concurrent scans) with optional cooldown delay, duplicate skipping, live request/issue tracking, reorder/skip/re-queue controls, and automatic fresh-JWT injection into each queued request before its scan starts.
- **Burp Target Scope native:** always enforces Burp Suite's **Target → Scope** via Montoya's `Scope` API (`api.scope().isInScope(...)`) with live `ScopeChangeHandler` updates, an out-of-scope counter, and a one-click button to add the target host to Burp Target Scope.
- **Project persistence:** configuration and tokens are saved inside your Burp project file.
- **Optional Session Handling Action:** also registers as `JWT Session Keeper: inject token` under *Settings → Sessions* if you prefer Burp's native rule scoping.

## Build

Requires **JDK 21**. The Gradle wrapper (`gradlew` / `gradlew.bat`) is included.

```powershell
.\gradlew.bat clean check jar
```

Output JAR: `build/libs/jwt-session-keeper-1.2.0.jar` (self-contained fat JAR bundling Gson; Montoya API is provided by Burp at runtime).

## Load into Burp Suite

1. Open Burp Suite Pro → **Extensions** → **Installed** → **Add**.
2. Set **Extension type** to **Java**.
3. Select `build/libs/jwt-session-keeper-1.2.0.jar` and click **Next**.
4. A new **JWT Keeper** tab appears in the top bar.

## Quick Start

1. In **Proxy → HTTP history**, find your **refresh API request**, right-click it, and choose:
   **Extensions → JWT Session Keeper → Use as REFRESH request**.
   - The extension extracts the host/port/TLS settings, replaces the refresh token with `{{refresh_token}}`, stores the refresh token, and auto-detects where the new access token appears in the response.
2. *(Optional)* Right-click your **login request** → **Use as LOGIN request (re-login fallback)** in case the refresh token itself expires during a long scan.
3. *(Optional)* Right-click any authenticated API request → **Detect token placement from this API request**, or configure custom header / cookie / parameter placements manually on the **Token placement** tab.
4. Open the **JWT Keeper** tab, click **Test this request** on the **Refresh request** tab to verify extraction, then tick **Enabled** (and click **Save settings**).
5. Make sure your target is included in Burp's **Target → Scope** (JWT Keeper always follows Burp Suite's Target Scope; exclude logout/revoke endpoints from scope so the scanner doesn't terminate its own session), then either start an Active Scan directly or select multiple requests → **Extensions → JWT Session Keeper → Add to Active Scan queue** to scan them sequentially from the **Scan queue** tab.

## Notes on Smart Replace Mode

- **Smart (default):** overwrites only tokens issued by this extension or older copies from the same session (same header and non-volatile claims, valid signature, expiry not later than the current token). Leaves scanner-modified JWTs untouched.
- **Always:** unconditionally writes the current token into configured locations. Use this if your target uses opaque (non-JWT) access tokens.
