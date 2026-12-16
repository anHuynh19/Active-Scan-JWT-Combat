package io.activescan.jwtkeeper.burp;

import burp.api.montoya.http.sessions.ActionResult;
import burp.api.montoya.http.sessions.SessionHandlingAction;
import burp.api.montoya.http.sessions.SessionHandlingActionData;
import io.activescan.jwtkeeper.core.Config;

/**
 * Optional integration with Burp's own session handling rules:
 * Settings &gt; Sessions &gt; Add rule &gt; "Invoke a Burp extension" &gt; "JWT Session Keeper: inject token".
 * Tool/scope filtering is then controlled by the Burp rule instead of the extension settings.
 */
public final class KeeperSessionAction implements SessionHandlingAction {

    private final ConfigStore store;
    private final TokenInjector injector;

    public KeeperSessionAction(ConfigStore store, TokenInjector injector) {
        this.store = store;
        this.injector = injector;
    }

    @Override
    public String name() {
        return "JWT Session Keeper: inject token";
    }

    @Override
    public ActionResult performAction(SessionHandlingActionData data) {
        Config c = store.get();
        return ActionResult.actionResult(injector.inject(data.request(), c), data.annotations());
    }
}
