package io.activescan.jwtkeeper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import io.activescan.jwtkeeper.burp.BurpFlows;
import io.activescan.jwtkeeper.burp.BurpScanLauncher;
import io.activescan.jwtkeeper.burp.ConfigStore;
import io.activescan.jwtkeeper.burp.KeeperContextMenu;
import io.activescan.jwtkeeper.burp.KeeperHttpHandler;
import io.activescan.jwtkeeper.burp.KeeperSessionAction;
import io.activescan.jwtkeeper.burp.TokenInjector;
import io.activescan.jwtkeeper.core.KeeperLog;
import io.activescan.jwtkeeper.core.ScanQueue;
import io.activescan.jwtkeeper.core.TokenManager;
import io.activescan.jwtkeeper.ui.KeeperTab;

import javax.swing.SwingUtilities;
import java.time.Clock;
import java.util.concurrent.atomic.AtomicReference;

/** Entry point loaded by Burp Suite (Extensions &gt; Add &gt; Java). */
public final class JwtSessionKeeper implements BurpExtension {

    public static final String NAME = "JWT Session Keeper";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);

        KeeperLog log = new KeeperLog();
        log.addSink(api.logging()::logToOutput);

        ConfigStore store = new ConfigStore(api.persistence().extensionData(), log);

        AtomicReference<TokenManager> tmRef = new AtomicReference<>();
        BurpFlows flows = new BurpFlows(api, store::get, tmRef::get);
        TokenManager tokens = new TokenManager(store::get, flows, log, Clock.systemUTC());
        tmRef.set(tokens);
        store.restoreTokens(tokens);
        tokens.addListener(() -> store.saveTokens(tokens));

        TokenInjector injector = new TokenInjector(tokens);
        KeeperHttpHandler handler = new KeeperHttpHandler(api, store, tokens, injector, log);
        api.http().registerHttpHandler(handler);
        api.http().registerSessionHandlingAction(new KeeperSessionAction(store, injector));

        BurpScanLauncher scanLauncher = new BurpScanLauncher(api, store, injector, log);
        ScanQueue scanQueue = new ScanQueue(store::get, scanLauncher, log, Clock.systemUTC());

        KeeperTab tab = createTabOnEdt(api, store, tokens, flows, handler, scanQueue, log);
        api.userInterface().registerSuiteTab("JWT Keeper", tab.component());
        api.userInterface().registerContextMenuItemsProvider(new KeeperContextMenu(api, store, tokens, scanQueue, log));
        api.extension().registerUnloadingHandler(() -> {
            scanQueue.dispose();
            SwingUtilities.invokeLater(tab::dispose);
        });

        log.info(NAME + " loaded. Right-click your refresh request > JWT Session Keeper > Use as REFRESH request to get started.");
    }

    private static KeeperTab createTabOnEdt(MontoyaApi api, ConfigStore store, TokenManager tokens, BurpFlows flows,
                                            KeeperHttpHandler handler, ScanQueue scanQueue, KeeperLog log) {
        if (SwingUtilities.isEventDispatchThread()) {
            return new KeeperTab(api, store, tokens, flows, handler, scanQueue, log);
        }
        AtomicReference<KeeperTab> ref = new AtomicReference<>();
        try {
            SwingUtilities.invokeAndWait(() -> ref.set(new KeeperTab(api, store, tokens, flows, handler, scanQueue, log)));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize JWT Keeper UI", e);
        }
        return ref.get();
    }
}
