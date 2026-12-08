import { finalizeAnalysis, runStaticAnalysis } from "./engine/analyzer.js";
import { checkDomainAgeRdap } from "./engine/rdapChecker.js";

const tabStates = new Map();
const STORAGE_TAB_PREFIX = "tabResult_";
const SETTINGS_KEY = "settings";
const ALLOWLIST_KEY = "allowlistedDomains";

function getTabStorageArea() {
    return chrome.storage.session || chrome.storage.local;
}

async function getSettings() {
    try {
        const data = await chrome.storage.local.get(SETTINGS_KEY);
        return {
            rdapEnabled: true,
            ...(data[SETTINGS_KEY] || {})
        };
    } catch {
        return { rdapEnabled: true };
    }
}

async function getAllowlist() {
    try {
        const data = await chrome.storage.local.get(ALLOWLIST_KEY);
        return Array.isArray(data[ALLOWLIST_KEY]) ? data[ALLOWLIST_KEY] : [];
    } catch {
        return [];
    }
}

async function saveTabResult(tabId, result) {
    try {
        await getTabStorageArea().set({ [`${STORAGE_TAB_PREFIX}${tabId}`]: result });
    } catch {
        // Ignore storage write failure
    }
}

async function removeTabResult(tabId) {
    tabStates.delete(tabId);
    try {
        await getTabStorageArea().remove(`${STORAGE_TAB_PREFIX}${tabId}`);
    } catch {
        // Ignore cleanup failure
    }
}

function updateBadge(tabId, label) {
    const badgeConfig = {
        SAFE: { text: "✓", color: "#16a34a" },
        SUSPICIOUS: { text: "!", color: "#d97706" },
        MALICIOUS: { text: "✕", color: "#dc2626" }
    }[label];

    if (!badgeConfig) {
        chrome.action.setBadgeText({ text: "", tabId });
        return;
    }

    chrome.action.setBadgeText({ text: badgeConfig.text, tabId });
    chrome.action.setBadgeBackgroundColor({ color: badgeConfig.color, tabId });
}

function redirectToBlockPage(tabId, result) {
    const blockUrl = new URL(chrome.runtime.getURL("block.html"));
    blockUrl.searchParams.set("url", result.url);
    blockUrl.searchParams.set("domain", result.domain || "");
    blockUrl.searchParams.set("score", String(Math.round(result.score * 100)));
    blockUrl.searchParams.set("reasons", JSON.stringify(result.reasons || []));
    chrome.tabs.update(tabId, { url: blockUrl.toString() });
}

async function applyResult(tabId, state, result) {
    state.latestResult = result;
    await saveTabResult(tabId, result);
    updateBadge(tabId, result.label);

    if (result.label === "MALICIOUS" && !state.redirected) {
        state.redirected = true;
        redirectToBlockPage(tabId, result);
    }
}

async function scanTabUrl(tabId, url) {
    const existing = tabStates.get(tabId);
    if (existing && existing.url === url && existing.latestResult) {
        return existing.latestResult;
    }

    const allowlist = await getAllowlist();
    const staticState = runStaticAnalysis(url, { allowlistedDomains: allowlist });

    if (!staticState) {
        await removeTabResult(tabId);
        updateBadge(tabId, null);
        return null;
    }

    const state = {
        url,
        staticState,
        contentSignals: null,
        rdapResult: null,
        latestResult: staticState.result,
        redirected: false
    };
    tabStates.set(tabId, state);

    await applyResult(tabId, state, staticState.result);

    // Non-blocking optional RDAP check for untrusted, non-banned external domains
    if (
        !staticState.trusted &&
        !staticState.banned &&
        !staticState.allowlisted &&
        !staticState.parsed.isIp
    ) {
        const settings = await getSettings();
        if (settings.rdapEnabled) {
            checkDomainAgeRdap(staticState.parsed.registeredDomain, { enabled: true })
                .then(async (rdapResult) => {
                    const current = tabStates.get(tabId);
                    if (!current || current.url !== url) return;
                    current.rdapResult = rdapResult;
                    if (rdapResult.score > 0 || rdapResult.ageDays !== null) {
                        const updated = finalizeAnalysis(current.staticState, {
                            contentSignals: current.contentSignals,
                            rdapResult: current.rdapResult
                        });
                        await applyResult(tabId, current, updated);
                    }
                })
                .catch(() => {});
        }
    }

    return state.latestResult;
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    const targetUrl = changeInfo.url || (changeInfo.status === "loading" ? tab?.url : null);
    if (!targetUrl) return;

    const blockPrefix = chrome.runtime.getURL("block.html");
    if (targetUrl.startsWith(blockPrefix)) {
        return;
    }

    scanTabUrl(tabId, targetUrl);
});

chrome.tabs.onRemoved.addListener((tabId) => {
    removeTabResult(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type === "SHIELDSCAN_CONTENT_SIGNALS" && sender.tab?.id !== undefined) {
        const tabId = sender.tab.id;
        (async () => {
            let state = tabStates.get(tabId);
            if (!state || state.url !== message.url) {
                await scanTabUrl(tabId, message.url);
                state = tabStates.get(tabId);
            }
            if (!state) return;

            state.contentSignals = message.signals;
            const updated = finalizeAnalysis(state.staticState, {
                contentSignals: state.contentSignals,
                rdapResult: state.rdapResult
            });
            await applyResult(tabId, state, updated);
        })();
        return false;
    }

    if (message?.type === "SHIELDSCAN_RESCAN_TAB" && typeof message.tabId === "number") {
        (async () => {
            tabStates.delete(message.tabId);
            const result = await scanTabUrl(message.tabId, message.url);
            sendResponse({ ok: true, result });
        })();
        return true;
    }

    if (message?.type === "SHIELDSCAN_ALLOW_DOMAIN" && message.domain) {
        (async () => {
            const list = await getAllowlist();
            if (!list.includes(message.domain)) {
                list.push(message.domain);
                await chrome.storage.local.set({ [ALLOWLIST_KEY]: list });
            }
            for (const [id, st] of tabStates.entries()) {
                if (st?.staticState?.parsed?.registeredDomain === message.domain) {
                    tabStates.delete(id);
                }
            }
            sendResponse({ ok: true });
        })();
        return true;
    }

    if (message?.type === "SHIELDSCAN_REMOVE_ALLOW_DOMAIN" && message.domain) {
        (async () => {
            const list = await getAllowlist();
            const updated = list.filter((d) => d !== message.domain);
            await chrome.storage.local.set({ [ALLOWLIST_KEY]: updated });
            for (const [id, st] of tabStates.entries()) {
                if (st?.staticState?.parsed?.registeredDomain === message.domain) {
                    tabStates.delete(id);
                }
            }
            sendResponse({ ok: true });
        })();
        return true;
    }

    return false;
});
