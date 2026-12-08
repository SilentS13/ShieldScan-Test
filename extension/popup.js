const STORAGE_TAB_PREFIX = "tabResult_";
const SETTINGS_KEY = "settings";
const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 33;

let activeTabId = null;
let activeTabUrl = null;
let activeDomain = null;

function getTabStorageArea() {
    return chrome.storage.session || chrome.storage.local;
}

function setGauge(percent, color) {
    const clamped = Math.min(Math.max(percent, 0), 100);
    const fill = document.getElementById("gaugeFill");
    const scoreValue = document.getElementById("scoreValue");
    const offset = GAUGE_CIRCUMFERENCE * (1 - clamped / 100);

    fill.style.strokeDashoffset = String(offset);
    fill.style.stroke = color;
    scoreValue.textContent = `${clamped}%`;
    scoreValue.style.color = color;
}

function setLayerChips(res) {
    const urlChip = document.getElementById("layerUrl");
    const typoChip = document.getElementById("layerTypo");
    const domChip = document.getElementById("layerDom");
    const rdapChip = document.getElementById("layerRdap");

    [urlChip, typoChip, domChip, rdapChip].forEach((el) => {
        el.className = "layer-chip";
    });

    if (!res) return;

    const reasonsText = (res.reasons || []).join(" | ").toLowerCase();

    urlChip.classList.add(
        reasonsText.includes("tld") ||
        reasonsText.includes("ip address") ||
        reasonsText.includes("keyword") ||
        reasonsText.includes("punycode") ||
        reasonsText.includes("entropy") ||
        reasonsText.includes("http")
            ? "warn"
            : "ok"
    );

    typoChip.classList.add(
        reasonsText.includes("mimics") ||
        reasonsText.includes("brand") ||
        reasonsText.includes("blocklist")
            ? "alert"
            : "ok"
    );

    domChip.classList.add(
        reasonsText.includes("external host") ||
        reasonsText.includes("impersonates") ||
        reasonsText.includes("credential")
            ? "alert"
            : reasonsText.includes("login form") || reasonsText.includes("password")
                ? "warn"
                : "ok"
    );

    if (res.ageDays !== null && res.ageDays !== undefined) {
        rdapChip.classList.add(res.ageDays < 30 ? "alert" : res.ageDays < 90 ? "warn" : "ok");
    } else {
        rdapChip.classList.add("ok");
    }
}

function renderReasons(reasons, dotColor) {
    const reasonsEl = document.getElementById("reasons");
    reasonsEl.innerHTML = "";

    const items = Array.isArray(reasons) && reasons.length > 0
        ? reasons
        : ["No suspicious indicators detected"];

    items.forEach((reason) => {
        const row = document.createElement("div");
        row.className = "reason-item";

        const dot = document.createElement("span");
        dot.className = "reason-dot";
        dot.style.background = dotColor;

        const text = document.createElement("span");
        text.textContent = reason;

        row.appendChild(dot);
        row.appendChild(text);
        reasonsEl.appendChild(row);
    });
}

function renderEmptyState(url, message) {
    const card = document.getElementById("verdictCard");
    const status = document.getElementById("status");
    const riskBadge = document.getElementById("riskBadge");
    const urlEl = document.getElementById("url");
    const metaEl = document.getElementById("domainMeta");
    const confidenceEl = document.getElementById("confidenceText");
    const explanationEl = document.getElementById("explanation");
    const revokeBtn = document.getElementById("revokeAllowBtn");

    activeDomain = null;
    if (revokeBtn) revokeBtn.hidden = true;

    card.className = "verdict-card state-neutral";
    status.textContent = "NOT SCANNED";
    status.style.color = "#94a3b8";
    riskBadge.textContent = "INTERNAL";
    riskBadge.style.color = "#94a3b8";
    riskBadge.style.background = "#1e293b";

    setGauge(0, "#64748b");
    setLayerChips(null);

    urlEl.textContent = url || "No active webpage";
    confidenceEl.textContent = "Local / browser pages are bypassed";
    metaEl.textContent = "Zero overhead";
    renderReasons(["Internal or local page — scan skipped"], "#64748b");
    explanationEl.textContent = message;
}

function updateUI(res) {
    if (!res) return;

    const card = document.getElementById("verdictCard");
    const status = document.getElementById("status");
    const riskBadge = document.getElementById("riskBadge");
    const urlEl = document.getElementById("url");
    const metaEl = document.getElementById("domainMeta");
    const confidenceEl = document.getElementById("confidenceText");
    const explanationEl = document.getElementById("explanation");
    const revokeBtn = document.getElementById("revokeAllowBtn");

    activeDomain = res.domain || null;
    if (revokeBtn) {
        revokeBtn.hidden = !res.allowlisted;
    }

    urlEl.textContent = res.url || "";
    metaEl.textContent = res.ageDays !== null && res.ageDays !== undefined
        ? `${res.domain} • ${res.ageDays}d old`
        : (res.domain || "Unknown host");

    let riskLevel = "LOW RISK";
    let color = "#22c55e";
    let cardClass = "verdict-card state-safe";
    let badgeBg = "rgba(34, 197, 94, 0.14)";

    if (res.label === "SUSPICIOUS" || (res.score >= 0.30 && res.score < 0.65)) {
        riskLevel = "MEDIUM RISK";
        color = "#f59e0b";
        cardClass = "verdict-card state-suspicious";
        badgeBg = "rgba(245, 158, 11, 0.15)";
    } else if (res.label === "MALICIOUS" || res.score >= 0.65) {
        riskLevel = "HIGH RISK";
        color = "#ef4444";
        cardClass = "verdict-card state-malicious";
        badgeBg = "rgba(239, 68, 68, 0.16)";
    }

    card.className = cardClass;
    status.textContent = res.label;
    status.style.color = color;
    riskBadge.textContent = riskLevel;
    riskBadge.style.color = color;
    riskBadge.style.background = badgeBg;

    const pct = Math.round((res.score || 0) * 100);
    setGauge(pct, color);
    setLayerChips(res);

    confidenceEl.textContent = `Confidence: ${res.confidence || "100%"}`;
    renderReasons(res.reasons, color);
    explanationEl.textContent = res.explanation || "Scan complete.";
}

function isScannableUrl(url) {
    return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

async function loadSettings() {
    const rdapToggle = document.getElementById("rdapToggle");
    try {
        const data = await chrome.storage.local.get(SETTINGS_KEY);
        const settings = data[SETTINGS_KEY] || { rdapEnabled: true };
        rdapToggle.checked = settings.rdapEnabled !== false;
    } catch {
        rdapToggle.checked = true;
    }

    rdapToggle.addEventListener("change", async () => {
        try {
            const data = await chrome.storage.local.get(SETTINGS_KEY);
            const current = data[SETTINGS_KEY] || {};
            await chrome.storage.local.set({
                [SETTINGS_KEY]: { ...current, rdapEnabled: rdapToggle.checked }
            });
        } catch {
            // Ignore write errors
        }
    });
}

async function loadActiveTabResult() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) {
        renderEmptyState("", "Open an HTTP/HTTPS webpage to scan.");
        return;
    }

    activeTabId = tab.id;
    activeTabUrl = tab.url;

    if (!isScannableUrl(tab.url)) {
        renderEmptyState(tab.url, "Browser internal and local pages are not scanned.");
        return;
    }

    const key = `${STORAGE_TAB_PREFIX}${tab.id}`;
    const stored = await getTabStorageArea().get(key);
    if (stored[key] && stored[key].url === tab.url) {
        updateUI(stored[key]);
        return;
    }

    chrome.runtime.sendMessage(
        { type: "SHIELDSCAN_RESCAN_TAB", tabId: tab.id, url: tab.url },
        (response) => {
            if (chrome.runtime.lastError) return;
            if (response?.result) {
                updateUI(response.result);
            } else {
                renderEmptyState(tab.url, "Local/private addresses are skipped.");
            }
        }
    );
}

document.getElementById("copyUrlBtn").addEventListener("click", async () => {
    if (!activeTabUrl) return;
    try {
        await navigator.clipboard.writeText(activeTabUrl);
        const btn = document.getElementById("copyUrlBtn");
        btn.textContent = "Copied";
        setTimeout(() => {
            btn.textContent = "Copy";
        }, 1200);
    } catch {
        // Ignore clipboard errors
    }
});

document.getElementById("revokeAllowBtn").addEventListener("click", () => {
    if (!activeDomain || activeTabId === null || !isScannableUrl(activeTabUrl)) return;
    chrome.runtime.sendMessage(
        { type: "SHIELDSCAN_REMOVE_ALLOW_DOMAIN", domain: activeDomain },
        () => {
            if (chrome.runtime.lastError) return;
            chrome.runtime.sendMessage(
                { type: "SHIELDSCAN_RESCAN_TAB", tabId: activeTabId, url: activeTabUrl },
                (response) => {
                    if (chrome.runtime.lastError) return;
                    if (response?.result) {
                        updateUI(response.result);
                    }
                }
            );
        }
    );
});

document.getElementById("rescanBtn").addEventListener("click", () => {
    if (activeTabId === null || !isScannableUrl(activeTabUrl)) return;
    chrome.runtime.sendMessage(
        { type: "SHIELDSCAN_RESCAN_TAB", tabId: activeTabId, url: activeTabUrl },
        (response) => {
            if (chrome.runtime.lastError) return;
            if (response?.result) {
                updateUI(response.result);
            }
        }
    );
});

getTabStorageArea().onChanged.addListener((changes) => {
    if (activeTabId === null) return;
    const key = `${STORAGE_TAB_PREFIX}${activeTabId}`;
    if (changes[key]?.newValue) {
        updateUI(changes[key].newValue);
    }
});

loadSettings();
loadActiveTabResult();
