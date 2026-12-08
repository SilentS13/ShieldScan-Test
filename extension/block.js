(() => {
    const params = new URLSearchParams(window.location.search);
    const blockedUrl = params.get("url") || "";
    const domain = params.get("domain") || "";
    const score = params.get("score") || "100";

    let reasons = [];
    try {
        const parsed = JSON.parse(params.get("reasons") || "[]");
        if (Array.isArray(parsed)) reasons = parsed;
    } catch {
        reasons = [];
    }

    document.getElementById("summary").textContent =
        "ShieldScan intercepted this site on-device because multiple phishing indicators were triggered.";
    document.getElementById("scoreBadge").textContent = `Risk Score: ${score}%`;
    document.getElementById("domainBadge").textContent = domain ? `Host: ${domain}` : "Untrusted Host";
    document.getElementById("blockedUrl").textContent = blockedUrl || domain || "Blocked URL";

    const reasonsEl = document.getElementById("reasonsList");
    if (reasons.length === 0) {
        reasonsEl.textContent = "• Flagged by on-device phishing detection.";
    } else {
        reasons.forEach((reason) => {
            const item = document.createElement("div");
            item.textContent = `• ${reason}`;
            reasonsEl.appendChild(item);
        });
    }

    document.getElementById("goBackBtn").addEventListener("click", () => {
        if (window.history.length > 2) {
            window.history.go(-2);
        } else {
            window.location.href = "about:blank";
        }
    });

    document.getElementById("allowBtn").addEventListener("click", () => {
        const target = blockedUrl;
        const safeHttp = target.startsWith("http://") || target.startsWith("https://");
        if (!domain || !safeHttp) return;

        chrome.runtime.sendMessage(
            { type: "SHIELDSCAN_ALLOW_DOMAIN", domain },
            () => {
                window.location.href = target;
            }
        );
    });
})();
