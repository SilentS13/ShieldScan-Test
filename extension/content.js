(() => {
    const PHISHING_PHRASES = [
        "verify your account",
        "account has been suspended",
        "unusual sign-in activity",
        "confirm your password",
        "update your payment",
        "urgent action required",
        "your account will be locked"
    ];

    const TITLE_BRANDS = [
        "google", "amazon", "paypal", "facebook", "instagram",
        "netflix", "microsoft", "linkedin", "apple", "icloud",
        "chase", "wellsfargo", "bankofamerica"
    ];

    function inspectPage() {
        try {
            const hasPassword = Boolean(document.querySelector('input[type="password"]'));
            const forms = Array.from(document.querySelectorAll("form")).slice(0, 20);
            const hasForm = forms.length > 0;

            let externalFormAction = null;
            if (hasForm) {
                const currentHost = window.location.hostname.toLowerCase();
                for (const form of forms) {
                    const actionAttr = form.getAttribute("action");
                    if (!actionAttr || actionAttr.startsWith("#") || actionAttr.startsWith("javascript:")) {
                        continue;
                    }
                    try {
                        const actionUrl = new URL(actionAttr, window.location.href);
                        if (
                            (actionUrl.protocol === "http:" || actionUrl.protocol === "https:") &&
                            actionUrl.hostname.toLowerCase() !== currentHost
                        ) {
                            externalFormAction = actionUrl.hostname.toLowerCase();
                            break;
                        }
                    } catch {
                        // Ignore malformed action URLs
                    }
                }
            }

            const matchedPhrases = [];
            let titleBrand = null;
            if (hasPassword || hasForm) {
                const titleLower = (document.title || "").toLowerCase();
                if (hasPassword) {
                    titleBrand = TITLE_BRANDS.find((b) => titleLower.includes(b)) || null;
                }
                const bodyText = (document.body?.innerText || "").slice(0, 2000);
                const sample = `${titleLower} ${bodyText}`.toLowerCase();
                for (const phrase of PHISHING_PHRASES) {
                    if (sample.includes(phrase)) {
                        matchedPhrases.push(phrase);
                        break;
                    }
                }
            }

            chrome.runtime.sendMessage({
                type: "SHIELDSCAN_CONTENT_SIGNALS",
                url: window.location.href,
                signals: {
                    hasPassword,
                    hasForm,
                    externalFormAction,
                    matchedPhrases,
                    titleBrand
                }
            });
        } catch {
            // Never interfere with page execution
        }
    }

    inspectPage();
})();
