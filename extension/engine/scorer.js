import { FREE_HOSTING_DOMAINS } from "./config.js";

export function classify(score) {
    if (score < 0.30) return "SAFE";
    if (score < 0.65) return "SUSPICIOUS";
    return "MALICIOUS";
}

export function computeConfidence(score, label) {
    if (label === "SAFE") {
        const pct = Math.round((1 - Math.min(score, 0.30) / 0.30) * 35 + 65);
        return `${pct}%`;
    }
    if (label === "SUSPICIOUS") {
        const distFromCenter = Math.abs(score - 0.475);
        const pct = Math.round((1 - Math.min(distFromCenter / 0.175, 1)) * 30 + 60);
        return `${pct}%`;
    }
    const pct = Math.round(((Math.min(Math.max(score, 0.65), 1) - 0.65) / 0.35) * 30 + 70);
    return `${pct}%`;
}

export function analyzeContentSignals(signals) {
    if (!signals) {
        return { score: 0, reasons: [] };
    }

    let score = 0;
    const reasons = [];

    if (signals.hasPassword && signals.hasForm) {
        score += 0.25;
        reasons.push("Login form detected on page");
    } else if (signals.hasPassword) {
        score += 0.10;
        reasons.push("Password input detected on page");
    }

    if (signals.externalFormAction) {
        score += 0.45;
        reasons.push(`Form submits credentials to external host (${signals.externalFormAction})`);
    }

    if (Array.isArray(signals.matchedPhrases) && signals.matchedPhrases.length > 0) {
        score += 0.30;
        reasons.push(`Urgent credential prompt detected ("${signals.matchedPhrases[0]}")`);
    }

    if (signals.titleBrand && signals.hasPassword) {
        score += 0.30;
        reasons.push(`Page title impersonates "${signals.titleBrand}" alongside a password field`);
    }

    return {
        score: Math.min(score, 1),
        reasons
    };
}

export function evaluateScan({
    url,
    parsed,
    features,
    urlResult,
    typoResult,
    contentResult = { score: 0, reasons: [] },
    rdapResult = { score: 0, reasons: [], ageDays: null },
    trusted = false,
    banned = false,
    allowlisted = false
}) {
    if (allowlisted) {
        return {
            url,
            domain: parsed?.registeredDomain || "",
            label: "SAFE",
            score: 0,
            confidence: "100%",
            allowlisted: true,
            reasons: ["User allowlisted this domain"],
            explanation: "This site is allowed by your local whitelist.",
            features: features || {},
            ageDays: rdapResult.ageDays ?? null,
            scannedAt: Date.now()
        };
    }

    if (trusted) {
        return {
            url,
            domain: parsed?.registeredDomain || "",
            label: "SAFE",
            score: 0,
            confidence: "100%",
            reasons: ["Verified trusted domain"],
            explanation: "This website belongs to the built-in trusted domains list.",
            features: features || {},
            ageDays: rdapResult.ageDays ?? null,
            scannedAt: Date.now()
        };
    }

    if (banned) {
        return {
            url,
            domain: parsed?.registeredDomain || "",
            label: "MALICIOUS",
            score: 1,
            confidence: "100%",
            reasons: ["Domain is in local blocklist"],
            explanation: "Blocked because this domain matches the known phishing blocklist.",
            features: features || {},
            ageDays: rdapResult.ageDays ?? null,
            scannedAt: Date.now()
        };
    }

    const reasons = [
        ...urlResult.reasons,
        ...typoResult.reasons,
        ...contentResult.reasons,
        ...rdapResult.reasons
    ];

    let finalScore =
        0.35 * urlResult.score +
        0.40 * typoResult.score +
        0.25 * contentResult.score +
        0.20 * rdapResult.score;

    // Cross-layer synergy: login form + brand mimicry or suspicious URL
    if (contentResult.score >= 0.25 && typoResult.score >= 0.7) {
        finalScore += 0.30;
        reasons.push("High-risk phishing pattern: login form on brand-mimicking domain");
    } else if (contentResult.score >= 0.45 && urlResult.score >= 0.25) {
        finalScore += 0.25;
        reasons.push("Suspicious form behavior on risky URL");
    } else if (typoResult.score >= 0.75 && urlResult.score >= 0.25) {
        finalScore += 0.25;
    } else if (typoResult.score >= 0.75 && rdapResult.score >= 0.50) {
        finalScore += 0.25;
    }

    if (typoResult.score >= 0.75 && FREE_HOSTING_DOMAINS.has(parsed?.registeredDomain)) {
        finalScore += 0.20;
    }

    if (features?.hasPunycode) {
        finalScore = Math.max(finalScore, 0.35);
    }

    finalScore = Number(Math.min(Math.max(finalScore, 0), 1).toFixed(3));
    const label = classify(finalScore);
    const confidence = computeConfidence(finalScore, label);

    let explanation;
    if (reasons.length === 0) {
        explanation = "No phishing indicators detected across on-device URL, brand, or page checks.";
    } else if (label === "SAFE") {
        explanation = `Low risk overall, minor note: ${reasons.join("; ")}.`;
    } else {
        explanation = `Flagged as ${label} because: ${reasons.join("; ")}.`;
    }

    return {
        url,
        domain: parsed?.registeredDomain || "",
        label,
        score: finalScore,
        confidence,
        reasons,
        explanation,
        features: features || {},
        ageDays: rdapResult.ageDays ?? null,
        scannedAt: Date.now()
    };
}
