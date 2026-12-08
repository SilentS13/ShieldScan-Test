import { FREE_HOSTING_DOMAINS, SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS } from "./config.js";

export function calculateEntropy(text) {
    if (!text || text.length === 0) return 0;

    const counts = new Map();
    for (const ch of text) {
        counts.set(ch, (counts.get(ch) || 0) + 1);
    }

    const len = text.length;
    let entropy = 0;
    for (const count of counts.values()) {
        const p = count / len;
        entropy -= p * Math.log2(p);
    }
    return Number(entropy.toFixed(3));
}

export function hasNumberLetterMix(domain) {
    if (!domain) return false;
    let hasLetter = false;
    let hasDigit = false;
    for (const ch of domain) {
        if (ch >= "0" && ch <= "9") hasDigit = true;
        else if ((ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z")) hasLetter = true;
        if (hasLetter && hasDigit) return true;
    }
    return false;
}

export function extractFeatures(rawUrl, parsed) {
    const urlObj = parsed.urlObj;
    const hostAndPath = `${parsed.hostname}${urlObj.pathname}`;
    const specialMatches = rawUrl.match(/[^\w]/g);

    return {
        length: rawUrl.length,
        dots: (parsed.hostname.match(/\./g) || []).length,
        hyphens: (parsed.hostname.match(/-/g) || []).length,
        specialChars: specialMatches ? specialMatches.length : 0,
        hasIp: parsed.isIp,
        https: urlObj.protocol === "https:",
        entropy: calculateEntropy(hostAndPath),
        domain: parsed.mainDomain,
        tld: parsed.tld,
        subdomainCount: parsed.subdomainCount,
        numLetterMix: hasNumberLetterMix(parsed.mainDomain),
        hasAtSymbol: Boolean(urlObj.username || urlObj.password),
        hasPunycode: parsed.hostname.split(".").some((label) => label.startsWith("xn--"))
    };
}

export function analyzeUrl(features, parsed) {
    let score = 0;
    const reasons = [];

    if (features.hasIp) {
        score += 0.55;
        reasons.push("IP address used instead of a domain name");
    }

    if (features.hasAtSymbol) {
        score += 0.45;
        reasons.push("URL contains '@' authority obfuscation");
    }

    if (features.hasPunycode) {
        score += 0.35;
        reasons.push("Punycode (IDN) domain detected");
    }

    const rootTld = parsed.tld.split(".").pop();
    if (rootTld && SUSPICIOUS_TLDS.has(rootTld)) {
        score += 0.30;
        reasons.push(`High-risk TLD (.${parsed.tld})`);
    }

    if (features.length > 140) {
        score += 0.25;
        reasons.push("Unusually long URL");
    } else if (features.length > 90) {
        score += 0.12;
        reasons.push("Long URL");
    }

    if (features.hyphens > 2) {
        score += 0.20;
        reasons.push("Excessive hyphens in domain");
    }

    if (features.subdomainCount >= 3) {
        score += 0.20;
        reasons.push("Excessive subdomain nesting");
    }

    if (features.entropy > 4.2) {
        score += 0.20;
        reasons.push("High-entropy random-looking host/path");
    }

    if (
        FREE_HOSTING_DOMAINS.has(parsed.registeredDomain) &&
        parsed.subdomain &&
        ((features.hyphens >= 3 && features.entropy > 4.0) ||
            (parsed.subdomain.length >= 24 && hasNumberLetterMix(parsed.subdomain) && features.entropy > 4.2))
    ) {
        score += 0.55;
        reasons.push("High-entropy auto-generated subdomain on shared hosting");
    }

    if (features.numLetterMix) {
        score += 0.10;
    }

    const hostLower = parsed.hostname;
    const matchedHostKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => hostLower.includes(kw));
    if (matchedHostKeywords.length > 0) {
        const kwScore = Math.min(0.25 + (matchedHostKeywords.length - 1) * 0.10, 0.45);
        score += kwScore;
        reasons.push(`Suspicious domain keyword: ${matchedHostKeywords.join(", ")}`);
    }

    if (!features.https) {
        const extra = matchedHostKeywords.length > 0 ? 0.25 : 0.12;
        score += extra;
        reasons.push("Unencrypted HTTP connection");
    }

    return {
        score: Math.min(score, 1),
        reasons
    };
}
