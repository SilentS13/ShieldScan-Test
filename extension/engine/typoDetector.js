import { KNOWN_BRANDS, SUSPICIOUS_TLDS, TRUSTED_DOMAINS } from "./config.js";

export function levenshtein(a, b) {
    if (a === b) return 0;
    if (a.length < b.length) return levenshtein(b, a);
    if (b.length === 0) return a.length;

    let prev = new Array(b.length + 1);
    let curr = new Array(b.length + 1);

    for (let j = 0; j <= b.length; j++) {
        prev[j] = j;
    }

    for (let i = 0; i < a.length; i++) {
        curr[0] = i + 1;
        const c1 = a.charCodeAt(i);
        for (let j = 0; j < b.length; j++) {
            const cost = c1 === b.charCodeAt(j) ? 0 : 1;
            const ins = prev[j + 1] + 1;
            const del = curr[j] + 1;
            const sub = prev[j] + cost;
            curr[j + 1] = ins < del ? (ins < sub ? ins : sub) : (del < sub ? del : sub);
        }
        [prev, curr] = [curr, prev];
    }

    return prev[b.length];
}

export function normalizeDigitsOnly(text) {
    return text
        .replace(/0/g, "o")
        .replace(/1/g, "l")
        .replace(/3/g, "e")
        .replace(/4/g, "a")
        .replace(/5/g, "s")
        .replace(/7/g, "t");
}

export function normalizeHomoglyphs(text) {
    return normalizeDigitsOnly(text)
        .replace(/rn/g, "m")
        .replace(/vv/g, "w");
}

const COMMON_WORD_BRANDS = new Set(["apple", "chase"]);

export function detectTypo(parsed) {
    if (!parsed || parsed.isIp || !parsed.mainDomain) {
        return { score: 0, reasons: [] };
    }

    if (TRUSTED_DOMAINS.has(parsed.registeredDomain)) {
        return { score: 0, reasons: [] };
    }

    const domainTokens = parsed.mainDomain.split(/[-_]+/).filter(Boolean);
    const subTokens = parsed.subdomain ? parsed.subdomain.split(/[.\-_]+/).filter(Boolean) : [];
    const clean = parsed.mainDomain.replace(/[-_]/g, "");
    const digitNormalized = normalizeDigitsOnly(clean);
    const fullNormalized = normalizeHomoglyphs(clean);
    const rootTld = parsed.tld.split(".").pop();

    for (const brand of KNOWN_BRANDS) {
        if (clean === brand) {
            if (rootTld && SUSPICIOUS_TLDS.has(rootTld)) {
                return {
                    score: 0.85,
                    reasons: [`Brand "${brand}" hosted on high-risk TLD (.${parsed.tld})`]
                };
            }
            continue;
        }

        // Exact homoglyph match (e.g. g00gle, paypa1, app1e, rnicrosoft)
        if (fullNormalized === brand && clean !== brand) {
            return {
                score: 0.9,
                reasons: [`Domain mimics "${brand}" (homoglyph substitution detected)`]
            };
        }

        const isCommonWord = COMMON_WORD_BRANDS.has(brand);

        if (!isCommonWord) {
            const distOriginal = levenshtein(clean, brand);
            const distNormalized = levenshtein(fullNormalized, brand);
            const minDist = Math.min(distOriginal, distNormalized);
            const maxLen = Math.max(clean.length, brand.length);

            const maxAllowedDist = maxLen >= 8 ? 2 : (maxLen >= 6 ? 1 : 0);
            if (minDist <= maxAllowedDist && minDist / maxLen <= 0.25) {
                return {
                    score: 0.85,
                    reasons: [`Domain mimics "${brand}" (typosquatting detected)`]
                };
            }

            if (clean.includes(brand) || digitNormalized.includes(brand)) {
                return {
                    score: 0.8,
                    reasons: [`Brand keyword "${brand}" embedded in untrusted domain`]
                };
            }

            if (parsed.subdomain && parsed.subdomain.includes(brand)) {
                return {
                    score: 0.75,
                    reasons: [`Brand name "${brand}" used in subdomain`]
                };
            }
        } else {
            // For common English word brands (apple, chase), only flag exact token boundaries
            if (domainTokens.includes(brand) || domainTokens.some((t) => normalizeDigitsOnly(t) === brand)) {
                return {
                    score: 0.8,
                    reasons: [`Brand keyword "${brand}" used in untrusted domain`]
                };
            }
            if (subTokens.includes(brand) || subTokens.some((t) => normalizeDigitsOnly(t) === brand)) {
                return {
                    score: 0.75,
                    reasons: [`Brand name "${brand}" used in subdomain`]
                };
            }
        }
    }

    return { score: 0, reasons: [] };
}
