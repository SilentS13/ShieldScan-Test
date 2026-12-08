import { BANNED_DOMAINS, TRUSTED_DOMAINS } from "./config.js";
import { parseDomain } from "./domainParser.js";
import { analyzeUrl, extractFeatures } from "./heuristics.js";
import { detectTypo } from "./typoDetector.js";
import { analyzeContentSignals, evaluateScan } from "./scorer.js";

function isDomainInSet(parsed, domainSet) {
    if (!parsed || !domainSet) return false;
    if (domainSet.has(parsed.registeredDomain)) return true;
    if (domainSet.has(parsed.hostname)) return true;
    return false;
}

/**
 * Runs fast synchronous on-device URL + brand-mimic analysis (<1ms).
 * Returns null for non-HTTP(S) or local/private addresses.
 */
export function runStaticAnalysis(rawUrl, { allowlistedDomains = [] } = {}) {
    const parsed = parseDomain(rawUrl);
    if (!parsed || parsed.isLocal) {
        return null;
    }

    const allowSet = allowlistedDomains instanceof Set
        ? allowlistedDomains
        : new Set(allowlistedDomains);

    const allowlisted = isDomainInSet(parsed, allowSet);
    const trusted = isDomainInSet(parsed, TRUSTED_DOMAINS);
    const banned = isDomainInSet(parsed, BANNED_DOMAINS);

    const features = extractFeatures(rawUrl, parsed);
    const urlResult = trusted || allowlisted ? { score: 0, reasons: [] } : analyzeUrl(features, parsed);
    const typoResult = trusted || allowlisted ? { score: 0, reasons: [] } : detectTypo(parsed);

    const result = evaluateScan({
        url: rawUrl,
        parsed,
        features,
        urlResult,
        typoResult,
        trusted,
        banned,
        allowlisted
    });

    return {
        parsed,
        features,
        urlResult,
        typoResult,
        trusted,
        banned,
        allowlisted,
        result
    };
}

/**
 * Combines initial static analysis with live DOM signals and optional RDAP age.
 */
export function finalizeAnalysis(staticState, { contentSignals = null, rdapResult = null } = {}) {
    if (!staticState) return null;
    if (staticState.trusted || staticState.banned || staticState.allowlisted) {
        return staticState.result;
    }

    const contentResult = analyzeContentSignals(contentSignals);
    return evaluateScan({
        url: staticState.result.url,
        parsed: staticState.parsed,
        features: staticState.features,
        urlResult: staticState.urlResult,
        typoResult: staticState.typoResult,
        contentResult,
        rdapResult: rdapResult || { score: 0, reasons: [], ageDays: null },
        trusted: false,
        banned: false,
        allowlisted: false
    });
}
