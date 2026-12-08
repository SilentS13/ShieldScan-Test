const CACHE_KEY = "rdapCache";
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_CACHE_ENTRIES = 200;
const RDAP_TIMEOUT_MS = 2500;

const inFlight = new Map();
let memoryCache = null;

async function loadCache() {
    if (memoryCache) return memoryCache;
    if (typeof chrome === "undefined" || !chrome.storage?.local) {
        memoryCache = {};
        return memoryCache;
    }
    try {
        const stored = await chrome.storage.local.get(CACHE_KEY);
        memoryCache = stored[CACHE_KEY] || {};
    } catch {
        memoryCache = {};
    }
    return memoryCache;
}

async function saveCache(cache) {
    const entries = Object.entries(cache);
    if (entries.length > MAX_CACHE_ENTRIES) {
        entries.sort((a, b) => (b[1].cachedAt || 0) - (a[1].cachedAt || 0));
        cache = Object.fromEntries(entries.slice(0, MAX_CACHE_ENTRIES));
        memoryCache = cache;
    }
    if (typeof chrome === "undefined" || !chrome.storage?.local) return;
    try {
        await chrome.storage.local.set({ [CACHE_KEY]: cache });
    } catch {
        // Ignore storage quota errors cleanly
    }
}

function scoreAgeDays(ageDays) {
    if (ageDays === null || ageDays === undefined || Number.isNaN(ageDays)) {
        return { score: 0, reasons: [] };
    }
    if (ageDays < 30) {
        return {
            score: 0.55,
            reasons: [`Very new domain (${ageDays} days old)`]
        };
    }
    if (ageDays < 90) {
        return {
            score: 0.25,
            reasons: [`Recently registered domain (${ageDays} days old)`]
        };
    }
    return { score: 0, reasons: [] };
}

/**
 * Optional, cached, non-blocking RDAP lookup for domain registration age.
 * Never penalizes offline or timed-out requests.
 */
export async function checkDomainAgeRdap(registeredDomain, { enabled = true, fetchImpl = fetch } = {}) {
    if (!enabled || !registeredDomain) {
        return { ageDays: null, score: 0, reasons: [], cached: false };
    }

    const cache = await loadCache();
    const cached = cache[registeredDomain];
    if (cached && Date.now() - cached.cachedAt < CACHE_TTL_MS) {
        const scored = scoreAgeDays(cached.ageDays);
        return { ageDays: cached.ageDays, ...scored, cached: true };
    }

    if (inFlight.has(registeredDomain)) {
        return inFlight.get(registeredDomain);
    }

    const task = (async () => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), RDAP_TIMEOUT_MS);
        try {
            const res = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(registeredDomain)}`, {
                method: "GET",
                headers: { Accept: "application/rdap+json, application/json" },
                signal: controller.signal
            });

            if (!res.ok) {
                return { ageDays: null, score: 0, reasons: [], cached: false };
            }

            const data = await res.json();
            const events = Array.isArray(data?.events) ? data.events : [];
            const regEvent = events.find(
                (ev) => ev?.eventAction === "registration" && ev?.eventDate
            );

            let ageDays = null;
            if (regEvent) {
                const createdMs = Date.parse(regEvent.eventDate);
                if (!Number.isNaN(createdMs)) {
                    ageDays = Math.max(0, Math.floor((Date.now() - createdMs) / 86400000));
                }
            }

            cache[registeredDomain] = { ageDays, cachedAt: Date.now() };
            await saveCache(cache);

            const scored = scoreAgeDays(ageDays);
            return { ageDays, ...scored, cached: false };
        } catch {
            return { ageDays: null, score: 0, reasons: [], cached: false };
        } finally {
            clearTimeout(timer);
            inFlight.delete(registeredDomain);
        }
    })();

    inFlight.set(registeredDomain, task);
    return task;
}
