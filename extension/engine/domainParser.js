const TWO_LEVEL_SUFFIXES = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "co.in", "net.in", "org.in", "firm.in", "gen.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp",
    "com.br", "com.mx", "co.nz", "co.za",
    "com.sg", "com.hk", "com.tw", "co.kr",
    "com.tr", "com.ar", "co.id"
]);

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function isIpAddress(hostname) {
    if (!hostname) return false;
    if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
    if (!IPV4_REGEX.test(hostname)) return false;
    return hostname.split(".").every((part) => {
        const num = Number(part);
        return num >= 0 && num <= 255;
    });
}

export function isPrivateOrLocalHost(hostname) {
    if (!hostname) return true;
    const host = hostname.toLowerCase();

    if (
        host === "localhost" ||
        host.endsWith(".localhost") ||
        host.endsWith(".local") ||
        host === "[::1]" ||
        host === "0.0.0.0"
    ) {
        return true;
    }

    if (IPV4_REGEX.test(host)) {
        const [a, b] = host.split(".").map(Number);
        if (a === 127 || a === 10 || a === 0) return true;
        if (a === 192 && b === 168) return true;
        if (a === 172 && b >= 16 && b <= 31) return true;
        if (a === 169 && b === 254) return true;
    }

    return false;
}

/**
 * Lightweight, zero-dependency domain parser for HTTP/HTTPS URLs.
 * Returns null for invalid or non-HTTP(S) URLs.
 */
export function parseDomain(rawUrl) {
    let urlObj;
    try {
        urlObj = new URL(rawUrl);
    } catch {
        return null;
    }

    if (urlObj.protocol !== "http:" && urlObj.protocol !== "https:") {
        return null;
    }

    const hostname = urlObj.hostname.toLowerCase().replace(/\.+$/, "");
    const isIp = isIpAddress(hostname);
    const isLocal = isPrivateOrLocalHost(hostname);

    if (isIp) {
        return {
            urlObj,
            hostname,
            registeredDomain: hostname,
            mainDomain: hostname,
            tld: "",
            subdomain: "",
            subdomainCount: 0,
            isIp: true,
            isLocal
        };
    }

    const labels = hostname.split(".").filter(Boolean);
    if (labels.length === 0) return null;

    if (labels.length === 1) {
        return {
            urlObj,
            hostname,
            registeredDomain: hostname,
            mainDomain: labels[0],
            tld: "",
            subdomain: "",
            subdomainCount: 0,
            isIp: false,
            isLocal
        };
    }

    const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
    let suffixLabels = 1;
    if (labels.length >= 3 && TWO_LEVEL_SUFFIXES.has(lastTwo)) {
        suffixLabels = 2;
    }

    const tld = labels.slice(labels.length - suffixLabels).join(".");
    const mainIndex = labels.length - suffixLabels - 1;
    const mainDomain = mainIndex >= 0 ? labels[mainIndex] : labels[0];
    const subdomainLabels = mainIndex > 0 ? labels.slice(0, mainIndex) : [];
    const registeredDomain = mainIndex >= 0 ? `${mainDomain}.${tld}` : hostname;

    return {
        urlObj,
        hostname,
        registeredDomain,
        mainDomain,
        tld,
        subdomain: subdomainLabels.join("."),
        subdomainCount: subdomainLabels.length,
        isIp: false,
        isLocal
    };
}
