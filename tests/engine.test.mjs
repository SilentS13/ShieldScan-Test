import test from "node:test";
import assert from "node:assert/strict";

import { parseDomain } from "../extension/engine/domainParser.js";
import { runStaticAnalysis, finalizeAnalysis } from "../extension/engine/analyzer.js";
import { checkDomainAgeRdap } from "../extension/engine/rdapChecker.js";

test("domainParser handles standard, two-level ccTLD, IP, and local URLs", () => {
    const uk = parseDomain("https://login.amazon.co.uk/ap/signin");
    assert.equal(uk.registeredDomain, "amazon.co.uk");
    assert.equal(uk.mainDomain, "amazon");
    assert.equal(uk.tld, "co.uk");
    assert.equal(uk.subdomain, "login");
    assert.equal(uk.isLocal, false);

    const local = parseDomain("http://127.0.0.1:8000/detect");
    assert.equal(local.isIp, true);
    assert.equal(local.isLocal, true);

    assert.equal(parseDomain("chrome://extensions"), null);
    assert.equal(parseDomain("file:///C:/test.html"), null);
});

test("trusted domains return SAFE with populated explanation", () => {
    const res = runStaticAnalysis("https://www.google.com/search?q=security");
    assert.equal(res.result.label, "SAFE");
    assert.equal(res.result.score, 0);
    assert.equal(res.result.confidence, "100%");
    assert.ok(res.result.explanation.length > 0);
});

test("trusted brand on suspicious TLD is NOT whitelisted", () => {
    const res = runStaticAnalysis("https://google.tk/login");
    assert.notEqual(res.result.label, "SAFE");
    assert.ok(res.result.score >= 0.5);
});

test("banned domain matches hostname only, not query params", () => {
    const banned = runStaticAnalysis("https://fake-bank-login.xyz/signin");
    assert.equal(banned.result.label, "MALICIOUS");
    assert.equal(banned.result.score, 1);

    const safeQuery = runStaticAnalysis("https://wikipedia.org/wiki/Phishing?ref=fake-bank-login.xyz");
    assert.equal(safeQuery.result.label, "SAFE");
});

test("typosquatting and homoglyph domains are detected", () => {
    const g00gle = runStaticAnalysis("https://g00gle-verify.xyz/login");
    assert.equal(g00gle.result.label, "MALICIOUS");

    const paypa1 = runStaticAnalysis("https://paypa1.com/account");
    assert.notEqual(paypa1.result.label, "SAFE");

    const rnicrosoft = runStaticAnalysis("https://rnicrosoft.com/signin");
    assert.notEqual(rnicrosoft.result.label, "SAFE");
});

test("legitimate numeric, short, and dictionary-word domains avoid false positives", () => {
    for (const url of [
        "https://w3schools.com/html/",
        "https://web3.org/",
        "https://1password.com/",
        "https://tool.com/",
        "https://good.org/",
        "https://pineapple.com/",
        "https://purchase.com/",
        "https://apply.com/",
        "https://boggle.com/",
        "https://amaze.com/"
    ]) {
        const res = runStaticAnalysis(url);
        assert.equal(res.result.label, "SAFE", `Expected SAFE for ${url}, got ${res.result.label} (${res.result.reasons.join(", ")})`);
    }
});

test("homoglyph and token-bounded brand phishing still caught for short brands", () => {
    const app1e = runStaticAnalysis("https://app1e.com/login");
    assert.notEqual(app1e.result.label, "SAFE");

    const appleVerify = runStaticAnalysis("https://apple-verify.xyz/signin");
    assert.equal(appleVerify.result.label, "MALICIOUS");
});

test("content signals and RDAP age escalate phishing pages to MALICIOUS", () => {
    const base = runStaticAnalysis("https://secure-account-update-portal.com/auth");
    const finalResult = finalizeAnalysis(base, {
        contentSignals: {
            hasPassword: true,
            hasForm: true,
            externalFormAction: "evil-collector.xyz",
            matchedPhrases: ["verify your account"]
        },
        rdapResult: {
            ageDays: 4,
            score: 0.55,
            reasons: ["Very new domain (4 days old)"]
        }
    });

    assert.equal(finalResult.label, "MALICIOUS");
    assert.ok(finalResult.score >= 0.65);
    assert.ok(finalResult.reasons.some((r) => r.includes("external host")));
});

test("allowlisted domains bypass blocking", () => {
    const res = runStaticAnalysis("https://fake-bank-login.xyz/", {
        allowlistedDomains: ["fake-bank-login.xyz"]
    });
    assert.equal(res.result.label, "SAFE");
    assert.equal(res.result.score, 0);
    assert.equal(res.result.allowlisted, true);
});

test("punycode IDN homograph and brand-title content signals are flagged", () => {
    const idn = runStaticAnalysis("https://xn--pple-43d.com/login");
    assert.notEqual(idn.result.label, "SAFE");
    assert.ok(idn.result.reasons.some((r) => r.includes("Punycode")));

    const base = runStaticAnalysis("https://random-portal-auth.xyz/signin");
    const finalRes = finalizeAnalysis(base, {
        contentSignals: {
            hasPassword: true,
            hasForm: true,
            externalFormAction: null,
            matchedPhrases: [],
            titleBrand: "paypal"
        }
    });
    assert.notEqual(finalRes.label, "SAFE");
    assert.ok(finalRes.reasons.some((r) => r.includes("paypal")));
});

test("shared hosting gibberish/brand phishing caught without flagging normal dev sites", () => {
    const cleanDev = runStaticAnalysis("https://my-portfolio.vercel.app/");
    assert.equal(cleanDev.result.label, "SAFE");

    const phishSub = runStaticAnalysis("https://skm8f-rzi-6wdx-3t465-05122026-hh.pages.dev/");
    assert.notEqual(phishSub.result.label, "SAFE");

    const brandFreeHost = runStaticAnalysis("https://instagramloginsignup.vercel.app/");
    assert.equal(brandFreeHost.result.label, "MALICIOUS");
});

test("rdapChecker parses creation date and fails gracefully when offline", async () => {
    const tenDaysAgo = new Date(Date.now() - 10 * 86400000).toISOString();
    const fresh = await checkDomainAgeRdap("new-test-domain-123.example", {
        enabled: true,
        fetchImpl: async () => ({
            ok: true,
            json: async () => ({
                events: [{ eventAction: "registration", eventDate: tenDaysAgo }]
            })
        })
    });
    assert.ok(fresh.ageDays >= 9 && fresh.ageDays <= 11);
    assert.equal(fresh.score, 0.55);

    const offline = await checkDomainAgeRdap("offline-test-domain.example", {
        enabled: true,
        fetchImpl: async () => {
            throw new Error("Network offline");
        }
    });
    assert.equal(offline.ageDays, null);
    assert.equal(offline.score, 0);
});

test("static analysis performance stays under 1ms per URL", () => {
    const urls = [
        "https://github.com/SilentS13/ShieldScan-Test",
        "https://g00gle-login.xyz/verify/account",
        "https://w3schools.com/js/default.asp",
        "http://45.33.32.156/signin"
    ];

    const start = performance.now();
    for (let i = 0; i < 1000; i++) {
        runStaticAnalysis(urls[i % urls.length]);
    }
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 250, `Expected 1000 scans under 250ms, took ${elapsedMs.toFixed(2)}ms`);
});
