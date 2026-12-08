# 🛡 ShieldScan — On-Device Real-Time Phishing Detection

ShieldScan is a lightweight, **100% on-device Chrome Extension (Manifest V3)** that detects and blocks phishing websites in real time—with **zero backend server** and **zero hosting cost**.

---

## 🚀 Features

- **Zero-Server On-Device Engine** — Runs directly inside the browser in `< 1 ms` per URL
- **Multi-Layer Detection**:
  - **URL Heuristics**: Length, hyphens, Shannon entropy, IP addresses, `@` authority obfuscation, punycode (`xn--`), suspicious TLDs, unencrypted HTTP, and suspicious keywords
  - **Typo & Brand Mimicry**: Levenshtein edit distance + leetspeak/homoglyph normalization (`g00gle`, `paypa1`, `rnicrosoft`, `amaz0n`)
  - **Live DOM Content Analysis**: Lightweight content script checks password inputs, external form submission targets, and urgent credential-harvesting phrases (works on SPAs too)
  - **Optional Cached RDAP Domain Age**: Free public `rdap.org` lookup cached for 24 hours (can be toggled off in the popup for strict offline mode)
- **Per-Tab Risk Dashboard** — Circular SVG risk gauge, 4-layer status strip (`URL`, `Brand`, `DOM`, `RDAP`), 1-click URL copy, and explainable signals
- **Automatic Malicious Blocking** — CSP-compliant block screen with safe back navigation, per-domain allowlisting, and **Revoke Allow** in the popup
- **Shared-Hosting & False-Positive Protection** — Flags auto-generated high-entropy subdomains and brand impersonation on shared hosts (`pages.dev`, `workers.dev`, `vercel.app`, etc.) while keeping normal developer and dictionary-word domains `SAFE`

---

## 🧩 Project Structure

```text
ShieldScan-Test/
├── extension/
│   ├── manifest.json          # Manifest V3 config
│   ├── background.js          # Service worker & per-tab scanner
│   ├── content.js             # Lightweight DOM signal inspector
│   ├── popup.html / popup.js  # Active-tab risk dashboard & RDAP toggle
│   ├── block.html / block.js  # CSP-compliant phishing block page
│   ├── styles.css             # Popup styling
│   ├── icons/                 # Extension icons (16, 48, 128)
│   └── engine/
│       ├── config.js          # Trusted/banned domains, brands, risky TLDs
│       ├── domainParser.js    # Zero-dependency URL/domain parser
│       ├── heuristics.js      # URL & entropy feature analyzer
│       ├── typoDetector.js    # Typosquatting & homoglyph detector
│       ├── rdapChecker.js     # Optional cached RDAP domain-age lookup
│       ├── scorer.js          # Multi-layer scoring & classification
│       └── analyzer.js        # Unified on-device analysis pipeline
├── tests/
│   └── engine.test.mjs        # Unit & performance tests (node --test)
├── backend/                   # Legacy Python FastAPI prototype (no longer required)
└── screenshots/
```

---

## 🛠 Installation (No Server Required)

1. Open Chrome (or any Chromium browser) and go to `chrome://extensions/`.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder.
4. Browse normally—ShieldScan automatically scans webpages on-device and shows a badge (`✓`, `!`, or `✕`) per tab.

---

## 🧪 Running Tests

Requires Node.js 18+:

```bash
node --test tests/engine.test.mjs
```

### Quick Browser Test URLs (Safe)
- **Blocked (`MALICIOUS`)**: `https://fake-bank-login.xyz`, `https://g00gle-verify.xyz/login`
- **Warning (`SUSPICIOUS`)**: `https://paypa1.com/account`, `https://xn--pple-43d.com/login`
- **Allowed (`SAFE`)**: `https://w3schools.com/html/`, `https://1password.com/`, `https://my-portfolio.vercel.app/`
