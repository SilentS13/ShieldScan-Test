export const TRUSTED_DOMAINS = new Set([
    "google.com",
    "google.co.in",
    "google.co.uk",
    "youtube.com",
    "gmail.com",
    "accounts.google.com",
    "amazon.com",
    "amazon.in",
    "amazon.co.uk",
    "paypal.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "microsoft.com",
    "live.com",
    "office.com",
    "apple.com",
    "icloud.com",
    "netflix.com",
    "github.com",
    "wikipedia.org",
    "stackoverflow.com",
    "cloudflare.com",
    "reddit.com",
    "x.com",
    "twitter.com",
    "openai.com",
    "chatgpt.com",
    "spotify.com",
    "discord.com",
    "twitch.tv",
    "adobe.com",
    "notion.so",
    "figma.com",
    "stripe.com",
    "shopify.com",
    "yahoo.com",
    "bing.com",
    "duckduckgo.com",
    "proton.me",
    "zoom.us",
    "whatsapp.com",
    "npmjs.com",
    "pypi.org"
]);

export const BANNED_DOMAINS = new Set([
    "phishing-test-bad.com",
    "fake-bank-login.xyz",
    "malicious-example.xyz"
]);

export const KNOWN_BRANDS = [
    "google",
    "amazon",
    "paypal",
    "facebook",
    "instagram",
    "netflix",
    "microsoft",
    "linkedin",
    "apple",
    "github",
    "dropbox",
    "icloud",
    "chase",
    "wellsfargo",
    "bankofamerica"
];

export const SUSPICIOUS_TLDS = new Set([
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "click",
    "work",
    "zip",
    "mov",
    "loan",
    "buzz",
    "club",
    "icu",
    "rest",
    "cam",
    "cfd"
]);

export const SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "banking",
    "signin",
    "confirm",
    "wallet",
    "billing",
    "password",
    "suspend"
];

export const PHISHING_TEXT_PHRASES = [
    "verify your account",
    "account has been suspended",
    "unusual sign-in activity",
    "confirm your password",
    "update your payment",
    "urgent action required",
    "your account will be locked"
];

export const FREE_HOSTING_DOMAINS = new Set([
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "blogspot.com",
    "github.io",
    "duckdns.org",
    "web.app",
    "firebaseapp.com"
]);
