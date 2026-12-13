// =======================
// URL + message analysis (rule-based heuristics, runs fully in the browser)
// =======================

const SUSPICIOUS_TLDS = ["tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "zip", "work", "loan", "support", "country", "icu", "rest", "buzz", "monster", "link", "fit"];
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "t.ly", "rebrand.ly"];
const URL_KEYWORDS = ["login", "signin", "verify", "verification", "secure", "update", "account", "bank", "otp", "kyc", "upi", "free", "prize", "winner", "reward", "claim", "refund", "wallet", "password", "confirm"];
const BRANDS = {
    paypal: ["paypal.com"], google: ["google.com"], amazon: ["amazon.in", "amazon.com"],
    flipkart: ["flipkart.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"],
    hdfc: ["hdfcbank.com"], icici: ["icicibank.com"], axis: ["axisbank.com"],
    sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"], microsoft: ["microsoft.com", "live.com"],
    apple: ["apple.com"], netflix: ["netflix.com"], facebook: ["facebook.com"],
    instagram: ["instagram.com"], whatsapp: ["whatsapp.com"]
};

function levelFor(score) {
    if (score >= 50) return "danger";
    if (score >= 20) return "warn";
    return "safe";
}

function analyzeURL(raw) {
    let input = (raw || "").trim();
    if (!input) return { invalid: true };

    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(input);
    let u;
    try {
        u = new URL(hasScheme ? input : "https://" + input);
    } catch (e) {
        return { invalid: true };
    }

    const host = u.hostname.toLowerCase();
    const flags = [];
    let score = 0;
    const add = (pts, msg) => { score += pts; flags.push(msg); };

    if (hasScheme && u.protocol === "http:") add(15, "Uses plain HTTP instead of HTTPS, so data is not encrypted.");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add(35, "Uses a raw IP address instead of a domain name.");
    if (u.username || input.includes("@")) add(30, "Contains '@' which can hide the real destination.");
    if (host.includes("xn--")) add(25, "Uses punycode, which can disguise look-alike characters.");

    const tld = host.split(".").pop();
    if (SUSPICIOUS_TLDS.includes(tld)) add(18, "Uses the domain ending ." + tld + ", which is often abused in scams.");

    if (SHORTENERS.some(s => host === s || host.endsWith("." + s))) add(20, "Shortened link: the real destination is hidden.");

    const labels = host.split(".");
    if (labels.length > 4) add(15, "Has many subdomains, a common trick to mimic real sites.");
    else if (labels.length > 3) add(8, "Has several subdomains.");

    if ((host.match(/-/g) || []).length >= 3) add(10, "Domain contains many hyphens.");
    if (input.length > 75) add(8, "Unusually long link.");
    if (u.port && !["80", "443"].includes(u.port)) add(10, "Uses a non-standard port (" + u.port + ").");
    if ((input.match(/%[0-9a-f]{2}/gi) || []).length > 3) add(5, "Contains many encoded characters.");

    const text = (host + u.pathname).toLowerCase();
    const kw = URL_KEYWORDS.filter(k => text.includes(k));
    if (kw.length) add(Math.min(kw.length, 3) * 6, "Contains pressure or login words: " + kw.slice(0, 4).join(", ") + ".");

    for (const brand in BRANDS) {
        const legit = BRANDS[brand].some(d => host === d || host.endsWith("." + d));
        const mentions = new RegExp("(^|[.-])" + brand).test(host);
        if (mentions && !legit) {
            add(35, "Mentions '" + brand + "' but is not an official " + brand + " domain.");
            break;
        }
    }

    score = Math.min(score, 100);
    return { score, level: levelFor(score), flags, host };
}

const MSG_RULES = [
    { re: /\b(urgent|immediately|right away|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|expires? (today|soon)|act now|final notice|today only)\b/i, pts: 15, msg: "Creates false urgency to make you act without thinking." },
    { re: /\b(otp|one[- ]time password|upi pin|atm pin|\bpin\b|cvv|card number|password|aadhaar|aadhar|pan number)\b/i, pts: 25, msg: "Asks for or mentions sensitive details (OTP, PIN, CVV, password or ID)." },
    { re: /(account|card|sim|upi|wallet|number|service).{0,40}(blocked|suspended|deactivated|closed|frozen|expire|disconnected)/i, pts: 20, msg: "Threatens that your account or service will be blocked." },
    { re: /\bkyc\b/i, pts: 15, msg: "Mentions KYC update, a very common scam hook." },
    { re: /(you (have )?won|lottery|lucky (draw|winner)|prize|congratulations|reward points|claim your|cashback of)/i, pts: 25, msg: "Promises a prize, lottery or reward you never signed up for." },
    { re: /(processing fee|registration fee|advance (fee|payment)|refundable|(send|transfer|pay|deposit).{0,30}(₹|rs\.?|inr|\$|\d+ ?rupees))/i, pts: 20, msg: "Asks you to pay money or a fee upfront." },
    { re: /(anydesk|teamviewer|quicksupport|screen ?share)/i, pts: 30, msg: "Asks you to install a remote-access app, which gives scammers control of your device." },
    { re: /(work from home|part[- ]time job|earn.{0,25}(daily|per day|a day)|per task|like and subscribe|task.{0,20}commission)/i, pts: 20, msg: "Looks like a fake job or easy-money offer." },
    { re: /(gift card|google play card|amazon voucher|itunes)/i, pts: 20, msg: "Asks for gift cards or vouchers as payment." },
    { re: /(arrest|legal action|warrant|\bcbi\b|narcotics|digital arrest|customs (officer|department)|parcel.{0,40}(seized|illegal|drugs))/i, pts: 25, msg: "Impersonates an authority and threatens arrest or legal action." },
    { re: /(do not (tell|share|inform)|don'?t tell|keep (this )?(confidential|secret))/i, pts: 15, msg: "Tells you to keep it secret from family or the bank." },
    { re: /(electricity|power).{0,30}(disconnect|cut)/i, pts: 20, msg: "Electricity disconnection threat, a known scam pattern." },
    { re: /dear (customer|user|sir|madam|member|valued)/i, pts: 8, msg: "Uses a generic greeting instead of your name." },
    { re: /(call|contact|whatsapp).{0,25}\+?\d[\d\s-]{8,}/i, pts: 10, msg: "Pushes you to call or message an unknown number." }
];

const URL_IN_TEXT = /(https?:\/\/[^\s<>"']+|www\.[^\s<>"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|net|org|xyz|top|tk|ml|ga|cf|gq|info|co|click|link|zip|online|site|shop|me|ly|live|club)\b(?:\/[^\s<>"']*)?)/gi;

function analyzeMessage(text) {
    const t = (text || "").trim();
    if (!t) return { invalid: true };

    const flags = [];
    let score = 0;
    MSG_RULES.forEach(r => {
        if (r.re.test(t)) { score += r.pts; flags.push(r.msg); }
    });

    const found = (t.match(URL_IN_TEXT) || []).map(u => u.replace(/[.,;:!?)]+$/, ""));
    const urls = [...new Set(found)].slice(0, 5).map(u => ({ url: u, result: analyzeURL(u) })).filter(x => !x.result.invalid);

    if (urls.length) {
        score += 5;
        if (urls.some(x => x.result.score >= 50)) { score += 30; flags.push("Contains a link that looks dangerous."); }
        else if (urls.some(x => x.result.score >= 20)) { score += 15; flags.push("Contains a suspicious link."); }
        else flags.push("Contains a link. Never tap links in unexpected messages.");
    }

    score = Math.min(score, 100);
    return { score, level: levelFor(score), flags, urls };
}

function renderAnalysis(el, res, noun) {
    if (!res || res.invalid) {
        el.innerHTML = '<div class="verdict warn">Please enter something valid to check.</div>';
        return;
    }
    const titles = {
        danger: "⛔ High risk: this " + noun + " looks like a scam",
        warn: "⚠️ Suspicious: be careful with this " + noun,
        safe: "✅ Low risk: no major red flags found"
    };
    let html = '<div class="verdict ' + res.level + '">' + titles[res.level] + "</div>";
    html += '<div class="meter"><div class="meter-fill ' + res.level + '" style="width:' + Math.max(res.score, 4) + '%"></div></div>';
    html += '<p class="muted small">Risk score: ' + res.score + "/100</p>";

    if (res.flags.length) {
        html += "<h3>Why we flagged it</h3><ul class='flags'>" +
            res.flags.map(f => "<li>" + esc(f) + "</li>").join("") + "</ul>";
    } else {
        html += "<p>No common warning signs detected. No checker is perfect, so verify through the official app or website.</p>";
    }

    if (res.urls && res.urls.length) {
        html += "<h3>Links found</h3><ul class='flags'>" + res.urls.map(x =>
            "<li><b>" + esc(x.url) + "</b> → " + ({ danger: "High risk", warn: "Suspicious", safe: "Low risk" })[x.result.level] + "</li>").join("") + "</ul>";
    }

    html += '<div class="tipbox">Already shared details or paid money? Call <b>1930</b> immediately, inform your bank and report at <b>cybercrime.gov.in</b>.<br>This tool uses rules, not a live threat database. Treat it as guidance, not proof.</div>';
    el.innerHTML = html;
}