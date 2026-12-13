// =======================
// CyberSathi shared helpers
// =======================
const ADMIN_EMAIL = "admin@cybersathi.com";
const ADMIN_DEFAULT_PASSWORD = "Admin@123";

const CS = {
    get(key, fallback) {
        try {
            const v = JSON.parse(localStorage.getItem(key));
            return (v === null || v === undefined) ? fallback : v;
        } catch (e) {
            return fallback;
        }
    },
    set(key, val) {
        localStorage.setItem(key, JSON.stringify(val));
    }
};

function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
}

function currentUser() {
    return localStorage.getItem("currentUser");
}

function isAdmin() {
    return currentUser() === ADMIN_EMAIL;
}

function requireLogin(adminOnly) {
    if (!currentUser()) {
        location.replace("index.html");
        return false;
    }
    if (adminOnly && !isAdmin()) {
        location.replace("home.html");
        return false;
    }
    return true;
}

function renderTopbar(title) {
    const bar = document.getElementById("topbar");
    if (!bar) return;
    bar.className = "topbar";
    bar.innerHTML =
        '<img src="logo.png" alt="CyberSathi Logo">' +
        "<h2>" + esc(title) + "</h2>" +
        '<span class="spacer"></span>' +
        '<a href="' + (isAdmin() ? "admin-dashboard.html" : "home.html") + '">← Dashboard</a>' +
        '<a href="#" onclick="logout();return false;">Logout</a>';
}

function uid() {
    return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}

function trackUse(name) {
    const a = CS.get("cs_activity", {});
    a[name] = (a[name] || 0) + 1;
    CS.set("cs_activity", a);
}

// -----------------------
// Default content (editable by admin)
// -----------------------
const DEFAULT_CONTENT = [
    { id: "c1", type: "news", title: "Digital arrest calls",
      text: "Scammers pose as police, CBI or customs officers on video calls and demand money to 'clear' a case. No agency arrests people over a video call or asks for payment this way. Hang up and call 1930." },
    { id: "c2", type: "news", title: "Fake KYC update messages",
      text: "Messages claim your bank account will be blocked unless you click a link and update KYC. Banks never ask for OTP, PIN or card details through links. Use the official bank app instead." },
    { id: "c3", type: "news", title: "QR code and UPI collect traps",
      text: "You never need to scan a QR code or enter your UPI PIN to RECEIVE money. If someone asks you to, it is a scam." },
    { id: "c4", type: "news", title: "Fake part-time job offers",
      text: "Offers to earn daily money by liking videos or completing tasks usually end with a request to deposit money to 'unlock' payouts." },
    { id: "c5", type: "tip", title: "Use unique, strong passwords",
      text: "Use a long passphrase with letters, numbers and symbols, and never reuse it across sites. A password manager helps." },
    { id: "c6", type: "tip", title: "Turn on two-factor authentication",
      text: "Enable 2FA on email, banking and social accounts so a stolen password alone is not enough." },
    { id: "c7", type: "tip", title: "Never share OTP, PIN or CVV",
      text: "No genuine bank, company or officer will ask for these. Treat anyone who does as a scammer." },
    { id: "c8", type: "tip", title: "Check the link before you log in",
      text: "Look for the exact spelling of the domain, not just the padlock. Fake sites often copy real names with extra words or hyphens." },
    { id: "c9", type: "tip", title: "Report quickly",
      text: "If you lose money, call 1930 (National Cyber Crime Helpline) immediately and report at cybercrime.gov.in. Also inform your bank at once." }
];

const DEFAULT_QUIZ = [
    { id: "q1", q: "A caller says they are from your bank and asks for the OTP to 'verify' your account. What should you do?",
      options: ["Share it, they sound official", "Hang up and call the bank on its official number", "Share only the last 3 digits", "Send it by SMS instead"],
      answer: 1, explain: "Banks never ask for OTPs. Hang up and contact the bank using the number on your card or official app." },
    { id: "q2", q: "Which of these is the strongest password?",
      options: ["password123", "Rahul2005", "qwerty@123", "T!gr3-Moon$Rail-47"],
      answer: 3, explain: "Long, random and unique passwords are hardest to guess or crack." },
    { id: "q3", q: "What is phishing?",
      options: ["A tool that speeds up your PC", "Tricking people into revealing sensitive information using fake messages or sites", "A type of antivirus", "A backup method"],
      answer: 1, explain: "Phishing impersonates trusted sources to steal logins, card details or money." },
    { id: "q4", q: "A padlock (HTTPS) in the browser means:",
      options: ["The website is 100% safe", "The connection is encrypted, but the site could still be fake", "The site is government approved", "The site has no malware"],
      answer: 1, explain: "Scam sites can use HTTPS too. Always check the exact domain name." },
    { id: "q5", q: "To RECEIVE money through UPI, you must:",
      options: ["Enter your UPI PIN", "Scan the sender's QR code", "Nothing, no PIN or scan is needed to receive money", "Share the OTP"],
      answer: 2, explain: "A PIN is only for sending money. Anyone asking you to enter it to 'receive' is cheating you." },
    { id: "q6", q: "Which link looks the most suspicious?",
      options: ["https://www.sbi.co.in", "https://www.amazon.in", "https://sbi-kyc-update.xyz/login", "https://www.google.com"],
      answer: 2, explain: "A bank name stuck onto an unrelated domain (.xyz) with 'kyc-update' is a classic phishing pattern." },
    { id: "q7", q: "What is the safest way to do online banking when away from home?",
      options: ["Any free public Wi-Fi", "Your mobile data or a trusted network", "A friend's shared hotspot with no password", "Public computers at a cafe"],
      answer: 1, explain: "Public Wi-Fi and shared computers can be monitored. Prefer your own mobile data." },
    { id: "q8", q: "What does two-factor authentication (2FA) do?",
      options: ["Makes your password longer", "Adds a second proof of identity beyond your password", "Deletes old passwords", "Blocks all ads"],
      answer: 1, explain: "Even if your password leaks, attackers still need the second factor." },
    { id: "q9", q: "You receive an unexpected email attachment from an unknown sender. You should:",
      options: ["Open it to see what it is", "Forward it to friends", "Not open it, and delete or report it", "Download and scan later after opening"],
      answer: 2, explain: "Unknown attachments can carry malware such as ransomware or spyware." },
    { id: "q10", q: "You have been scammed online. What is the best first step?",
      options: ["Wait a week to see what happens", "Delete all messages", "Call 1930, inform your bank and report on cybercrime.gov.in", "Post about it on social media first"],
      answer: 2, explain: "Fast reporting can help freeze the money. Keep screenshots and transaction details as evidence." }
];

function getContent() {
    let c = CS.get("cs_content", null);
    if (!c) { c = DEFAULT_CONTENT; CS.set("cs_content", c); }
    return c;
}

function getQuiz() {
    let q = CS.get("cs_quiz", null);
    if (!q) { q = DEFAULT_QUIZ; CS.set("cs_quiz", q); }
    return q;
}

function addScore(entry) {
    const s = CS.get("cs_scores", []);
    s.push(Object.assign({ email: currentUser(), date: new Date().toISOString() }, entry));
    CS.set("cs_scores", s);
}