// =======================
// AUTH (sign up / login / reset / logout)
// =======================

async function hashPassword(p) {
    if (window.crypto && crypto.subtle) {
        const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(p));
        return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
    }
    return p; // very old browsers: fall back to plain
}

async function seedAdmin() {
    const users = CS.get("users", {});
    if (!users[ADMIN_EMAIL]) {
        users[ADMIN_EMAIL] = await hashPassword(ADMIN_DEFAULT_PASSWORD);
        CS.set("users", users);
    }
}

const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/;
const PASSWORD_MSG = "Password must contain 8+ characters, one capital letter, one small letter and one number.";

function setStatus(id, msg, color) {
    const el = document.getElementById(id);
    el.style.color = color;
    el.innerText = msg;
}

// ----- SIGN UP -----
async function signup(event) {
    event.preventDefault();

    const email = document.getElementById("signupEmail").value.trim().toLowerCase();
    const password = document.getElementById("signupPassword").value;

    await seedAdmin();
    const users = CS.get("users", {});

    if (users[email]) {
        setStatus("signupStatus", "Email already registered!", "red");
        return;
    }
    if (!PASSWORD_REGEX.test(password)) {
        setStatus("signupStatus", PASSWORD_MSG, "red");
        return;
    }

    users[email] = await hashPassword(password);
    CS.set("users", users);
    localStorage.setItem("currentUser", email);

    setStatus("signupStatus", "Account Created Successfully!", "lightgreen");
    setTimeout(() => { window.location.href = "home.html"; }, 1000);
}

// ----- LOGIN -----
async function login(event) {
    event.preventDefault();

    const email = document.getElementById("email").value.trim().toLowerCase();
    const password = document.getElementById("password").value;

    await seedAdmin();
    const users = CS.get("users", {});

    if (!users[email]) {
        setStatus("loginStatus", "Account not found. Please Sign Up first.", "red");
        return;
    }

    const hashed = await hashPassword(password);
    const stored = users[email];

    if (stored !== hashed && stored !== password) {
        setStatus("loginStatus", "Invalid Password!", "red");
        return;
    }

    // upgrade any old plain-text password to a hash
    if (stored === password && stored !== hashed) {
        users[email] = hashed;
        CS.set("users", users);
    }

    localStorage.setItem("currentUser", email);
    setStatus("loginStatus", "Login Successful!", "lightgreen");

    setTimeout(() => {
        window.location.href = (email === ADMIN_EMAIL) ? "admin-dashboard.html" : "home.html";
    }, 800);
}

// ----- FORGOT PASSWORD (inline reset form, never reveals the old password) -----
function forgotPassword() {
    const box = document.getElementById("resetBox");
    if (box) box.hidden = !box.hidden;
}

async function resetPassword(event) {
    event.preventDefault();
    const email = document.getElementById("resetEmail").value.trim().toLowerCase();
    const newPass = document.getElementById("resetPassword").value;

    await seedAdmin();
    const users = CS.get("users", {});

    if (!users[email]) {
        setStatus("resetStatus", "Email not found!", "red");
        return;
    }
    if (!PASSWORD_REGEX.test(newPass)) {
        setStatus("resetStatus", PASSWORD_MSG, "red");
        return;
    }

    users[email] = await hashPassword(newPass);
    CS.set("users", users);
    setStatus("resetStatus", "Password updated. You can now log in.", "lightgreen");
    document.getElementById("resetPassword").value = "";
}

// ----- LOGOUT -----
function logout() {
    localStorage.removeItem("currentUser");
    location.href = "index.html";
}