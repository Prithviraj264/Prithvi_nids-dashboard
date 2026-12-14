// ============================================================
// NIDS Login Page — animated background, UX interactions
// ============================================================

// ---------------- Animated network-node background ----------------
const canvas = document.getElementById("network-canvas");
const ctx = canvas.getContext("2d");

function resizeCanvas() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
}
resizeCanvas();
window.addEventListener("resize", resizeCanvas);

const NODE_COUNT = 45;
const nodes = Array.from({ length: NODE_COUNT }, () => ({
    x: Math.random() * canvas.width,
    y: Math.random() * canvas.height,
    vx: (Math.random() - 0.5) * 0.4,
    vy: (Math.random() - 0.5) * 0.4,
}));

function drawNetwork() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    for (const n of nodes) {
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < 0 || n.x > canvas.width) n.vx *= -1;
        if (n.y < 0 || n.y > canvas.height) n.vy *= -1;
    }

    for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
            const a = nodes[i], b = nodes[j];
            const dist = Math.hypot(a.x - b.x, a.y - b.y);
            if (dist < 140) {
                ctx.strokeStyle = `rgba(0, 229, 255, ${0.12 * (1 - dist / 140)})`;
                ctx.lineWidth = 1;
                ctx.beginPath();
                ctx.moveTo(a.x, a.y);
                ctx.lineTo(b.x, b.y);
                ctx.stroke();
            }
        }
    }

    for (const n of nodes) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, 2, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(0, 229, 255, 0.55)";
        ctx.fill();
    }

    requestAnimationFrame(drawNetwork);
}
drawNetwork();

// ---------------- Password visibility toggle ----------------
const passwordInput = document.getElementById("password");
const toggleEye = document.getElementById("toggle-eye");
toggleEye.addEventListener("click", () => {
    const isPassword = passwordInput.type === "password";
    passwordInput.type = isPassword ? "text" : "password";
    toggleEye.classList.toggle("fa-eye");
    toggleEye.classList.toggle("fa-eye-slash");
});

// ---------------- Basic client-side validation feedback ----------------
const usernameInput = document.getElementById("username");
const loginForm = document.getElementById("login-form");
const loginBtn = document.getElementById("login-btn");
const btnText = document.getElementById("btn-text");

[usernameInput, passwordInput].forEach(input => {
    input.addEventListener("input", () => {
        input.classList.remove("invalid", "valid");
        if (input.value.trim().length > 0) input.classList.add("valid");
    });
});

loginForm.addEventListener("submit", (e) => {
    let hasError = false;
    [usernameInput, passwordInput].forEach(input => {
        if (!input.value.trim()) {
            input.classList.add("invalid");
            input.classList.add("shake");
            setTimeout(() => input.classList.remove("shake"), 350);
            hasError = true;
        }
    });
    if (hasError) {
        e.preventDefault();
        return;
    }

    // Loading state — the form still submits normally (full page nav),
    // this just gives immediate visual feedback before the redirect.
    loginBtn.disabled = true;
    btnText.innerHTML = '<span class="spinner"></span> Authenticating...';
    setTimeout(() => {
        btnText.innerHTML = '<span class="spinner"></span> Loading Threat Dashboard...';
    }, 700);
});

// ---------------- Demo login button ----------------
document.getElementById("demo-login-btn").addEventListener("click", () => {
    usernameInput.value = "admin";
    passwordInput.value = "admin123";
    [usernameInput, passwordInput].forEach(i => i.classList.add("valid"));
    loginForm.requestSubmit();
});

// ---------------- Quick DB/health check for the status panel ----------------
fetch("/api/health").then(r => r.json()).then(data => {
    const dbStatus = document.querySelector("#db-status .status-label");
    if (dbStatus) dbStatus.textContent = data.status === "ok" ? "Connected" : "Unavailable";
}).catch(() => {
    const dbStatus = document.querySelector("#db-status .status-label");
    if (dbStatus) dbStatus.textContent = "Unavailable";
});
