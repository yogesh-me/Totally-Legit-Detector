/**
 * app.js - Totally Legit Detector Interactive Terminal Controls
 */

const UNIFIED_SAMPLES = {
    sbi: "Your SBI account will be blocked today. Click here to verify your details: http://sbl-login.net",
    prize: "Congratulations! You have won a free prize of Rs 1,00,000. Pay a processing fee to claim your reward.",
    ip: "http://192.0.2.1/login",
    safe: "Hi, we are meeting at the library at 4 PM. See you there."
};

const MESSAGE_SAMPLES = {
    sbi: UNIFIED_SAMPLES.sbi,
    prize: UNIFIED_SAMPLES.prize,
    power: "Your electricity power will be disconnected tonight at 9:30 PM because bill not updated. Call electricity officer now: 9876543210",
    normal: UNIFIED_SAMPLES.safe,
    order: "Your electricity bill of Rs 2,430 has been generated. Due date is 25th Oct. Download your bill from official portal."
};

const URL_SAMPLES = {
    ip: UNIFIED_SAMPLES.ip,
    brand: "http://sbl-login.net/verify",
    shortener: "http://bit.ly/claim-free-iphone",
    at_symbol: "http://paypal.com@verify-auth-session.top/login",
    safe: "https://www.wikipedia.org"
};

function fillUnifiedSample(type) {
    const val = UNIFIED_SAMPLES[type];
    const input = document.getElementById("unified_query");
    if (val && input) {
        input.value = val;
        input.focus();
    }
}

function fillMessageSample(type) {
    const text = MESSAGE_SAMPLES[type];
    const textarea = document.getElementById("message_content");
    if (text && textarea) {
        textarea.value = text;
        textarea.focus();
    }
}

function fillUrlSample(type) {
    const url = URL_SAMPLES[type];
    const input = document.getElementById("url_input");
    if (url && input) {
        input.value = url;
        input.focus();
    }
}

function confirmClearHistory(event) {
    const userConfirmed = confirm(
        "Permanently clear all analysis records from the local SQLite database?"
    );
    if (!userConfirmed && event) {
        event.preventDefault();
        return false;
    }
    return userConfirmed;
}

(function initMatrixRain() {
    const canvas = document.getElementById("matrixCanvas");
    if (!canvas) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    const ctx = canvas.getContext("2d");
    const chars = "01アイウエオカキクケコサシスセソタチツテトナニヌネノ#$%&*+=-";
    const fontSize = 14;
    let columns = 0;
    let drops = [];

    function resize() {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
        columns = Math.floor(canvas.width / fontSize);
        drops = Array.from({ length: columns }, () => Math.floor(Math.random() * -40));
    }

    resize();
    window.addEventListener("resize", resize);

    setInterval(() => {
        ctx.fillStyle = "rgba(3, 8, 6, 0.14)";
        ctx.fillRect(0, 0, canvas.width, canvas.height);

        ctx.fillStyle = "#14E082";
        ctx.font = `${fontSize}px monospace`;

        for (let i = 0; i < drops.length; i++) {
            const text = chars[Math.floor(Math.random() * chars.length)];
            const x = i * fontSize;
            const y = drops[i] * fontSize;
            ctx.fillText(text, x, y);

            if (y > canvas.height && Math.random() > 0.975) {
                drops[i] = 0;
            }
            drops[i]++;
        }
    }, 65);
})();
