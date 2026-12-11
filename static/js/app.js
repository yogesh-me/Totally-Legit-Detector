/**
 * app.js - FraudGuard Frontend Interactivity
 * Provides preloaded viva test cases, dynamic form population, and confirmation handlers.
 */

const MESSAGE_SAMPLES = {
    sbi: "Your SBI account will be blocked today. Click here to verify your details: http://sbl-login.net",
    prize: "Congratulations! You have won a free prize of Rs 1,00,000. Pay a processing fee to claim your reward.",
    power: "Your electricity power will be disconnected tonight at 9:30 PM because bill not updated. Call electricity officer now: 9876543210",
    normal: "Hi, we are meeting at the library at 4 PM. See you there.",
    order: "Your electricity bill of Rs 2,430 has been generated. Due date is 25th Oct. Download your bill from official portal."
};

const URL_SAMPLES = {
    ip: "http://192.0.2.1/login",
    brand: "http://sbl-login.net/verify",
    shortener: "http://bit.ly/claim-free-iphone",
    at_symbol: "http://paypal.com@verify-auth-session.top/login",
    safe: "https://www.wikipedia.org"
};

function fillMessageSample(type) {
    const text = MESSAGE_SAMPLES[type];
    if (!text) return;

    const textarea = document.getElementById("dashboard_message") || document.getElementById("message_content");
    if (textarea) {
        textarea.value = text;
        textarea.focus();
        textarea.style.borderColor = "#2563EB";
        setTimeout(() => {
            textarea.style.borderColor = "";
        }, 400);
    }
}

function fillUrlSample(type) {
    const url = URL_SAMPLES[type];
    if (!url) return;

    const input = document.getElementById("dashboard_url") || document.getElementById("url_input");
    if (input) {
        input.value = url;
        input.focus();
        input.style.borderColor = "#2563EB";
        setTimeout(() => {
            input.style.borderColor = "";
        }, 400);
    }
}

function confirmClearHistory(event) {
    const userConfirmed = confirm(
        "Are you sure you want to permanently clear all analysis records from the local database?\n\nThis action cannot be undone."
    );
    if (!userConfirmed) {
        if (event) event.preventDefault();
        return false;
    }
    return true;
}
