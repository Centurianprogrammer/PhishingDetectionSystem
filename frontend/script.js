"use strict";

const BACKEND_URL = "http://127.0.0.1:5001";

let totalScans = 0;
let phishingCount = 0;
let safeCount = 0;
const scanHistory = [];

document.addEventListener("DOMContentLoaded", () => {
    console.log("PhishGuard AI frontend loaded");
    updateDashboard();
});

async function parseBackendResponse(response) {
    const contentType = response.headers.get("content-type") || "";

    if (!contentType.includes("application/json")) {
        const responseText = await response.text();
        console.error("Non-JSON backend response:", responseText);
        throw new Error("Backend returned an invalid response.");
    }

    return response.json();
}

async function checkWebsite() {
    const urlInput = document.getElementById("urlInput");
    const resultBox = document.getElementById("result");

    if (!urlInput || !resultBox) {
        console.error("Website scanner elements were not found");
        return;
    }

    const url = urlInput.value.trim();

    if (!url) {
        showError(resultBox, "Please enter a website URL.");
        return;
    }

    // ⭐ NEW: Show loading animation
    document.getElementById("websiteLoading").style.display = "block";

    showLoading(resultBox, "Analyzing website...");

    try {
        const response = await fetch(`${BACKEND_URL}/predict`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url }),
        });

        const data = await parseBackendResponse(response);

        if (!data.success) {
            throw new Error(data.message || "Backend error");
        }

        const result = data.data;

        displayWebsiteResult(resultBox, result);

        registerScan(
            result.url || url,
            result.prediction.prediction || "UNKNOWN"
        );

    } catch (error) {
        console.error("Website scan error:", error);
        showError(resultBox, error.message);

    } finally {
        // ⭐ NEW: Hide loading animation
        document.getElementById("websiteLoading").style.display = "none";
    }
}

async function checkEmail() {
    const emailInput = document.getElementById("emailInput");
    const resultBox = document.getElementById("emailResult");

    if (!emailInput || !resultBox) {
        console.error("Email scanner elements were not found");
        return;
    }

    const email = emailInput.value.trim();

    if (!email) {
        showError(resultBox, "Please enter an email address.");
        return;
    }

    // ⭐ ADD THESE 2 LINES HERE
    document.getElementById("emailLoading").style.display = "block";
    resultBox.innerHTML = "";

    showLoading(resultBox, "Analyzing email...");

    try {
        const response = await fetch(`${BACKEND_URL}/analyze-email`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email }),
        });

        const data = await parseBackendResponse(response);

        if (!data.success) {
            throw new Error(data.message || "Backend error");
        }

        const result = data.data;

        displayEmailResult(resultBox, result);

        if (result.classification !== "INVALID") {
            registerScan(
                result.email || email,
                result.classification || result.status || "UNKNOWN"
            );
        }

    } catch (error) {
        console.error("Email scan error:", error);
        showError(resultBox, error.message);

    } finally {

        // ⭐ ADD THIS HERE
        document.getElementById("emailLoading").style.display = "none";

    }
}

function displayWebsiteResult(resultBox, data) {

    const prediction = data.prediction || {};

    const risk = data.risk || {};

    const whois = data.whois || {};

    const virustotal = data.virustotal || {};

    const classification = normalizeClassification(
    data.final_prediction || prediction.prediction
    );

    const riskScore = Number(
        risk.risk_score ?? 0
    );

    const reasons = risk.reasons || [];

    const mlPrediction =
    prediction.status === "SUCCESS"
        ? prediction
        : null;

    let mlHTML = "<p>ML prediction unavailable</p>";

    if (mlPrediction) {
        const confidence =
            mlPrediction.confidence !== null &&
            mlPrediction.confidence !== undefined
                ? `${Number(mlPrediction.confidence).toFixed(2)}%`
                : "Not available";

        mlHTML = `
            <p><strong>Status:</strong> ${escapeHTML(displayValue(mlPrediction.status))}</p>
            <p><strong>Prediction:</strong> ${escapeHTML(displayValue(mlPrediction.prediction))}</p>
            <p><strong>Confidence:</strong> ${escapeHTML(confidence)}</p>
        `;
    }

    resultBox.innerHTML = `

<div class="scan-result ${getResultClass(classification)}">

    <div class="result-header">

        <h2>${escapeHTML(getWebsiteResultTitle(classification))}</h2>

        <<span class="risk-badge ${getResultClass(classification)}">

            Risk Score : ${riskScore}/100

        </span>

    </div>

    <div class="result-grid">

        <!-- WHOIS -->

        <div class="result-card">

            <h3><i class="fa-solid fa-globe"></i> WHOIS Intelligence</h3>

            <p><strong>Domain:</strong> ${escapeHTML(displayValue(whois.domain))}</p>

            <p><strong>Registrar:</strong> ${escapeHTML(displayValue(whois.registrar))}</p>

            <p><strong>Country:</strong> ${escapeHTML(displayValue(whois.country))}</p>

            <p><strong>Domain Age:</strong> ${escapeHTML(formatDomainAge(whois.domain_age))}</p>

        </div>

        <!-- VirusTotal -->

        <div class="result-card">

            <i class="fa-solid fa-shield-virus"></i>

            <p>🔴 Malicious : ${escapeHTML(String(virustotal.malicious ?? 0))}</p>

            <p>🟡 Suspicious : ${escapeHTML(String(virustotal.suspicious ?? 0))}</p>

            <p>🟢 Harmless : ${escapeHTML(String(virustotal.harmless ?? 0))}</p>

        </div>

        <!-- AI -->

        <div class="result-card">

            <i class="fa-solid fa-robot"></i>

            ${mlHTML}

        </div>

        <!-- Reasons -->

        <div class="result-card">

            <i class="fa-solid fa-file-lines"></i>

            <ul>

                ${buildReasonsHTML(reasons)}

            </ul>

        </div>

    </div>

</div>

`;
   resultBox.style.display = "block";
}

function displayEmailResult(resultBox, data) {

    const classification = normalizeClassification(
        data.classification || data.status
    );

    const riskScore = Number(data.risk_score ?? 0);

    const reasons = Array.isArray(data.reasons) ? data.reasons : [];

    const whois = data.whois || {};

    resultBox.innerHTML = `

    <div class="scan-result ${getResultClass(classification)}">

        <div class="result-header">

            <h2>${escapeHTML(getEmailResultTitle(classification))}</h2>

            <span class="risk-badge">

                Risk Score : ${riskScore}/100

            </span>

        </div>

        <div class="result-grid">

            <!-- Email Information -->

            <div class="result-card">

                <h3>📧 Email Information</h3>

                <p><strong>Email:</strong> ${escapeHTML(displayValue(data.email))}</p>

                <p><strong>Domain:</strong> ${escapeHTML(displayValue(data.domain))}</p>

                <p><strong>Domain Age:</strong> ${escapeHTML(formatDomainAge(data.domain_age))}</p>

            </div>

            <!-- Domain Intelligence -->

            <div class="result-card">

                <h3>🌍 Domain Intelligence</h3>

                <p><strong>WHOIS Status:</strong> ${escapeHTML(displayValue(whois.status))}</p>

                <p><strong>Registrar:</strong> ${escapeHTML(displayValue(whois.registrar))}</p>

                <p><strong>Country:</strong> ${escapeHTML(displayValue(whois.country))}</p>

            </div>

            <!-- Risk Summary -->

            <div class="result-card">

                <h3>🛡 Risk Summary</h3>

                <p><strong>Classification:</strong> ${escapeHTML(displayValue(classification))}</p>

                <p><strong>Risk Score:</strong> ${riskScore}/100</p>

            </div>

            <!-- Analysis -->

            <div class="result-card">

                <h3>📋 Analysis</h3>

                <ul>

                    ${buildReasonsHTML(reasons)}

                </ul>

            </div>

        </div>

    </div>

    `;

    resultBox.style.display = "block";
}
function normalizeClassification(value) {
    if (!value) return "UNKNOWN";

    const normalized = String(value).toUpperCase();

    if (normalized.includes("PHISHING")) return "PHISHING";
    if (normalized.includes("SUSPICIOUS")) return "SUSPICIOUS";
    if (normalized.includes("SAFE") || normalized.includes("LEGITIMATE")) return "SAFE";
    if (normalized.includes("INVALID")) return "INVALID";

    return "UNKNOWN";
}

function getWebsiteResultTitle(classification) {
    switch (classification) {
        case "SAFE": return "✓ Safe Website";
        case "SUSPICIOUS": return "⚠ Suspicious Website";
        case "PHISHING": return "⚠ Phishing Website Detected";
        default: return "Website Analysis Result";
    }
}

function getEmailResultTitle(classification) {
    switch (classification) {
        case "SAFE": return "✓ Legitimate Email";
        case "SUSPICIOUS": return "⚠ Suspicious Email";
        case "PHISHING": return "⚠ High-Risk Email Detected";
        case "INVALID": return "⚠ Invalid Email";
        default: return "Email Analysis Result";
    }
}

function getResultClass(classification) {

    switch (classification) {

        case "SAFE":
            return "result-safe";

        case "SUSPICIOUS":
            return "result-suspicious";

        case "PHISHING":
            return "result-phishing";

        case "INVALID":
            return "result-warning";

        default:
            return "";
    }
}
function buildReasonsHTML(reasons) {
    if (!reasons.length) return "<li>No analysis reasons available</li>";

    return reasons
        .map((reason) => `<li>${escapeHTML(reason)}</li>`)
        .join("");
}

function registerScan(target, classification) {
    const normalized = normalizeClassification(classification);
    totalScans += 1;

    if (normalized === "PHISHING" || normalized === "SUSPICIOUS") {
        phishingCount += 1;
    } else if (normalized === "SAFE") {
        safeCount += 1;
    }

    scanHistory.unshift({target, status: normalized});
    updateDashboard();
    updateHistory();
}

function updateDashboard() {
    const totalElement = document.getElementById("totalScans");
    const phishingElement = document.getElementById("phishingCount");
    const safeElement = document.getElementById("safeCount");

    if (totalElement) totalElement.textContent = String(totalScans);
    if (phishingElement) phishingElement.textContent = String(phishingCount);
    if (safeElement) safeElement.textContent = String(safeCount);
}

function updateHistory() {
    const tableBody = document.querySelector("#historyTable tbody");
    if (!tableBody) return;

    tableBody.innerHTML = "";

    scanHistory.forEach((scan) => {
        const row = document.createElement("tr");
        const targetCell = document.createElement("td");
        const statusCell = document.createElement("td");

        targetCell.textContent = scan.target;
        statusCell.textContent = scan.status;

        row.appendChild(targetCell);
        row.appendChild(statusCell);
        tableBody.appendChild(row);
    });
}

function downloadReport() {
    if (!scanHistory.length) {
        alert("No scan history is available.");
        return;
    }

    const reportLines = [
        "PHISHGUARD AI SECURITY REPORT",
        "==============================",
        "",
        `Total Scans: ${totalScans}`,
        `Threats Detected: ${phishingCount}`,
        `Safe Scans: ${safeCount}`,
        "",
        "SCAN HISTORY",
        "------------",
    ];

    scanHistory.forEach((scan, index) => {
        reportLines.push(`${index + 1}. ${scan.target} - ${scan.status}`);
    });

    const blob = new Blob(
        [reportLines.join("\n")],
        {type: "text/plain;charset=utf-8"}
    );

    const downloadURL = URL.createObjectURL(blob);
    const downloadLink = document.createElement("a");

    downloadLink.href = downloadURL;
    downloadLink.download = "phishguard-security-report.txt";

    document.body.appendChild(downloadLink);
    downloadLink.click();
    document.body.removeChild(downloadLink);
    URL.revokeObjectURL(downloadURL);
}

const featureInformation = {
    ai: {
        icon: "🤖",
        title: "AI Detection Engine",
        description: "Machine-learning assisted phishing detection.",
        details: "The detection engine combines Random Forest model output with URL and threat intelligence indicators.",
    },
    url: {
        icon: "🌐",
        title: "URL Feature Analysis",
        description: "Analyzes structural characteristics of URLs.",
        details: "The scanner evaluates URL length, IP usage, special symbols, domain structure and other phishing indicators.",
    },
    virustotal: {
        icon: "🛡️",
        title: "VirusTotal Validation",
        description: "External threat intelligence validation.",
        details: "URLs are checked using VirusTotal analysis when an API key is configured.",
    },
    whois: {
        icon: "🔎",
        title: "WHOIS Intelligence",
        description: "Analyzes domain registration information.",
        details: "Domain age, registrar, registration date and country information are used as contextual threat indicators.",
    },
    email: {
        icon: "📧",
        title: "Email Threat Analysis",
        description: "Analyzes suspicious email identifiers and domains.",
        details: "The email scanner evaluates format, suspicious lexical indicators and domain registration age.",
    },
};

function openFeatureBox(featureKey) {
    const feature = featureInformation[featureKey];
    if (!feature) return;

    const overlay = document.getElementById("featureOverlay");
    const icon = document.getElementById("featureIcon");
    const title = document.getElementById("featureTitle");
    const description = document.getElementById("featureDescription");
    const details = document.getElementById("featureDetails");

    if (!overlay || !icon || !title || !description || !details) return;

    icon.textContent = feature.icon;
    title.textContent = feature.title;
    description.textContent = feature.description;
    details.textContent = feature.details;
    overlay.classList.add("active");
}

function closeFeatureBox(event) {
    if (event.target.id === "featureOverlay") {
        forceCloseFeatureBox();
    }
}

function forceCloseFeatureBox() {
    const overlay = document.getElementById("featureOverlay");
    if (overlay) overlay.classList.remove("active");
}

function showLoading(resultBox, message) {
    resultBox.innerHTML = `<p>${escapeHTML(message)}</p>`;
    resultBox.style.display = "block";
}

function showError(resultBox, message) {
    resultBox.innerHTML = `
        <div class="scan-result danger">
            <h3>Scan Error</h3>
            <p>${escapeHTML(message)}</p>
        </div>
    `;
    resultBox.style.display = "block";
}

function displayValue(value) {
    if (value === null || value === undefined || value === "") {
        return "Not available";
    }
    return String(value);
}

function formatDomainAge(value) {
    if (
        value === null ||
        value === undefined ||
        value === "Unknown"
    ) {
        return "Not available";
    }

    return `${value} days`;
}

function escapeHTML(value) {
    return String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
}
// ------------------------------
// Logged-in User
// ------------------------------

window.addEventListener("DOMContentLoaded", () => {

    const loggedInUser = JSON.parse(
        localStorage.getItem("loggedInUser")
    );

    if (!loggedInUser) {

        window.location.href = "login.html";

        return;

    }

    const userName =
        document.getElementById("userName");

    const userRole =
        document.getElementById("userRole");

    const userAvatar =
    document.getElementById("userAvatar");

    if (userName) {

        userName.textContent =
            loggedInUser.name;

    }

    if (userAvatar) {

    userAvatar.textContent =
        loggedInUser.name
            .charAt(0)
            .toUpperCase();

    }

    if (userRole) {

        userRole.textContent =
            loggedInUser.role;

    }

});
// ------------------------------
// Logout
// ------------------------------

function logout() {

    localStorage.removeItem(
        "loggedInUser"
    );

    window.location.href =
        "login.html";

}