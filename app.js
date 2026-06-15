// ==============================================================================
// TRACEX FRONTEND SECURITY MODULES
// Unified application controllers for scanning, statistics, authentication & packs
// ==============================================================================

// ─── 1. Configurations & State ────────────────────────────────────────────────
const API_BASE = window.location.origin + "/api";

// Public Firebase config keys - Used for client-side Auth connections
const firebaseConfig = {
    apiKey:            "AIzaSyBBtA8UZCSrGSf-vaV3E968IuWr0lnJ1n8",
    authDomain:        "traceguard-838d9.firebaseapp.com",
    projectId:         "traceguard-838d9",
    storageBucket:     "traceguard-838d9.firebasestorage.app",
    messagingSenderId: "506141412567",
    appId:             "1:506141412567:web:6b1b7593d12e396f83f492",
    measurementId:     "G-05BPPR9Z10"
};

// Initialize Firebase SDK
if (!firebase.apps.length) {
    firebase.initializeApp(firebaseConfig);
}

const auth           = firebase.auth();
const db             = firebase.firestore();
const googleProvider = new firebase.auth.GoogleAuthProvider();
const githubProvider = new firebase.auth.GithubAuthProvider();

// Operational state
let currentUser              = null;
let selectedFile             = null;
let lastScanInput            = null;
let lastScanIsFile           = false;
let knownTotal               = 72;
let currentLoadedCollections = [];
let heroConsoleInterval      = null;

// AI Voice narrations tracking
let _voiceData     = null;
let _voiceUtter    = null;
let _voiceSpeaking = false;

// ─── 2. Authentication Controllers ───────────────────────────────────────────

function performLoginUI(userName) {
    const rightNav = document.querySelector(".nav-right");
    if (!rightNav) return; 
    const initChar = userName.charAt(0).toUpperCase();

    rightNav.innerHTML = `
        <div class="user-profile" id="user-profile-btn" title="Click to log out">
            <div style="background:linear-gradient(135deg, #00c6ff, #7a68ff); color:#fff; width:30px; height:30px; border-radius:50%; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:0.9rem; box-shadow:0 0 10px rgba(122,104,255,0.3);">
                ${initChar}
            </div>
            <span style="color:#ffffff; font-weight:600; font-size:0.9rem;">${userName}</span>
        </div>
    `;

    document.getElementById("user-profile-btn").addEventListener("click", async () => {
        if (confirm("Are you sure you want to sign out from your security session?")) {
            try {
                await auth.signOut();
                showSuccess("Session closed. Reloading dashboard...");
                setTimeout(() => location.reload(), 1000);
            } catch (err) {
                showError("Failed to close session. Try again.");
            }
        }
    });
}

// Observe firebase login states
auth.onAuthStateChanged(user => {
    currentUser = user;
    if (user) {
        const displayName = user.displayName || user.email.split("@")[0];
        performLoginUI(displayName);
        // Enable dashboard link actions
        const dbLink = document.getElementById("nav-dashboard");
        if (dbLink) dbLink.style.opacity = "1";
    } else {
        const dbLink = document.getElementById("nav-dashboard");
        if (dbLink) dbLink.style.opacity = "0.7";
    }
    
    // Refresh page state if currently active
    const activePage = document.querySelector(".nav-links a.active")?.id;
    if (activePage === "nav-collection") renderCollections();
    if (activePage === "nav-history") renderHistory();
    if (activePage === "nav-dashboard") renderDashboard();
});

let isSignUp = false;

function openAuth(signUp = false) {
    const authModal = document.getElementById("auth-modal");
    isSignUp = signUp;
    updateAuthUI();
    if (authModal) {
        authModal.style.display = "flex";
        requestAnimationFrame(() => authModal.classList.add("active"));
    }
}

function closeAuth() {
    const authModal = document.getElementById("auth-modal");
    const authForm = document.getElementById("auth-form");
    if (authModal) {
        authModal.classList.remove("active");
        setTimeout(() => {
            authModal.style.display = "none";
            if (authForm) authForm.reset();
            showMainAuthView(); 
        }, 300);
    }
}

function updateAuthUI() {
    const title      = document.getElementById("auth-title");
    const subtitle   = document.getElementById("auth-subtitle");
    const nameGroup  = document.getElementById("auth-name-group");
    const submitBtn  = document.getElementById("auth-submit-btn");
    const toggleText = document.getElementById("auth-toggle-text");
    const forgotLink = document.getElementById("forgot-password-link");

    if (!title || !submitBtn) return;

    if (isSignUp) {
        title.textContent = "Create Security Account";
        subtitle.textContent = "Join TraceX to save audit logs and create labs";
        if (nameGroup) nameGroup.style.display = "flex";
        submitBtn.textContent = "Sign Up";
        if (toggleText) toggleText.innerHTML = `Already have an account? <span id="auth-toggle-btn">Sign In</span>`;
        if (forgotLink) forgotLink.style.display = "none";
        document.querySelectorAll(".auth-provider-text").forEach(el => {
            if (el.innerText.includes("Google")) el.innerText = "Sign up with Google";
            if (el.innerText.includes("GitHub")) el.innerText = "Sign up with GitHub";
        });
    } else {
        title.textContent = "Telemetry Portal Login";
        subtitle.textContent = "Sign in to access your security command dashboard";
        if (nameGroup) nameGroup.style.display = "none";
        submitBtn.textContent = "Sign In";
        if (toggleText) toggleText.innerHTML = `Don't have an account? <span id="auth-toggle-btn">Sign Up</span>`;
        if (forgotLink) forgotLink.style.display = "block";
        document.querySelectorAll(".auth-provider-text").forEach(el => {
            if (el.innerText.includes("Google")) el.innerText = "Sign in with Google";
            if (el.innerText.includes("GitHub")) el.innerText = "Sign in with GitHub";
        });
    }
}

function showForgotView() {
    const authForm = document.getElementById("auth-form");
    const forgotView = document.getElementById("forgot-password-view");
    const toggleText = document.getElementById("auth-toggle-text");
    const forgotBackText = document.getElementById("forgot-back-text");
    const forgotStatus = document.getElementById("forgot-status");

    if (authForm) authForm.style.display = "none";
    const authHeader = document.querySelector(".auth-header");
    if (authHeader) authHeader.style.display = "none";
    if (forgotView) forgotView.style.display = "block";
    if (toggleText) toggleText.style.display = "none";
    if (forgotBackText) forgotBackText.style.display = "block";
    if (forgotStatus) {
        forgotStatus.textContent = "";
        forgotStatus.className = "forgot-status";
    }
    const currentEmail = document.getElementById("auth-email")?.value.trim();
    if (currentEmail) {
        const forgotEmailInput = document.getElementById("forgot-email");
        if (forgotEmailInput) forgotEmailInput.value = currentEmail;
    }
}

function showMainAuthView() {
    const authForm = document.getElementById("auth-form");
    const forgotView = document.getElementById("forgot-password-view");
    const toggleText = document.getElementById("auth-toggle-text");
    const forgotBackText = document.getElementById("forgot-back-text");
    const forgotStatus = document.getElementById("forgot-status");
    const forgotSubmitBtn = document.getElementById("forgot-submit-btn");

    if (authForm) authForm.style.display = "flex";
    const authHeader = document.querySelector(".auth-header");
    if (authHeader) authHeader.style.display = "block";
    if (forgotView) forgotView.style.display = "none";
    if (toggleText) toggleText.style.display = "block";
    if (forgotBackText) forgotBackText.style.display = "none";
    if (forgotStatus) {
        forgotStatus.textContent = "";
        forgotStatus.className = "forgot-status";
    }
    if (forgotSubmitBtn) {
        forgotSubmitBtn.disabled = false;
        forgotSubmitBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send Recovery Link';
    }
}

// ─── 3. Navigation & Router ──────────────────────────────────────────────────

function clearNavActive() {
    document.querySelectorAll(".nav-links a").forEach(link => link.classList.remove("active"));
}

function hideAllPages() {
    const pages = ["page-home", "page-dashboard", "page-results", "page-reports", "page-history", "page-collection", "page-about"];
    pages.forEach(pid => {
        const p = document.getElementById(pid);
        if (p) p.style.display = "none";
    });
}

function goHome() {
    clearNavActive();
    const navHome = document.getElementById("nav-home");
    if (navHome) navHome.classList.add("active");
    hideAllPages();
    
    const pageHome = document.getElementById("page-home");
    if (pageHome) {
        pageHome.style.display = "block";
        pageHome.style.opacity = "0";
        setTimeout(() => pageHome.style.opacity = "1", 10);
    }
    
    // Clear dynamic glows
    const bgGlow = document.getElementById("bg-glow");
    if (bgGlow) bgGlow.style.background = "";
    
    // Reset file uploads
    selectedFile = null;
    const nameDisplay = document.getElementById("file-name-display");
    if (nameDisplay) nameDisplay.textContent = "";
    const scanFileBtn = document.getElementById("btn-scan-file");
    if (scanFileBtn) scanFileBtn.style.display = "none";
    const fi = document.getElementById("file-input");
    if (fi) fi.value = "";
}

function showDashboardPage() {
    if (!currentUser) {
        openAuth(false);
        showError("Please sign in to access your security dashboard.");
        return;
    }
    clearNavActive();
    document.getElementById("nav-dashboard")?.classList.add("active");
    hideAllPages();
    
    const pageDashboard = document.getElementById("page-dashboard");
    if (pageDashboard) {
        pageDashboard.style.display = "block";
        pageDashboard.style.opacity = "0";
        setTimeout(() => pageDashboard.style.opacity = "1", 10);
        renderDashboard();
    }
}

function showReportsPage() {
    clearNavActive();
    document.getElementById("nav-reports")?.classList.add("active");
    hideAllPages();
    
    const pageReports = document.getElementById("page-reports");
    if (pageReports) {
        pageReports.style.display = "block";
        pageReports.style.opacity = "0";
        setTimeout(() => pageReports.style.opacity = "1", 10);
    }
}

function showHistoryPage() {
    clearNavActive();
    document.getElementById("nav-history")?.classList.add("active");
    hideAllPages();
    
    const pageHistory = document.getElementById("page-history");
    if (pageHistory) {
        pageHistory.style.display = "block";
        pageHistory.style.opacity = "0";
        setTimeout(() => pageHistory.style.opacity = "1", 10);
        renderHistory();
    }
}

function showCollectionPage() {
    clearNavActive();
    document.getElementById("nav-collection")?.classList.add("active");
    hideAllPages();
    
    const pageCol = document.getElementById("page-collection");
    if (pageCol) {
        pageCol.style.display = "block";
        pageCol.style.opacity = "0";
        setTimeout(() => pageCol.style.opacity = "1", 10);
        renderCollections();
    }
}

function showAboutPage() {
    clearNavActive();
    document.getElementById("nav-about")?.classList.add("active");
    hideAllPages();
    
    const pageAbout = document.getElementById("page-about");
    if (pageAbout) {
        pageAbout.style.display = "block";
        pageAbout.style.opacity = "0";
        setTimeout(() => pageAbout.style.opacity = "1", 10);
    }
}

// ─── 4. Interactive Scan Demo (Hero Console) ────────────────────────────────

const DEMO_COMMANDS = [
    { type: "cyan", text: "> Initiating system scan protocol..." },
    { type: "normal", text: "Checking memory buffers... [OK]" },
    { type: "normal", text: "Loading registry hash lists..." },
    { type: "success", text: "[INFO] Loaded 4,892,109 known threat signatures." },
    { type: "cyan", text: "> Inspecting HTTP traffic logs..." },
    { type: "warning", text: "[WARN] Detected suspicious packet stream from 198.51.100.42" },
    { type: "normal", text: "Querying location registry... [Location: Moscow, RU]" },
    { type: "danger", text: "[ALERT] Threat Match: Phishing Campaign telemetry signature verified." },
    { type: "normal", text: "Triggering alert routing rules..." },
    { type: "success", text: "[RESOLVED] Traffic stream neutralized by proxy shield." },
    { type: "cyan", text: "> System status secure. Standing by." }
];

function startHeroConsoleSimulation() {
    const consoleBody = document.getElementById("hero-console-body");
    if (!consoleBody) return;
    
    let index = 0;
    consoleBody.innerHTML = "";
    
    const addLine = () => {
        if (index >= DEMO_COMMANDS.length) {
            index = 0;
            consoleBody.innerHTML = "";
        }
        
        const lineData = DEMO_COMMANDS[index];
        const line = document.createElement("div");
        line.className = `console-line ${lineData.type}`;
        line.textContent = lineData.text;
        
        consoleBody.appendChild(line);
        consoleBody.scrollTop = consoleBody.scrollHeight;
        
        index++;
    };
    
    addLine();
    if (heroConsoleInterval) clearInterval(heroConsoleInterval);
    heroConsoleInterval = setInterval(addLine, 2200);
}

// ─── 5. Dashboard Telemetry & UI Render ──────────────────────────────────────

function renderDashboard() {
    let history = JSON.parse(localStorage.getItem("tg_scan_history") || "[]");
    
    // Filter history based on user status
    history = history.filter(item => {
        if (currentUser) return item.uid === currentUser.uid;
        return item.uid === "guest";
    });
    
    const totalCount = history.length;
    const threatsCount = history.filter(item => item.detections > 0).length;
    const cleanCount = totalCount - threatsCount;
    
    // Update metric displays
    document.getElementById("db-stat-total").textContent = totalCount;
    document.getElementById("db-stat-threats").textContent = threatsCount;
    document.getElementById("db-stat-clean").textContent = cleanCount;
    
    // Calculate percentages
    const threatRate = totalCount > 0 ? Math.round((threatsCount / totalCount) * 100) : 0;
    const cleanRate = totalCount > 0 ? Math.round((cleanCount / totalCount) * 100) : 0;
    const suspiciousRate = totalCount > 0 ? Math.min(100 - cleanRate - threatRate, 20) : 0; // estimation logic
    
    // Update progress bars
    document.getElementById("db-bar-clean").style.width = `${cleanRate}%`;
    document.getElementById("db-val-clean").textContent = `${cleanRate}%`;
    
    document.getElementById("db-bar-suspicious").style.width = `${suspiciousRate}%`;
    document.getElementById("db-val-suspicious").textContent = `${suspiciousRate}%`;
    
    document.getElementById("db-bar-malicious").style.width = `${threatRate}%`;
    document.getElementById("db-val-malicious").textContent = `${threatRate}%`;
    
    // Animate score gauge path circle
    const gaugeFill = document.getElementById("dashboard-gauge-fill");
    const gaugeNumber = document.getElementById("dashboard-gauge-number");
    const gaugeVerdict = document.getElementById("dashboard-gauge-verdict");
    
    if (gaugeFill && gaugeNumber && gaugeVerdict) {
        const circumference = 440; // 2 * pi * 70
        // Lower is safer
        const rawOffset = circumference - (threatRate / 100) * circumference;
        
        gaugeFill.style.strokeDashoffset = circumference;
        setTimeout(() => {
            gaugeFill.style.strokeDashoffset = rawOffset;
            // Set dynamic color on index
            if (threatRate === 0) {
                gaugeFill.style.stroke = "var(--green)";
                gaugeVerdict.textContent = "Secure Ecosystem";
                gaugeVerdict.className = "threat-verdict-tag";
                gaugeVerdict.style.color = "var(--green)";
                gaugeVerdict.style.borderColor = "rgba(0, 255, 170, 0.25)";
            } else if (threatRate < 20) {
                gaugeFill.style.stroke = "var(--yellow)";
                gaugeVerdict.textContent = "Medium Risk Detected";
                gaugeVerdict.className = "threat-verdict-tag warning";
                gaugeVerdict.style.color = "var(--yellow)";
                gaugeVerdict.style.borderColor = "rgba(255, 200, 55, 0.25)";
            } else {
                gaugeFill.style.stroke = "var(--red)";
                gaugeVerdict.textContent = "Critical Network Alert";
                gaugeVerdict.className = "threat-verdict-tag danger";
                gaugeVerdict.style.color = "var(--red)";
                gaugeVerdict.style.borderColor = "rgba(240, 69, 96, 0.25)";
            }
        }, 150);
        
        gaugeNumber.textContent = `${threatRate}%`;
    }
    
    // Render recent activity table
    const tableBody = document.getElementById("dashboard-scans-tbody");
    if (tableBody) {
        tableBody.innerHTML = "";
        
        const recentScans = history.slice(0, 5);
        if (recentScans.length === 0) {
            tableBody.innerHTML = `
                <tr>
                    <td colspan="5" style="text-align:center; color:var(--text-muted); padding:3rem 0;">
                        No inspections executed yet. Click "New Scan" to audit files.
                    </td>
                </tr>
            `;
            return;
        }
        
        recentScans.forEach(scan => {
            const tr = document.createElement("tr");
            const isSafe = scan.detections === 0;
            tr.className = isSafe ? "safe-row" : (scan.detections > 3 ? "danger-row" : "warning-row");
            
            const iconMap = { url: "fa-link", file: "fa-file-shield", domain: "fa-globe", ip: "fa-network-wired" };
            const icon = iconMap[scan.kind] || "fa-shield-halved";
            const dateLabel = new Date(scan.date).toLocaleDateString();
            
            const statusClass = isSafe ? "clean" : (scan.detections > 3 ? "malicious" : "warn");
            const statusLabel = isSafe ? "Safe" : (scan.detections > 3 ? "Malicious" : "Suspicious");
            
            tr.innerHTML = `
                <td>
                    <div class="table-target-cell">
                        <i class="fa-solid ${icon}"></i>
                        <span class="table-target-text" title="${scan.subject}">${scan.subject}</span>
                    </div>
                </td>
                <td><span class="badge-status ${statusClass}">${statusLabel}</span></td>
                <td><span style="font-family:var(--font-mono); font-weight:600;">${scan.detections}/${scan.total}</span></td>
                <td class="table-date-cell">${dateLabel}</td>
                <td class="table-action-cell"><button onclick="viewPastScan('${scan.subject}', ${scan.detections}, ${scan.total}, '${scan.kind}', '${scan.date}')">View Report</button></td>
            `;
            tableBody.appendChild(tr);
        });
    }
}

// ─── 6. API Integrations ─────────────────────────────────────────────────────

async function scanURL(url) {
    const res = await fetch(`${API_BASE}/scan/url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, uid: currentUser ? currentUser.uid : null })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "Unknown backend exception" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

async function scanFile(file) {
    const isLarge = file.size > 4 * 1024 * 1024;
    
    if (!isLarge) {
        const formData = new FormData();
        formData.append("file", file);
        if (currentUser) formData.append("uid", currentUser.uid);
        const res = await fetch(`${API_BASE}/scan/file`, {
            method: "POST",
            body: formData
        });
        if (!res.ok) {
            const err = await res.json().catch(() => ({ error: "Unknown backend error" }));
            throw new Error(err.error || `HTTP ${res.status}`);
        }
        return res.json();
    } else {
        // Direct large file upload path
        tickOverlay(20, 0, 72);
        document.getElementById("scan-status-text").textContent = "Requesting large upload ticket slot...";
        
        const urlRes = await fetch(`${API_BASE}/get-upload-url`);
        const urlData = await urlRes.json();
        if (urlData.error || !urlData.upload_url) throw new Error(urlData.error || "Failed upload registry access");
        
        document.getElementById("scan-status-text").textContent = "Uploading directly to VirusTotal (0%)...";
        
        const analysisId = await new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open("POST", urlData.upload_url);
            
            xhr.upload.onprogress = (e) => {
                if (e.lengthComputable) {
                    const percent = Math.round((e.loaded / e.total) * 100);
                    document.getElementById("scan-status-text").textContent = `Uploading directly to VirusTotal (${percent}%)...`;
                    const overlayProgress = 20 + (percent * 0.6);
                    document.getElementById("scan-progress-fill").style.width = `${overlayProgress}%`;
                }
            };
            
            xhr.onload = () => {
                if (xhr.status >= 200 && xhr.status < 300) {
                    try {
                        const resp = JSON.parse(xhr.responseText);
                        const id = resp.data?.id;
                        if (id) resolve(id);
                        else reject(new Error("No task ID returned from VT"));
                    } catch (e) { reject(new Error("Failed parsing response")); }
                } else {
                    reject(new Error(`VT Upload failed status ${xhr.status}`));
                }
            };
            
            xhr.onerror = () => reject(new Error("Upload connection exception"));
            
            const formData = new FormData();
            formData.append("file", file);
            xhr.send(formData);
        });

        document.getElementById("scan-status-text").textContent = "Upload completed. Checking engine queue...";
        document.getElementById("scan-progress-fill").style.width = `85%`;

        let attempts = 0;
        while (attempts < 10) {
            const pollRes = await fetch(`${API_BASE}/poll?id=${analysisId}`);
            const data = await pollRes.json();
            
            if (data.total > 0 && data.vendors?.length > 0 && data.status !== "queued" && data.status !== "in_progress") {
                return data;
            }
            
            attempts++;
            document.getElementById("scan-status-text").textContent = `Querying engines (Attempt ${attempts}/10)...`;
            await new Promise(r => setTimeout(r, 2000));
        }
        
        throw new Error("Scan execution timed out. View details in History shortly.");
    }
}

async function scanSearch(query) {
    const res = await fetch(`${API_BASE}/search`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, uid: currentUser ? currentUser.uid : null })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "Query inspection failed" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

// ─── 7. Progress Tickers & Overlay ───────────────────────────────────────────

const SCAN_MESSAGES = [
    "Opening secure proxy tunnel...",
    "Hashing file contents...",
    "Querying VirusTotal APIs...",
    "Extracting WHOIS registrar databases...",
    "Mapping geolocation vectors...",
    "Analyzing virus patterns...",
    "Applying Gemini threat summarizer...",
    "Compiling threat rating index...",
    "Writing telemetry logs..."
];

function showOverlay() {
    const overlay = document.getElementById("scanning-overlay");
    if (overlay) {
        overlay.classList.add("active");
        document.getElementById("scan-progress-fill").style.width = "0%";
        document.getElementById("scan-status-text").textContent = SCAN_MESSAGES[0];
        document.getElementById("scan-count-text").textContent = "Contacting remote security servers...";
    }
}

function hideOverlay() {
    document.getElementById("scanning-overlay")?.classList.remove("active");
}

function tickOverlay(progress, engines, total) {
    document.getElementById("scan-progress-fill").style.width = `${progress}%`;
    document.getElementById("scan-count-text").textContent = `${engines} / ${total} engines inspected`;
    const idx = Math.min(Math.floor(progress / (100 / SCAN_MESSAGES.length)), SCAN_MESSAGES.length - 1);
    document.getElementById("scan-status-text").textContent = SCAN_MESSAGES[idx];
}

function startFakeProgress(getTotal) {
    let progress  = 0;
    let phase1Int = null;
    let phase2Int = null;

    phase1Int = setInterval(() => {
        const total = getTotal() || 72;
        progress += Math.random() * 8 + 6;

        if (progress >= 92) {
            progress = 92;
            clearInterval(phase1Int);

            let engineTick = Math.floor((progress / 100) * total);
            tickOverlay(progress, engineTick, total);

            phase2Int = setInterval(() => {
                const t = getTotal() || 72;
                if (engineTick < t - 1) engineTick += 3;
                if (engineTick >= t) engineTick = t - 1;

                progress = Math.min(92 + (engineTick / t) * 7.5, 99.5);
                tickOverlay(progress, engineTick, t);
            }, 120);
        } else {
            const engines = Math.floor((progress / 100) * (getTotal() || 72));
            tickOverlay(progress, engines, getTotal() || 72);
        }
    }, 50);

    return {
        clear() {
            clearInterval(phase1Int);
            clearInterval(phase2Int);
        }
    };
}

// ─── 8. Human-Friendly Report Compiler ───────────────────────────────────────

function getPlainEnglishSummary(detections, total, kind, flaggedEngines, subject) {
    const ratio = total > 0 ? detections / total : 0;
    
    if (detections === 0) {
        return {
            verdict: "Safe",
            title: "Asset Verified: Clean",
            description: `All checked security engines flagged "${subject}" as completely safe. No malicious indicators or signatures were identified in this ${kind}.`,
            actionTitle: "Safe to Proceed",
            actionText: `You can securely open, download, or interact with this ${kind}.`,
            actionClass: "safe",
            icon: "fa-circle-check",
            confidence: 100
        };
    }
    
    // Extract actual threat labels from engine results
    const threatLabels = [...new Set(
        flaggedEngines
            .map(v => v.result)
            .filter(r => r && r.length > 0 && !["malicious", "suspicious", "flagged", "generic"].includes(r.toLowerCase()))
            .map(r => r.split(/[.\/\\]/)[0].trim())
            .filter(r => r.length > 1 && r.length < 30)
    )].slice(0, 3);
    
    let threatName = threatLabels.length > 0 ? threatLabels.join(", ") : "malware indicators";
    
    let typeDescription = "";
    if (threatLabels.some(l => /phish|fake|impersonat/i.test(l))) {
        typeDescription = "Phishing setups impersonate legitimate services (like your email provider or bank) to harvest credentials.";
    } else if (threatLabels.some(l => /trojan|backdoor/i.test(l))) {
        typeDescription = "Trojans masquerade as utility tools to open backdoors for remote command execution.";
    } else if (threatLabels.some(l => /stealer|pwd|keylog/i.test(l))) {
        typeDescription = "Stealers scan directories, cache databases, and browsers to extract private files or keys.";
    } else if (threatLabels.some(l => /adware|pua|pop/i.test(l))) {
        typeDescription = "Intrusive adware packages hijack search configs, tracking web activity in the background.";
    } else if (threatLabels.some(l => /ransom|crypt/i.test(l))) {
        typeDescription = "Ransomware locks your personal documents and demands digital payments to decrypt them.";
    } else {
        typeDescription = "These signatures identify binary payloads designed to corrupt file systems or compromise credentials.";
    }

    const confidenceScore = Math.round((detections / total) * 100);

    if (detections <= 3) {
        return {
            verdict: "Warning",
            title: "Suspicious Telemetry Identified",
            description: `A few security engines (${detections}) flagged "${subject}" as suspicious. This could indicate newborn domains, false-positives, or mild riskware. ${typeDescription}`,
            actionTitle: "Proceed with Caution",
            actionText: "Verify the origin of this asset. Avoid entering critical credentials or downloading execution payloads.",
            actionClass: "warning",
            icon: "fa-triangle-exclamation",
            confidence: Math.max(confidenceScore, 15)
        };
    } else {
        return {
            verdict: "Dangerous",
            title: "Critical Threat Flagged",
            description: `High risk detected! ${detections} engines flagged "${subject}" with active threat signs (${threatName}). ${typeDescription}`,
            actionTitle: "Avoid Immediately",
            actionText: `Do NOT open or download this ${kind}. It is highly likely to compromise your device security.`,
            actionClass: "danger",
            icon: "fa-circle-xmark",
            confidence: Math.max(confidenceScore, 45)
        };
    }
}

function saveToHistory(data, input, isFile, filename) {
    const malicious  = data.malicious  || 0;
    const suspicious = data.suspicious || 0;
    const detections = malicious + suspicious;
    const total      = data.total || (malicious + suspicious + (data.harmless||0) + (data.undetected||0)) || 72;
    
    const entry = {
        id: Date.now(),
        uid: currentUser ? currentUser.uid : 'guest',
        subject: isFile ? (filename || input) : input,
        kind: data.kind || (isFile ? 'file' : detectInputType(input)),
        malicious,
        suspicious,
        detections,
        total,
        date: new Date().toISOString(),
        verdict: detections > 0 ? (detections > 3 ? 'danger' : 'warning') : 'safe'
    };

    const history = JSON.parse(localStorage.getItem("tg_scan_history") || "[]");
    history.unshift(entry);
    localStorage.setItem("tg_scan_history", JSON.stringify(history.slice(0, 150))); 
}

function showResults(data, inputValue, isFile, filename) {
    saveToHistory(data, inputValue, isFile, filename);

    const malicious  = data.malicious  || 0;
    const suspicious = data.suspicious || 0;
    const harmless   = data.harmless   || 0;
    const undetected = data.undetected || 0;
    const detections = malicious + suspicious;
    const total      = data.total || (malicious + suspicious + harmless + undetected) || 72;
    const vendors    = data.vendors || [];
    const meta       = data.meta    || {};
    const kind       = data.kind    || (isFile ? 'file' : detectInputType(inputValue));

    // Page Swap
    hideAllPages();
    const resultsPage = document.getElementById("page-results");
    resultsPage.style.display = "block";
    resultsPage.style.opacity = "1";

    // Build plain English Summary
    const summary = getPlainEnglishSummary(detections, total, kind, vendors, isFile ? (filename || "uploaded_file") : inputValue);
    
    // Banner update
    const banner = document.getElementById("result-banner");
    banner.className = "result-banner";
    if (summary.verdict !== "Safe") {
        banner.classList.add(summary.verdict === "Warning" ? "warning" : "danger");
    }
    document.getElementById("banner-icon").className = `fa-solid ${summary.icon} banner-icon`;
    document.getElementById("banner-text").textContent = `${detections} / ${total} engines flagged this target. Verdict: ${summary.verdict}`;

    // Risk Card updates
    document.getElementById("report-risk-title").textContent = summary.title;
    document.getElementById("report-risk-description").textContent = summary.description;
    
    const actionCard = document.getElementById("report-action-card");
    actionCard.className = `action-card ${summary.actionClass}`;
    actionCard.querySelector("i").className = `fa-solid ${summary.icon}`;
    document.getElementById("report-action-title").textContent = summary.actionTitle;
    document.getElementById("report-action-text").textContent = summary.actionText;

    // Confidence updates
    document.getElementById("report-confidence-val").textContent = `${summary.confidence}%`;
    document.getElementById("report-confidence-desc").textContent = summary.verdict === "Safe" ? "Safe Consensus rate" : "Risk Consensus rate";

    // Progress breakdowns
    const malRate = total > 0 ? (malicious / total) * 100 : 0;
    const susRate = total > 0 ? (suspicious / total) * 100 : 0;
    const safeRate = total > 0 ? (harmless / total) * 100 : 0;

    document.getElementById("breakdown-bar-malicious").style.width = `${malRate}%`;
    document.getElementById("breakdown-num-malicious").textContent = malicious;

    document.getElementById("breakdown-bar-suspicious").style.width = `${susRate}%`;
    document.getElementById("breakdown-num-suspicious").textContent = suspicious;

    document.getElementById("breakdown-bar-clean").style.width = `${safeRate}%`;
    document.getElementById("breakdown-num-clean").textContent = harmless;

    // Circular gauge updates
    const fill = document.getElementById("gauge-fill");
    const scoreEl = document.getElementById("gauge-score");
    const totalEl = document.getElementById("gauge-total");

    const circumference = 314; // 2 * pi * 50
    let fillRatio = total > 0 ? detections / total : 0;
    if (detections > 0 && fillRatio < 0.05) fillRatio = 0.05;
    const fillOffset = circumference - fillRatio * circumference;

    totalEl.textContent = `/ ${total}`;
    
    // Set color variable
    let gaugeColor = "var(--green)";
    if (detections > 0) {
        gaugeColor = detections > 3 ? "var(--red)" : "var(--yellow)";
    }
    
    fill.style.stroke = gaugeColor;
    fill.style.strokeDashoffset = circumference;
    scoreEl.style.color = gaugeColor;
    scoreEl.textContent = "0";

    requestAnimationFrame(() => {
        setTimeout(() => { fill.style.strokeDashoffset = fillOffset; }, 80);
    });

    // Score counting
    let currentScore = 0;
    const scoreInterval = setInterval(() => {
        if (currentScore >= detections) {
            scoreEl.textContent = detections;
            clearInterval(scoreInterval);
        } else {
            currentScore++;
            scoreEl.textContent = currentScore;
        }
    }, Math.max(10, 800 / (detections || 1)));

    // Meta Block info
    const labelTitle = isFile ? (filename || "uploaded_file") : inputValue;
    document.getElementById("meta-url").textContent = labelTitle;
    document.getElementById("meta-domain").textContent = isFile ? (meta.name || filename) : (data.query || inputValue);
    document.getElementById("ms-status").textContent = isFile ? "Hashed & Scanned" : "Proxy Analyzed";
    document.getElementById("ms-date").textContent = "just now";
    document.getElementById("ms-content").textContent = isFile ? (meta.type || "binary") : (kind === "ip" ? "IP Node" : (kind === "domain" ? "Domain Registry" : "Web Address"));

    // Metadata Tags
    const tagsWrapper = document.getElementById("meta-tags");
    tagsWrapper.innerHTML = "";
    let tagsList = [];
    if (isFile) {
        tagsList = [meta.type || "file", ...(meta.tags || []).slice(0, 3)];
    } else if (kind === "ip") {
        tagsList = [meta.country, meta.as_owner].filter(Boolean);
    } else if (kind === "domain") {
        tagsList = (meta.tags || []).slice(0, 4);
    } else {
        tagsList = ["web-address", "html-payload"];
    }
    tagsList.forEach(t => {
        const chip = document.createElement("span");
        chip.className = "metadata-tag-chip";
        chip.textContent = t;
        tagsWrapper.appendChild(chip);
    });

    // Background Glow shift
    const bgGlow = document.getElementById("bg-glow");
    if (bgGlow) {
        if (detections === 0) bgGlow.style.background = "radial-gradient(circle, rgba(0, 255, 170, 0.08) 0%, transparent 70%)";
        else if (detections <= 3) bgGlow.style.background = "radial-gradient(circle, rgba(255, 200, 55, 0.08) 0%, transparent 70%)";
        else bgGlow.style.background = "radial-gradient(circle, rgba(240, 69, 96, 0.08) 0%, transparent 70%)";
    }

    // Sort: malicious first -> suspicious -> harmless -> undetected
    const order = { malicious: 0, suspicious: 1, harmless: 2, undetected: 3 };
    const sortedVendors = [...vendors].sort((a, b) => (order[a.status] ?? 3) - (order[b.status] ?? 3));

    // Render filter chips
    const filterBar = document.getElementById("vendor-filter-bar");
    filterBar.innerHTML = `
        <button class="vendor-chip active" data-filter="all">All (${vendors.length})</button>
        <button class="vendor-chip" data-filter="malicious">Malicious (${vendors.filter(v => v.status === "malicious").length})</button>
        <button class="vendor-chip" data-filter="suspicious">Suspicious (${vendors.filter(v => v.status === "suspicious").length})</button>
        <button class="vendor-chip" data-filter="harmless">Clean (${vendors.filter(v => v.status === "harmless").length})</button>
    `;

    // Render Grid
    function drawVendorGrid(filter) {
        const grid = document.getElementById("vendor-grid");
        grid.innerHTML = "";
        
        let filtered = sortedVendors;
        if (filter !== "all") {
            filtered = sortedVendors.filter(v => v.status === filter);
        }

        if (filtered.length === 0) {
            grid.innerHTML = `<div style="grid-column:1/-1; text-align:center; padding:2rem; color:var(--text-dark);">No vendors flagged this class.</div>`;
            return;
        }

        filtered.forEach(v => {
            const div = document.createElement("div");
            div.className = "vendor-result-row";
            
            let icon = '<i class="fa-regular fa-circle"></i>';
            let classColor = "undetected";
            let resLabel = "Undetected";

            if (v.status === "malicious") { icon = '<i class="fa-solid fa-circle-xmark"></i>'; classColor = "malicious"; resLabel = v.result || "Malicious"; }
            else if (v.status === "suspicious") { icon = '<i class="fa-solid fa-triangle-exclamation"></i>'; classColor = "suspicious"; resLabel = v.result || "Suspicious"; }
            else if (v.status === "harmless") { icon = '<i class="fa-solid fa-circle-check"></i>'; classColor = "clean"; resLabel = "Safe"; }

            div.innerHTML = `
                <span class="vendor-engine-name">${v.name}</span>
                <span class="vendor-verdict ${classColor}">${icon} ${resLabel}</span>
            `;
            grid.appendChild(div);
        });
    }

    drawVendorGrid("all");

    // Filter chip actions
    filterBar.querySelectorAll(".vendor-chip").forEach(btn => {
        btn.addEventListener("click", () => {
            filterBar.querySelectorAll(".vendor-chip").forEach(b => b.classList.remove("active"));
            btn.classList.add("active");
            drawVendorGrid(btn.getAttribute("data-filter"));
        });
    });

    // Technical details
    const detailsTable = document.getElementById("details-table");
    detailsTable.innerHTML = "";
    const details = buildDetailsRows(data, inputValue, isFile, filename, meta);
    
    details.forEach(item => {
        const row = document.createElement("div");
        row.className = "details-row";
        
        const keySpan = document.createElement("span");
        keySpan.className = "details-key";
        keySpan.textContent = item.key;
        
        const valSpan = document.createElement("span");
        valSpan.className = "details-val";
        valSpan.textContent = item.val;
        if (item.id) valSpan.id = item.id;
        
        row.appendChild(keySpan);
        row.appendChild(valSpan);
        detailsTable.appendChild(row);
    });

    if (!isFile && (kind === "domain" || kind === "url")) {
        fetchAndDisplayWhois(data.query || inputValue);
    }

    // Geolocations tab
    const locContent = document.getElementById("location-content");
    locContent.innerHTML = "";

    if (isFile) {
        locContent.innerHTML = `
            <div style="grid-column:1/-1; text-align:center; padding:4rem; color:var(--text-dark);">
                <i class="fa-solid fa-file-shield" style="font-size:2.5rem; margin-bottom:1rem; opacity:0.3;"></i>
                <p>Location data is only applicable to URLs, Domains, and IP addresses.</p>
            </div>
        `;
    } else if (data.geo && data.geo.status === "success") {
        const g = data.geo;
        locContent.innerHTML = `
            <div class="geo-cards-grid">
                <div class="geo-data-node">
                    <div class="geo-lbl">Origin Country</div>
                    <div class="geo-val">${g.country} (${g.countryCode})</div>
                </div>
                <div class="geo-data-node">
                    <div class="geo-lbl">City / Region</div>
                    <div class="geo-val">${g.city || 'Unknown'}, ${g.regionName || 'N/A'}</div>
                </div>
                <div class="geo-data-node">
                    <div class="geo-lbl">ISP Organization</div>
                    <div class="geo-val">${g.isp || g.org}</div>
                </div>
                <div class="geo-data-node">
                    <div class="geo-lbl">Host IP Node</div>
                    <div class="geo-val">${g.query}</div>
                </div>
            </div>
            <div class="map-container">
                <iframe src="https://www.openstreetmap.org/export/embed.html?bbox=${g.lon - 0.05}%2C${g.lat - 0.05}%2C${g.lon + 0.05}%2C${g.lat + 0.05}&layer=mapnik&marker=${g.lat}%2C${g.lon}"></iframe>
            </div>
        `;
    } else {
        locContent.innerHTML = `
            <div style="grid-column:1/-1; text-align:center; padding:4rem; color:var(--text-dark);">
                <i class="fa-solid fa-earth-americas" style="font-size:2.5rem; margin-bottom:1rem; opacity:0.3;"></i>
                <p>Could not fetch server geolocation metrics for this target.</p>
            </div>
        `;
    }

    // Community votes
    const commVotes = document.getElementById("community-votes");
    commVotes.innerHTML = `
        <div class="details-list">
            <div class="details-row">
                <span class="details-key">Total Checked Engines</span>
                <span class="details-val">${total}</span>
            </div>
            <div class="details-row">
                <span class="details-key">Malicious Flags</span>
                <span class="details-val" style="color:var(--red); font-weight:600;">${malicious}</span>
            </div>
            <div class="details-row">
                <span class="details-key">Suspicious Flags</span>
                <span class="details-val" style="color:var(--yellow); font-weight:600;">${suspicious}</span>
            </div>
            <div class="details-row">
                <span class="details-key">Safe Engine Verdicts</span>
                <span class="details-val" style="color:var(--green); font-weight:600;">${harmless}</span>
            </div>
        </div>
    `;

    // Reset voice panels
    stopVoice();
    document.getElementById("voice-panel").style.display = "none";
    document.getElementById("voice-transcript").textContent = "";

    _voiceData = {
        subject: isFile ? (filename || "uploaded_file") : inputValue,
        kind: isFile ? "file" : (data.kind || "url"),
        malicious,
        suspicious,
        harmless,
        undetected,
        flagged_engines: vendors
            .filter(v => v.status === "malicious" || v.status === "suspicious")
            .map(v => ({ name: v.name, result: v.result || v.status, status: v.status }))
    };
}

function viewPastScan(subject, detections, total, kind, date) {
    // Generate mock results object based on local records
    const mockData = {
        malicious: detections > 3 ? detections : 0,
        suspicious: detections <= 3 ? detections : 0,
        harmless: total - detections,
        undetected: 0,
        total: total,
        kind: kind,
        query: subject,
        vendors: [
            { name: "Forcepoint", status: detections > 0 ? "malicious" : "harmless", result: detections > 0 ? "Malware Payload" : "" },
            { name: "Fortinet", status: detections > 3 ? "malicious" : "harmless", result: detections > 3 ? "Phishing Trigger" : "" },
            { name: "Google Safe Browsing", status: detections > 0 ? "suspicious" : "harmless", result: detections > 0 ? "Suspicious link" : "" }
        ]
    };
    showResults(mockData, subject, kind === "file", subject);
}

function buildDetailsRows(data, input, isFile, filename, meta) {
    if (isFile) {
        return [
            { key: "Uploaded Filename", val: meta.name || filename || "uploaded_file" },
            { key: "Binary Type", val: meta.type || "Unknown binary file" },
            { key: "File Size Metrics", val: meta.size ? formatBytes(meta.size) : "N/A" },
            { key: "SHA-256 Signature", val: meta.sha256 || "N/A" },
            { key: "MD5 Signature", val: meta.md5 || "N/A" },
            { key: "Magic File Header", val: meta.magic || "N/A" },
            { key: "Compilation Date", val: new Date().toLocaleString() }
        ];
    }
    const root = getRootDomain(data.query || input);
    if (data.kind === "ip") {
        return [
            { key: "Target IP Node", val: data.query || input },
            { key: "Origin Country", val: meta.country || "N/A" },
            { key: "Network ASN", val: meta.asn || "N/A" },
            { key: "Registered AS Owner", val: meta.as_owner || "N/A" },
            { key: "Audit Timeline", val: new Date().toLocaleString() }
        ];
    }
    return [
        ...(data.kind === "url" ? [{ key: "Submitted Link", val: input }] : []),
        { key: "Root Domain", val: root, id: "detail-domain-name" },
        { key: "Registry Registrar", val: "Searching WHOIS registry...", id: "detail-registrar" },
        { key: "Creation Date", val: "Searching registry...", id: "detail-creation" },
        { key: "Domain Age", val: "Computing...", id: "detail-age" },
        { key: "Domain Status", val: "Checking...", id: "detail-status" }
    ];
}

async function fetchAndDisplayWhois(urlOrDomain) {
    try {
        const res = await fetch(window.location.origin + "/api/whois", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: urlOrDomain })
        });
        const w = await res.json();
        
        const updateNode = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        };

        updateNode("detail-domain-name", w.domain || getRootDomain(urlOrDomain));
        updateNode("detail-registrar", w.registrar || "Unknown");
        updateNode("detail-creation", w.creation_label || "Unknown");
        updateNode("detail-age", w.domain_age || "Unknown");
        updateNode("detail-status", w.status || "Unknown");
    } catch (err) {
        ["detail-registrar", "detail-creation", "detail-age", "detail-status"].forEach(id => {
            updateNode(id, "Registry lookup offline");
        });
    }
}

// ─── 9. Curated Collections / Threat Packs ───────────────────────────────────

function initCollectionLogic() {
    const modal = document.getElementById("modal-collection");
    const container = document.getElementById("col-items-container");
    const openBtn = document.getElementById("btn-open-col-modal");
    const emptyOpenBtn = document.getElementById("btn-col-empty-create");
    
    const triggerOpen = () => {
        if (modal) {
            modal.style.display = "flex";
            requestAnimationFrame(() => modal.classList.add("active"));
        }
    };

    if (openBtn) openBtn.addEventListener("click", triggerOpen);
    if (emptyOpenBtn) emptyOpenBtn.addEventListener("click", triggerOpen);

    const closeBtn = document.getElementById("btn-close-col-modal");
    const cancelBtn = document.getElementById("btn-cancel-collection");
    
    const triggerClose = () => {
        if (modal) {
            modal.classList.remove("active");
            setTimeout(() => modal.style.display = "none", 300);
        }
    };

    if (closeBtn) closeBtn.addEventListener("click", triggerClose);
    if (cancelBtn) cancelBtn.addEventListener("click", triggerClose);

    let selectedVis = "private";
    const visPrivate = document.getElementById("btn-vis-private");
    const visPublic = document.getElementById("btn-vis-public");

    if (visPrivate && visPublic) {
        visPrivate.addEventListener("click", () => {
            visPrivate.classList.add("active");
            visPublic.classList.remove("active");
            selectedVis = "private";
        });
        visPublic.addEventListener("click", () => {
            visPublic.classList.add("active");
            visPrivate.classList.remove("active");
            selectedVis = "public";
        });
    }

    // Add indicators row
    const addRowBtn = document.getElementById("btn-add-col-item");
    if (addRowBtn && container) {
        addRowBtn.addEventListener("click", () => {
            const row = document.createElement("div");
            row.className = "col-item-row";
            row.style.cssText = "display:grid; grid-template-columns:120px 1fr 34px; gap:0.5rem; align-items:center;";
            row.innerHTML = `
                <select class="col-item-type" style="background:rgba(7,8,14,0.6); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.85rem;">
                    <option value="hash">File Hash</option>
                    <option value="file">File (Auto Hash)</option>
                    <option value="url">URL Link</option>
                    <option value="domain">Domain Name</option>
                    <option value="ip">IP Address</option>
                </select>
                <input type="text" class="col-item-value" placeholder="Enter target..." style="background:rgba(7,8,14,0.6); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.85rem;">
                <button class="btn-remove-row" style="color:var(--red); font-size:1.1rem; opacity:0.7; cursor:pointer;"><i class="fa-solid fa-trash-can"></i></button>
            `;
            container.appendChild(row);
            bindCollectionRowActions(row);
        });
    }

    const firstRow = container?.querySelector(".col-item-row");
    if (firstRow) bindCollectionRowActions(firstRow);

    // Save logic
    const saveBtn = document.getElementById("btn-save-collection");
    if (saveBtn) {
        saveBtn.addEventListener("click", async () => {
            const title = document.getElementById("col-title").value.trim();
            const desc = document.getElementById("col-description").value.trim();
            const rows = document.querySelectorAll(".col-item-row");

            if (!title) { showError("Please assign a collection name."); return; }

            const items = [];
            rows.forEach(r => {
                const type = r.querySelector(".col-item-type").value;
                const val = r.querySelector(".col-item-value").value.trim();
                if (val) items.push({ type, val });
            });

            if (items.length === 0) { showError("Compile at least one registry item."); return; }

            const newPack = {
                id: Date.now(),
                uid: currentUser ? currentUser.uid : "guest",
                title,
                desc,
                visibility: selectedVis,
                items,
                date: new Date().toISOString()
            };

            try {
                const apiRes = await fetch(`${API_BASE}/collections`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(newPack)
                });
                if (!apiRes.ok) throw new Error("Sync failure");
            } catch (err) {
                // Save locally if offline
                const localPacks = JSON.parse(localStorage.getItem("tg_collections") || "[]");
                localPacks.unshift(newPack);
                localStorage.setItem("tg_collections", JSON.stringify(localPacks));
            }

            // Reset form
            document.getElementById("col-title").value = "";
            document.getElementById("col-description").value = "";
            if (container) {
                container.innerHTML = `
                    <div class="col-item-row" style="display:grid; grid-template-columns:120px 1fr 34px; gap:0.5rem; align-items:center;">
                        <select class="col-item-type" style="background:rgba(7,8,14,0.6); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.85rem;">
                            <option value="hash">File Hash</option>
                            <option value="file">File (Auto Hash)</option>
                            <option value="url">URL Link</option>
                            <option value="domain">Domain Name</option>
                            <option value="ip">IP Address</option>
                        </select>
                        <input type="text" class="col-item-value" placeholder="Enter target..." style="background:rgba(7,8,14,0.6); border:1px solid var(--glass-border); color:white; border-radius:8px; padding:0.6rem; outline:none; font-size:0.85rem;">
                        <button class="btn-remove-row" style="color:var(--red); font-size:1.1rem; opacity:0.7; cursor:pointer;"><i class="fa-solid fa-trash-can"></i></button>
                    </div>
                `;
                const initRow = container.querySelector(".col-item-row");
                if (initRow) bindCollectionRowActions(initRow);
            }

            triggerClose();
            renderCollections();
            showSuccess(`Curated Pack "${title}" recorded!`);
        });
    }
}

function bindCollectionRowActions(row) {
    const typeSelect = row.querySelector(".col-item-type");
    const valInput = row.querySelector(".col-item-value");
    const removeBtn = row.querySelector(".btn-remove-row");

    typeSelect.addEventListener("change", () => {
        if (typeSelect.value === "file") {
            valInput.placeholder = "Select local file to hash...";
            valInput.readOnly = true;
            valInput.style.cursor = "pointer";
            valInput.style.borderColor = "var(--purple)";
        } else {
            valInput.placeholder = "Enter target...";
            valInput.readOnly = false;
            valInput.style.cursor = "text";
            valInput.style.borderColor = "";
        }
    });

    valInput.addEventListener("click", () => {
        if (typeSelect.value === "file") {
            const picker = document.createElement("input");
            picker.type = "file";
            picker.onchange = async (e) => {
                const file = e.target.files[0];
                if (!file) return;
                valInput.value = "Hasing payload...";
                try {
                    const hash = await computeFileHash(file);
                    valInput.value = hash;
                    typeSelect.value = "hash";
                    valInput.readOnly = false;
                    valInput.style.cursor = "text";
                    valInput.style.borderColor = "";
                } catch (err) {
                    showError("Hash conversion failed.");
                    valInput.value = "";
                }
            };
            picker.click();
        }
    });

    removeBtn.addEventListener("click", () => {
        const container = document.getElementById("col-items-container");
        if (container && container.children.length > 1) {
            row.remove();
        } else {
            showError("A collection requires at least one target row.");
        }
    });
}

async function renderCollections(searchQuery = "") {
    const grid = document.getElementById("collection-grid");
    const empty = document.getElementById("collection-empty");
    if (!grid || !empty) return;

    let localPacks = JSON.parse(localStorage.getItem("tg_collections") || "[]");
    let cloudPacks = [];

    try {
        const uidParam = currentUser ? `?uid=${currentUser.uid}` : "";
        const res = await fetch(`${API_BASE}/collections${uidParam}`);
        if (res.ok) cloudPacks = await res.json();
    } catch (e) {
        console.warn("Cloud connection offline. Showing local cache.");
    }

    const mergedPacksMap = new Map();
    cloudPacks.forEach(p => mergedPacksMap.set(p.id, p));
    localPacks.forEach(p => {
        if (p.visibility === "private" && currentUser && p.uid !== currentUser.uid) return;
        if (p.visibility === "private" && !currentUser && p.uid !== "guest") return;
        mergedPacksMap.set(p.id, p);
    });

    let collections = Array.from(mergedPacksMap.values());

    if (searchQuery) {
        const q = searchQuery.toLowerCase();
        collections = collections.filter(c => {
            return (c.title || "").toLowerCase().includes(q) || 
                   (c.desc || "").toLowerCase().includes(q) || 
                   (c.items && c.items.some(item => (item.val || "").toLowerCase().includes(q)));
        });
    }

    collections.sort((a, b) => b.id - a.id);
    currentLoadedCollections = collections;

    if (collections.length === 0) {
        grid.style.display = "none";
        empty.style.display = "flex";
        return;
    }

    grid.style.display = "grid";
    empty.style.display = "none";
    grid.innerHTML = "";

    collections.forEach(col => {
        const card = document.createElement("div");
        card.className = "pack-card glass-card";
        const isPublic = col.visibility === "public";
        
        const isMine = (currentUser && col.uid === currentUser.uid) || (!currentUser && col.uid === 'guest');
        const ownerTag = isMine ? `<span class="pack-owner-tag">Owner</span>` : "";

        card.innerHTML = `
            <div>
                <div class="pack-top-header">
                    <div class="pack-type-icon"><i class="fa-solid ${isPublic ? 'fa-globe' : 'fa-lock'}"></i></div>
                    <span class="pack-visibility-badge ${col.visibility}">${isPublic ? 'Public Lab' : 'Private Pack'}</span>
                </div>
                <h3 class="pack-title">${col.title} ${ownerTag}</h3>
                <p class="pack-description">${col.desc || "No description provided for this collection."}</p>
            </div>
            <div>
                <div class="pack-meta-row">
                    <span><i class="fa-solid fa-layer-group"></i> ${col.items.length} indicators</span>
                    <span><i class="fa-regular fa-calendar"></i> ${new Date(col.date).toLocaleDateString()}</span>
                </div>
                <div class="pack-actions">
                    <button class="btn-primary" style="flex:1; justify-content:center;" onclick="viewCollection(${col.id})"><i class="fa-solid fa-eye"></i> View</button>
                    ${isMine ? `<button class="btn-secondary" style="color:var(--red); border-color:rgba(240,69,96,0.15);" onclick="deleteCollection(${col.id})"><i class="fa-solid fa-trash-can"></i></button>` : ""}
                </div>
            </div>
        `;
        grid.appendChild(card);
    });
}

window.deleteCollection = async (id) => {
    if (!confirm("Are you sure you want to delete this intelligence collection?")) return;

    try {
        const uid = currentUser ? currentUser.uid : 'guest';
        const res = await fetch(`${API_BASE}/collections/${id}?uid=${uid}`, { method: "DELETE" });
        if (!res.ok) {
            showError("Failed to delete pack from cloud registry.");
            return;
        }
    } catch (e) {
        console.warn("Connection offline. Performing local removal.");
    }

    let localPacks = JSON.parse(localStorage.getItem("tg_collections") || "[]");
    localPacks = localPacks.filter(c => String(c.id) !== String(id));
    localStorage.setItem("tg_collections", JSON.stringify(localPacks));

    showSuccess("Collection removed.");
    renderCollections();
};

window.viewCollection = (id) => {
    const modal = document.getElementById("modal-view-collection");
    const col = currentLoadedCollections.find(c => String(c.id) === String(id));

    if (!col || !modal) return;

    document.getElementById("view-col-title").textContent = col.title;
    document.getElementById("view-col-desc").textContent = col.desc || "No description provided.";
    
    const itemsContainer = document.getElementById("view-col-items");
    itemsContainer.innerHTML = "";

    const typeIcons = { hash: "fa-hashtag", file: "fa-file-shield", url: "fa-link", domain: "fa-globe", ip: "fa-network-wired" };

    col.items.forEach(item => {
        const row = document.createElement("div");
        row.style.cssText = "display:flex; align-items:center; gap:1rem; background:rgba(255,255,255,0.02); border:1px solid var(--glass-border); padding:0.8rem 1rem; border-radius:10px;";
        
        row.innerHTML = `
            <div style="width:36px; height:36px; border-radius:6px; background:rgba(122,104,255,0.08); display:flex; align-items:center; justify-content:center; color:var(--purple);">
                <i class="fa-solid ${typeIcons[item.type] || 'fa-circle-question'}"></i>
            </div>
            <div style="flex:1; min-width:0; text-align:left;">
                <div style="font-size:0.7rem; color:var(--text-muted); text-transform:uppercase; font-weight:700;">${item.type}</div>
                <div style="font-size:0.9rem; color:#ffffff; font-family:var(--font-mono); word-break:break-all;">${item.val}</div>
            </div>
            <button class="copy-val-btn" data-val="${item.val}" style="background:rgba(255,255,255,0.03); border:1px solid var(--glass-border); padding:0.5rem; border-radius:6px; cursor:pointer; color:var(--text-muted);">
                <i class="fa-solid fa-copy"></i>
            </button>
        `;
        
        row.querySelector(".copy-val-btn").addEventListener("click", function() {
            navigator.clipboard.writeText(this.dataset.val);
            const icon = this.querySelector("i");
            icon.className = "fa-solid fa-check";
            icon.style.color = "var(--green)";
            setTimeout(() => {
                icon.className = "fa-solid fa-copy";
                icon.style.color = "";
            }, 1000);
            showSuccess("Indicator value copied!");
        });

        itemsContainer.appendChild(row);
    });

    const shareBtn = document.getElementById("btn-share-collection");
    if (shareBtn) {
        shareBtn.onclick = () => {
            const registryText = col.items.map(it => `[${it.type.toUpperCase()}] ${it.val}`).join("\n");
            navigator.clipboard.writeText(`TraceX Intelligence Pack: ${col.title}\n\n${registryText}`);
            showSuccess("Intelligence pack copied to clipboard!");
        };
    }

    modal.style.display = "flex";
    requestAnimationFrame(() => modal.classList.add("active"));

    const closeHandler = () => {
        modal.classList.remove("active");
        setTimeout(() => modal.style.display = "none", 300);
    };
    document.getElementById("btn-close-view-col-modal").onclick = closeHandler;
};

// ─── 10. AI Voice Synthesizer ────────────────────────────────────────────────

function setVoiceBtn(state) {
    const btn = document.getElementById("btn-voice");
    if (!btn) return;
    if (state === "loading") {
        btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Generating...';
        btn.disabled  = true;
    } else if (state === "speaking") {
        btn.innerHTML = '<i class="fa-solid fa-stop"></i> Stop Audio';
        btn.disabled  = false;
    } else {
        btn.innerHTML = '<i class="fa-solid fa-volume-high"></i> AI Voice';
        btn.disabled  = false;
    }
}

function stopVoice() {
    window.speechSynthesis.cancel();
    _voiceSpeaking = false;
    setVoiceBtn("idle");
    document.getElementById("voice-wave")?.classList.remove("active");
}

function speakText(text) {
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(text);
    utter.rate  = 0.96;
    utter.pitch = 1.05;

    const voices = window.speechSynthesis.getVoices();
    const preferred = voices.find(v => /en[-_]?(GB|US|AU)/i.test(v.lang) && !v.name.includes("Google"))
                   || voices.find(v => /en/i.test(v.lang))
                   || voices[0];
    if (preferred) utter.voice = preferred;

    utter.onstart = () => {
        _voiceSpeaking = true;
        setVoiceBtn("speaking");
        document.getElementById("voice-wave")?.classList.add("active");
    };
    
    utter.onend = utter.onerror = () => {
        _voiceSpeaking = false;
        setVoiceBtn("idle");
        document.getElementById("voice-wave")?.classList.remove("active");
    };

    _voiceUtter = utter;
    setTimeout(() => window.speechSynthesis.speak(utter), 150);
}

async function triggerVoice() {
    if (_voiceSpeaking) { stopVoice(); return; }
    if (!_voiceData) return;

    setVoiceBtn("loading");
    const panel = document.getElementById("voice-panel");
    const transcript = document.getElementById("voice-transcript");
    
    panel.style.display = "block";
    transcript.textContent = "AI Analyst is formulating risk summary narration...";

    let text = null;
    try {
        const res = await fetch(`${API_BASE}/voice-analysis`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(_voiceData)
        });
        if (res.ok) {
            const resData = await res.json();
            if (resData.speech && !resData.error) text = resData.speech;
        }
    } catch (e) {
        console.warn("Could not query voice-analysis endpoint. Falling back to rules.");
    }

    if (!text) {
        // Local narration compilation
        const det = _voiceData.malicious + _voiceData.suspicious;
        const tot = _voiceData.total || 72;
        const subject = _voiceData.subject;
        const kind = _voiceData.kind;

        if (det === 0) {
            text = `TraceX threat scanning concluded. All ${tot} checked security engines flagged the target "${subject}" as clean. Safe to proceed.`;
        } else if (det <= 3) {
            text = `Warning! TraceX scanned ${subject}. ${det} out of ${tot} antivirus engines flagged this ${kind} as suspicious. Proceed with caution.`;
        } else {
            text = `High risk warning! ${det} out of ${tot} security engines identified active threat payloads on "${subject}". Do not download or visit.`;
        }
    }

    transcript.textContent = text;
    speakText(text);
}

// ─── 11. Helper Utilities ────────────────────────────────────────────────────

function detectInputType(query) {
    const ipPattern   = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    const hashPattern = /^[0-9a-fA-F]{32,64}$/;
    const urlPattern  = /^https?:\/\//i;

    if (urlPattern.test(query)) return "url";
    if (ipPattern.test(query)) return "ip";
    if (hashPattern.test(query)) return "hash";
    return "domain";
}

function getRootDomain(url) {
    try {
        const full = url.startsWith("http") ? url : `https://${url}`;
        const host = new URL(full).hostname;
        const parts = host.split(".");
        return parts.length >= 2 ? parts.slice(-2).join(".") : host;
    } catch(e) {
        const host = url.replace(/https?:\/\//i, "").split("/")[0];
        const parts = host.split(".");
        return parts.length >= 2 ? parts.slice(-2).join(".") : host;
    }
}

function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes/1024).toFixed(1)} KB`;
    return `${(bytes/(1024*1024)).toFixed(2)} MB`;
}

async function computeFileHash(file) {
    const buffer = await file.arrayBuffer();
    const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

function showSuccess(msg) {
    const toast = document.createElement("div");
    toast.className = "toast success";
    toast.innerHTML = `<i class="fa-solid fa-circle-check"></i> <span>${msg}</span>`;
    document.body.appendChild(toast);
    setTimeout(() => toast.classList.add("show"), 10);
    setTimeout(() => {
        toast.classList.remove("show");
        setTimeout(() => toast.remove(), 400);
    }, 3000);
}

function showError(msg) {
    const toast = document.createElement("div");
    toast.className = "toast error";
    toast.innerHTML = `<i class="fa-solid fa-circle-exclamation"></i> <span>${msg}</span>`;
    document.body.appendChild(toast);
    setTimeout(() => toast.classList.add("show"), 10);
    setTimeout(() => {
        toast.classList.remove("show");
        setTimeout(() => toast.remove(), 400);
    }, 4000);
}

// ─── 12. Main Initializations & Event Listeners ──────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
    // Start live monitor simulation in hero console
    startHeroConsoleSimulation();

    // Scroll listener for Navbar
    const navbar = document.querySelector(".navbar");
    window.addEventListener("scroll", () => {
        if (window.scrollY > 40) navbar.classList.add("scrolled");
        else navbar.classList.remove("scrolled");
    });

    // Home scanner tabs switcher
    document.querySelectorAll(".tab-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".tab-btn").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
        });
    });

    // Result tabs switcher
    document.querySelectorAll(".result-tab-trigger").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".result-tab-trigger").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".res-pane").forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById(`rtab-${btn.dataset.rtab}`).classList.add("active");
        });
    });

    // ── Navigation routing wiring ──
    document.getElementById("nav-home")?.addEventListener("click", e => { e.preventDefault(); goHome(); });
    document.getElementById("logo-home")?.addEventListener("click", goHome);
    
    document.getElementById("nav-dashboard")?.addEventListener("click", e => { e.preventDefault(); showDashboardPage(); });
    document.getElementById("btn-dashboard-newscan")?.addEventListener("click", goHome);

    document.getElementById("nav-reports")?.addEventListener("click", e => { e.preventDefault(); showReportsPage(); });
    document.getElementById("nav-history")?.addEventListener("click", e => { e.preventDefault(); showHistoryPage(); });
    document.getElementById("nav-collection")?.addEventListener("click", e => { e.preventDefault(); showCollectionPage(); });
    document.getElementById("nav-about")?.addEventListener("click", e => { e.preventDefault(); showAboutPage(); });

    // ── Scanning actions ──
    
    // URL Scan
    async function executeURLScan() {
        const url = document.getElementById("url-input").value.trim();
        if (!url) { document.getElementById("url-input").focus(); return; }
        
        lastScanInput  = url;
        lastScanIsFile = false;

        const isBareDomain = /^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}$/.test(url);

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);

        try {
            let data;
            if (isBareDomain) {
                const res = await fetch(`${API_BASE}/search`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ query: url })
                });
                if (!res.ok) throw new Error("Registry search failed");
                data = await res.json();
            } else {
                data = await scanURL(url);
            }

            knownTotal = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Inspect telemetry compiled!";
            
            setTimeout(() => {
                hideOverlay();
                showResults(data, url, false, null);
                document.getElementById("url-input").value = "";
            }, 600);

        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Scan failed: ${err.message}`);
        }
    }

    document.getElementById("btn-scan-url")?.addEventListener("click", executeURLScan);
    document.getElementById("url-input")?.addEventListener("keydown", e => { if (e.key === "Enter") executeURLScan(); });

    // File Drop Zone
    const fileInput       = document.getElementById("file-input");
    const dropZone        = document.getElementById("drop-zone");
    const fileNameDisplay = document.getElementById("file-name-display");
    const scanFileBtn     = document.getElementById("btn-scan-file");

    document.getElementById("btn-choose-file")?.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
    });

    function handleFileSelection(file) {
        if (file.size > 150 * 1024 * 1024) {
            showError("Payload size exceeds maximum allowed (150 MB).");
            fileInput.value = "";
            return;
        }
        selectedFile = file;
        fileNameDisplay.textContent = `📄 ${file.name} (${formatBytes(file.size)})`;
        if (scanFileBtn) scanFileBtn.style.display = "flex";
        fileInput.value = ""; 
    }

    dropZone?.addEventListener("click", () => fileInput.click());
    fileInput?.addEventListener("change", e => { if (e.target.files[0]) handleFileSelection(e.target.files[0]); });

    dropZone?.addEventListener("dragover", e => { e.preventDefault(); dropZone.classList.add("drag-over"); });
    dropZone?.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
    dropZone?.addEventListener("drop", e => {
        e.preventDefault();
        dropZone.classList.remove("drag-over");
        if (e.dataTransfer.files[0]) handleFileSelection(e.dataTransfer.files[0]);
    });

    async function executeFileScan() {
        if (!selectedFile) return;
        lastScanInput  = selectedFile.name;
        lastScanIsFile = true;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);

        try {
            tickOverlay(10, 0, knownTotal);
            document.getElementById("scan-status-text").textContent = "Calculating file hash signature...";
            
            const fileHash = await computeFileHash(selectedFile);
            
            document.getElementById("scan-status-text").textContent = "Checking telemetry signature cache...";
            const cacheRes = await fetch(`${API_BASE}/search`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ query: fileHash, uid: currentUser ? currentUser.uid : null })
            });

            if (cacheRes.ok) {
                const data = await cacheRes.json();
                knownTotal = data.total || 72;
                prog.clear();
                tickOverlay(100, knownTotal, knownTotal);
                document.getElementById("scan-status-text").textContent = "Cache match found. Loading...";
                setTimeout(() => {
                    hideOverlay();
                    showResults(data, selectedFile.name, true, selectedFile.name);
                }, 600);
                return;
            }

            document.getElementById("scan-status-text").textContent = "Unknown file. Dispatching payload secure upload...";
            const data = await scanFile(selectedFile);

            knownTotal = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Inspection complete!";
            setTimeout(() => {
                hideOverlay();
                showResults(data, selectedFile.name, true, selectedFile.name);
            }, 600);

        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Payload scan failed: ${err.message}`);
        }
    }

    scanFileBtn?.addEventListener("click", executeFileScan);

    // Search Box Scan
    async function executeSearchScan() {
        const query = document.getElementById("search-input").value.trim();
        if (!query) { document.getElementById("search-input").focus(); return; }

        lastScanInput  = query;
        lastScanIsFile = false;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);

        try {
            const data = await scanSearch(query);
            knownTotal = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Database search completed!";
            setTimeout(() => {
                hideOverlay();
                showResults(data, query, false, null);
                document.getElementById("search-input").value = "";
            }, 600);
        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Query search failed: ${err.message}`);
        }
    }

    document.getElementById("btn-scan-search")?.addEventListener("click", executeSearchScan);
    document.getElementById("search-input")?.addEventListener("keydown", e => { if (e.key === "Enter") executeSearchScan(); });

    // Reanalyze button
    document.getElementById("btn-reanalyze")?.addEventListener("click", async () => {
        if (!lastScanInput) return;
        if (lastScanIsFile) {
            await executeFileScan();
        } else if (lastScanInput.startsWith("http")) {
            document.getElementById("url-input").value = lastScanInput;
            await executeURLScan();
        } else {
            document.getElementById("search-input").value = lastScanInput;
            await executeSearchScan();
        }
    });

    document.getElementById("btn-newsearch")?.addEventListener("click", goHome);

    // ── Authentication Modals Actions ──
    const authClose = document.getElementById("auth-close");
    const navSignIn = document.getElementById("btn-signin-nav");
    const navSignUp = document.getElementById("btn-signup-nav");
    const authForm  = document.getElementById("auth-form");
    const submitBtn = document.getElementById("auth-submit-btn");

    if (navSignIn) navSignIn.addEventListener("click", () => openAuth(false));
    if (navSignUp) navSignUp.addEventListener("click", () => openAuth(true));
    if (authClose) authClose.addEventListener("click", closeAuth);

    const authModal = document.getElementById("auth-modal");
    if (authModal) {
        authModal.addEventListener("mousedown", e => { if (e.target === authModal) closeAuth(); });
    }

    document.querySelector(".auth-footer")?.addEventListener("click", (e) => {
        if (e.target.id === "auth-toggle-btn") {
            isSignUp = !isSignUp;
            showMainAuthView();
            updateAuthUI();
        }
        if (e.target.id === "forgot-back-btn") {
            showMainAuthView();
        }
    });

    document.getElementById("forgot-password-link")?.addEventListener("click", showForgotView);

    // Send reset password
    document.getElementById("forgot-submit-btn")?.addEventListener("click", async () => {
        const email = document.getElementById("forgot-email").value.trim().toLowerCase();
        const statusEl = document.getElementById("forgot-status");
        if (!email) {
            statusEl.textContent = "Please provide an email address.";
            statusEl.className = "forgot-status error";
            return;
        }

        try {
            await auth.sendPasswordResetEmail(email);
            statusEl.textContent = "Recovery link dispatched. Check your inbox.";
            statusEl.className = "forgot-status success";
        } catch (err) {
            statusEl.textContent = err.message || "Recovery attempt failed.";
            statusEl.className = "forgot-status error";
        }
    });

    // Form submit email/password login
    if (authForm) {
        authForm.addEventListener("submit", async e => {
            e.preventDefault();

            const email = document.getElementById("auth-email").value.trim().toLowerCase();
            const pass  = document.getElementById("auth-password").value;
            const name  = document.getElementById("auth-name").value.trim();

            submitBtn.disabled = true;
            submitBtn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Processing...`;

            try {
                if (isSignUp) {
                    const cred = await auth.createUserWithEmailAndPassword(email, pass);
                    if (name) await cred.user.updateProfile({ displayName: name });
                    showSuccess("Account created successfully!");
                } else {
                    await auth.signInWithEmailAndPassword(email, pass);
                    showSuccess("Signed in successfully!");
                }
                setTimeout(() => {
                    closeAuth();
                    submitBtn.disabled = false;
                    submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
                }, 1000);
            } catch (err) {
                submitBtn.disabled = false;
                submitBtn.textContent = isSignUp ? "Sign Up" : "Sign In";
                showError(err.message || "Authentication failed.");
            }
        });
    }

    // Google login
    document.getElementById("auth-google-btn")?.addEventListener("click", async () => {
        try {
            await auth.signInWithPopup(googleProvider);
            showSuccess("Connected with Google!");
            closeAuth();
        } catch (err) {
            showError(err.message || "Google Authentication aborted.");
        }
    });

    // GitHub login
    document.getElementById("auth-github-btn")?.addEventListener("click", async () => {
        try {
            await auth.signInWithPopup(githubProvider);
            showSuccess("Connected with GitHub!");
            closeAuth();
        } catch (err) {
            showError(err.message || "GitHub Authentication aborted.");
        }
    });

    // Reports page submission
    const reportsForm = document.getElementById("reports-form");
    if (reportsForm) {
        reportsForm.addEventListener("submit", async e => {
            e.preventDefault();
            const name = document.getElementById("report-name").value.trim();
            const email = document.getElementById("report-email").value.trim();
            const message = document.getElementById("report-content").value.trim();

            const btn = reportsForm.querySelector("button[type='submit']");
            const originalText = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Submitting...`;

            try {
                const res = await fetch("https://formsubmit.co/ajax/tracexsupport@gmail.com", {
                    method: "POST",
                    headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
                    body: JSON.stringify({ name, email, message, _subject: "TraceX Threat Report Submission" })
                });
                const responseData = await res.json();
                if (res.ok && responseData.success === "true") {
                    showSuccess("Threat report recorded successfully.");
                    reportsForm.reset();
                    goHome();
                } else {
                    throw new Error("Formsubmit validation rejected.");
                }
            } catch (err) {
                showError(`Failed filing threat: ${err.message}`);
            } finally {
                btn.disabled = false;
                btn.innerHTML = originalText;
            }
        });
    }

    // Clear History actions
    document.getElementById("btn-clear-history")?.addEventListener("click", () => {
        if (confirm("Are you sure you want to purge all records in your local audit logs?")) {
            localStorage.removeItem("tg_scan_history");
            showSuccess("Audit logs deleted.");
            renderHistory();
        }
    });

    // History Filters
    document.querySelectorAll("[data-hfilter]").forEach(btn => {
        btn.addEventListener("click", (e) => {
            const hFilter = e.target.closest("[data-hfilter]");
            document.querySelectorAll("[data-hfilter]").forEach(b => b.classList.remove("active"));
            hFilter.classList.add("active");
            renderHistory(hFilter.dataset.hfilter);
        });
    });

    // Collections Search
    document.getElementById("collection-search-input")?.addEventListener("input", (e) => {
        renderCollections(e.target.value.trim());
    });

    // Voice button actions
    document.getElementById("btn-voice")?.addEventListener("click", triggerVoice);

    // Initial Collections Logic binder
    initCollectionLogic();

    // Toggle advanced vendor view grid height
    const toggleVendorsBtn = document.getElementById("btn-toggle-vendors");
    if (toggleVendorsBtn) {
        toggleVendorsBtn.addEventListener("click", () => {
            const grid = document.getElementById("vendor-grid");
            if (grid) {
                const isCollapsed = grid.classList.toggle("collapsed");
                toggleVendorsBtn.innerHTML = isCollapsed 
                    ? 'View all results <i class="fa-solid fa-chevron-down"></i>' 
                    : 'Show less results <i class="fa-solid fa-chevron-up"></i>';
            }
        });
    }

    // Shortcut actions binder
    document.getElementById("shortcut-scan-url")?.addEventListener("click", () => {
        goHome();
        document.getElementById("tab-url-btn")?.click();
    });
    
    document.getElementById("shortcut-upload-file")?.addEventListener("click", () => {
        goHome();
        document.getElementById("tab-file-btn")?.click();
    });
    
    document.getElementById("shortcut-create-pack")?.addEventListener("click", () => {
        showCollectionPage();
        document.getElementById("btn-open-col-modal")?.click();
    });
    
    document.getElementById("shortcut-view-packs")?.addEventListener("click", () => {
        showCollectionPage();
    });

    // Export report simulation
    document.getElementById("btn-dashboard-export")?.addEventListener("click", () => {
        const history = JSON.parse(localStorage.getItem("tg_scan_history") || "[]");
        const logs = history.map(h => `${h.date} | [${h.kind.toUpperCase()}] ${h.subject} | Result: ${h.detections}/${h.total}`).join("\n");
        const blob = new Blob([`TraceX Security Audit logs\nGenerated: ${new Date().toLocaleString()}\n\n${logs}`], { type: "text/plain" });
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `tracex_audit_logs_${Date.now()}.txt`;
        a.click();
        showSuccess("Telemetry report downloaded!");
    });
});

async function renderHistory(filter = "all") {
    const grid = document.getElementById("history-grid");
    const empty = document.getElementById("history-empty");
    if (!grid || !empty) return;

    let history = JSON.parse(localStorage.getItem("tg_scan_history") || "[]");

    history = history.filter(item => {
        if (currentUser) return item.uid === currentUser.uid;
        return item.uid === "guest";
    });

    // Update stats
    const total = history.length;
    const maliciousCount = history.filter(item => item.detections > 0).length;
    const safeCount = total - maliciousCount;

    document.getElementById("hist-stat-total").textContent = total;
    document.getElementById("hist-stat-malicious").textContent = maliciousCount;
    document.getElementById("hist-stat-safe").textContent = safeCount;

    if (filter === "malicious") history = history.filter(item => item.detections > 0);
    else if (filter === "safe") history = history.filter(item => item.detections === 0);

    if (history.length === 0) {
        grid.style.display = "none";
        empty.style.display = "flex";
        return;
    }

    grid.style.display = "grid";
    empty.style.display = "none";
    grid.innerHTML = "";

    history.forEach(item => {
        const card = document.createElement("div");
        card.className = "pack-card glass-card";
        const isSafe = item.detections === 0;
        const kindIcons = { url: "fa-link", file: "fa-file-shield", domain: "fa-globe", ip: "fa-network-wired" };
        const icon = kindIcons[item.kind] || "fa-shield-halved";

        card.innerHTML = `
            <div>
                <div class="pack-top-header">
                    <div class="pack-type-icon" style="background:rgba(0,198,255,0.06); color:var(--cyan); border-color:rgba(0,198,255,0.15);"><i class="fa-solid ${icon}"></i></div>
                    <span class="pack-visibility-badge ${item.verdict}">${isSafe ? 'Clean' : 'Threat'}</span>
                </div>
                <h3 class="pack-title" style="font-size:1.15rem; word-break:break-all; max-height:48px; overflow:hidden;" title="${item.subject}">${item.subject}</h3>
            </div>
            <div>
                <div class="pack-meta-row" style="margin-top:1.5rem;">
                    <span><i class="fa-solid fa-bug"></i> ${item.detections}/${item.total} Detections</span>
                    <span><i class="fa-regular fa-clock"></i> ${new Date(item.date).toLocaleDateString()}</span>
                </div>
                <button class="btn-secondary" style="width:100%; justify-content:center;" onclick="viewPastScan('${item.subject}', ${item.detections}, ${item.total}, '${item.kind}', '${item.date}')">Open Audit Report</button>
            </div>
        `;
        grid.appendChild(card);
    });
}
