// ==============================================================================
// TRACEX FRONTEND SECURITY MODULES
// Unified application controllers for scanning
// ==============================================================================

const API_BASE = window.location.origin + "/api";

// Operational state
let selectedFile             = null;
let lastScanInput            = null;
let lastScanIsFile           = false;
let knownTotal               = 72;

// ─── 1. API Integrations ─────────────────────────────────────────────────────

async function scanURL(url) {
    const res = await fetch(`${API_BASE}/scan/url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "Unknown backend exception" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

async function scanDomain(domain) {
    const res = await fetch(`${API_BASE}/scan/domain`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "Domain scan failed" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

async function scanIP(ip) {
    const res = await fetch(`${API_BASE}/scan/ip`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({ error: "IP scan failed" }));
        throw new Error(err.error || `HTTP ${res.status}`);
    }
    return res.json();
}

async function scanFile(file) {
    const isLarge = file.size > 4 * 1024 * 1024;
    
    if (!isLarge) {
        const formData = new FormData();
        formData.append("file", file);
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
        
        throw new Error("Scan execution timed out.");
    }
}

// ─── 2. Progress Tickers & Overlay ───────────────────────────────────────────

const SCAN_MESSAGES = [
    "Opening secure proxy tunnel...",
    "Hashing file contents...",
    "Querying VirusTotal APIs...",
    "Extracting WHOIS registrar databases...",
    "Mapping geolocation vectors...",
    "Analyzing virus patterns...",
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

// ─── 3. Results Page Rendering ───────────────────────────────────────────────

function showResults(data, inputValue, isFile, filename) {
    // Page Swap
    const homePage = document.getElementById("page-home");
    if (homePage) homePage.style.display = "none";
    
    const resultsPage = document.getElementById("page-results");
    if (resultsPage) {
        resultsPage.style.display = "block";
        resultsPage.style.opacity = "1";
    }

    const malicious  = data.malicious  || 0;
    const suspicious = data.suspicious || 0;
    const harmless   = data.harmless   || 0;
    const undetected = data.undetected || 0;
    const detections = malicious + suspicious;
    const total      = data.total || (malicious + suspicious + harmless + undetected) || 72;
    const vendors    = data.vendors || [];
    const meta       = data.meta    || {};
    const kind       = data.kind    || (isFile ? 'file' : detectInputType(inputValue));

    // Banner update
    const banner = document.getElementById("result-banner");
    const bannerIcon = document.getElementById("banner-icon");
    const bannerText = document.getElementById("banner-text");
    if (banner) {
        banner.className = "result-banner";
        let verdict = "Safe";
        let iconClass = "fa-circle-check";
        if (detections > 0) {
            if (detections > 3) {
                verdict = "Dangerous";
                iconClass = "fa-circle-xmark";
                banner.classList.add("danger");
            } else {
                verdict = "Warning";
                iconClass = "fa-triangle-exclamation";
                banner.classList.add("warning");
            }
        }
        if (bannerIcon) bannerIcon.className = `fa-solid ${iconClass} banner-icon`;
        if (bannerText) bannerText.textContent = `${detections} / ${total} engines flagged this target. Verdict: ${verdict}`;
    }

    // Circular gauge updates
    const fill = document.getElementById("gauge-fill");
    const scoreEl = document.getElementById("gauge-score");
    const totalEl = document.getElementById("gauge-total");
    const legendLabel = document.getElementById("legend-label");
    const legendNum = document.getElementById("legend-num");

    if (totalEl) totalEl.textContent = `/ ${total}`;
    if (legendNum) legendNum.textContent = detections;

    const circumference = 314; // 2 * pi * 50
    let fillRatio = total > 0 ? detections / total : 0;
    if (detections > 0 && fillRatio < 0.05) fillRatio = 0.05;
    const fillOffset = circumference - fillRatio * circumference;

    let gaugeColor = "#22d3a3"; // safe green
    if (detections > 0) {
        gaugeColor = detections > 3 ? "#f04560" : "#ffc837"; // danger red or warning yellow
    }

    if (fill) {
        fill.style.stroke = gaugeColor;
        fill.style.strokeDashoffset = circumference;
        requestAnimationFrame(() => {
            setTimeout(() => { fill.style.strokeDashoffset = fillOffset; }, 80);
        });
    }

    if (scoreEl) {
        scoreEl.style.color = gaugeColor;
        scoreEl.textContent = "0";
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
    }

    // Meta Block info
    const labelTitle = isFile ? (filename || "uploaded_file") : inputValue;
    const metaUrl = document.getElementById("meta-url");
    const metaDomain = document.getElementById("meta-domain");
    const msStatus = document.getElementById("ms-status");
    const msDate = document.getElementById("ms-date");
    const msContent = document.getElementById("ms-content");

    if (metaUrl) metaUrl.textContent = labelTitle;
    if (metaDomain) metaDomain.textContent = isFile ? (meta.name || filename) : (data.query || inputValue);
    if (msStatus) msStatus.textContent = isFile ? "Hashed & Scanned" : "Proxy Analyzed";
    if (msDate) msDate.textContent = "just now";
    if (msContent) {
        msContent.textContent = isFile ? (meta.type || "binary") : (kind === "ip" ? "IP Node" : (kind === "domain" ? "Domain Registry" : "Web Address"));
    }

    // Metadata Tags
    const tagsWrapper = document.getElementById("meta-tags");
    if (tagsWrapper) {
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
    }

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
    if (filterBar) {
        filterBar.innerHTML = `
            <button class="vendor-chip active" data-filter="all">All (${vendors.length})</button>
            <button class="vendor-chip" data-filter="malicious">Malicious (${vendors.filter(v => v.status === "malicious").length})</button>
            <button class="vendor-chip" data-filter="suspicious">Suspicious (${vendors.filter(v => v.status === "suspicious").length})</button>
            <button class="vendor-chip" data-filter="harmless">Clean (${vendors.filter(v => v.status === "harmless").length})</button>
        `;
    }

    // Render Grid
    function drawVendorGrid(filter) {
        const grid = document.getElementById("vendor-grid");
        if (!grid) return;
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
    if (filterBar) {
        filterBar.querySelectorAll(".vendor-chip").forEach(btn => {
            btn.addEventListener("click", () => {
                filterBar.querySelectorAll(".vendor-chip").forEach(b => b.classList.remove("active"));
                btn.classList.add("active");
                drawVendorGrid(btn.getAttribute("data-filter"));
            });
        });
    }

    // Technical details
    const detailsTable = document.getElementById("details-table");
    if (detailsTable) {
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
    }

    if (!isFile && (kind === "domain" || kind === "url")) {
        fetchAndDisplayWhois(data.query || inputValue);
    }

    // Geolocations tab
    const locContent = document.getElementById("location-content");
    if (locContent) {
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
                <div class="map-container" style="margin-top:1.5rem; height:250px; border-radius:10px; overflow:hidden; border:1px solid rgba(255,255,255,0.05);">
                    <iframe style="width:100%; height:100%; border:none;" src="https://www.openstreetmap.org/export/embed.html?bbox=${g.lon - 0.05}%2C${g.lat - 0.05}%2C${g.lon + 0.05}%2C${g.lat + 0.05}&layer=mapnik&marker=${g.lat}%2C${g.lon}"></iframe>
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
    }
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
            const el = document.getElementById(id);
            if (el) el.textContent = "Registry lookup offline";
        });
    }
}

// ─── 4. Helper Utilities ────────────────────────────────────────────────────

function detectInputType(query) {
    const ipPattern   = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    const hashPattern = /^[0-9a-fA-F]{32,64}$/;
    const urlPattern  = /^https?:\/\//i;

    if (urlPattern.test(query)) return "url";
    if (ipPattern.test(query)) return "ip";
    if (hashPattern.test(query)) return "hash";
    return "domain";
}

// Clean helper to extract hostname from URL or raw input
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

function goHome() {
    const homePage = document.getElementById("page-home");
    if (homePage) {
        homePage.style.display = "block";
        homePage.style.opacity = "1";
    }
    const resultsPage = document.getElementById("page-results");
    if (resultsPage) resultsPage.style.display = "none";
    
    const bgGlow = document.getElementById("bg-glow");
    if (bgGlow) bgGlow.style.background = "";
    
    selectedFile = null;
    const nameDisplay = document.getElementById("file-name-display");
    if (nameDisplay) nameDisplay.textContent = "";
    
    const scanFileBtn = document.getElementById("btn-scan-file");
    if (scanFileBtn) scanFileBtn.style.display = "none";
    
    const fi = document.getElementById("file-input");
    if (fi) fi.value = "";

    const urlInput = document.getElementById("url-input");
    if (urlInput) urlInput.value = "";

    const domainInput = document.getElementById("domain-input");
    if (domainInput) domainInput.value = "";

    const ipInput = document.getElementById("ip-input");
    if (ipInput) ipInput.value = "";
}

// ─── 5. Main Initializations & Event Listeners ──────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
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
    document.querySelectorAll(".res-tab").forEach(btn => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".res-tab").forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".res-pane").forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById(`rtab-${btn.dataset.rtab}`).classList.add("active");
        });
    });

    // Logo click to go home
    document.querySelector(".logo")?.addEventListener("click", goHome);

    // ── Scanning actions ──
    
    // URL Scan
    async function executeURLScan() {
        const url = document.getElementById("url-input").value.trim();
        if (!url) { document.getElementById("url-input").focus(); return; }
        
        lastScanInput  = url;
        lastScanIsFile = false;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);

        try {
            const data = await scanURL(url);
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

    // Domain Scan
    async function executeDomainScan() {
        const domain = document.getElementById("domain-input").value.trim();
        if (!domain) { document.getElementById("domain-input").focus(); return; }
        
        lastScanInput  = domain;
        lastScanIsFile = false;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);

        try {
            const data = await scanDomain(domain);
            knownTotal = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "Domain analysis compiled!";
            
            setTimeout(() => {
                hideOverlay();
                showResults(data, domain, false, null);
                document.getElementById("domain-input").value = "";
            }, 600);

        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Scan failed: ${err.message}`);
        }
    }

    document.getElementById("btn-scan-domain")?.addEventListener("click", executeDomainScan);
    document.getElementById("domain-input")?.addEventListener("keydown", e => { if (e.key === "Enter") executeDomainScan(); });

    // IP Scan
    async function executeIPScan() {
        const ip = document.getElementById("ip-input").value.trim();
        if (!ip) { document.getElementById("ip-input").focus(); return; }
        
        lastScanInput  = ip;
        lastScanIsFile = false;

        showOverlay();
        const prog = startFakeProgress(() => knownTotal);

        try {
            const data = await scanIP(ip);
            knownTotal = data.total || 72;
            prog.clear();
            tickOverlay(100, knownTotal, knownTotal);
            document.getElementById("scan-status-text").textContent = "IP node telemetry compiled!";
            
            setTimeout(() => {
                hideOverlay();
                showResults(data, ip, false, null);
                document.getElementById("ip-input").value = "";
            }, 600);

        } catch (err) {
            prog.clear();
            hideOverlay();
            showError(`Scan failed: ${err.message}`);
        }
    }

    document.getElementById("btn-scan-ip")?.addEventListener("click", executeIPScan);
    document.getElementById("ip-input")?.addEventListener("keydown", e => { if (e.key === "Enter") executeIPScan(); });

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
                body: JSON.stringify({ query: fileHash })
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

    // New search button actions
    document.getElementById("btn-newsearch")?.addEventListener("click", goHome);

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
});
