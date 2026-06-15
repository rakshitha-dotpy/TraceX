# TraceX — Premium Cybersecurity Threat Intelligence SaaS

[![MIT License](https://img.shields.io/badge/License-MIT-00c6ff.svg)](https://opensource.org/licenses/MIT)
[![Vercel Deployment](https://img.shields.io/badge/Deploy-Vercel-7a68ff.svg)](https://vercel.com)
[![Engine Security](https://img.shields.io/badge/Engines-70+-00ffaa.svg)](https://www.virustotal.com)

**TraceX** is a modern, premium, production-ready cybersecurity SaaS platform engineered for instant digital asset reputation audits. It empowers developers, security consultants, and SOC analysts to check files, URLs, domains, and IP addresses for malicious signatures in real-time, leveraging Google Gemini to translate raw telemetry into plain English.

---

## 🚀 Key Features

* **Redesigned Cyberpunk Interface**: Vibrant neon style layout with glassmorphic cards, custom radar animations, and full mobile-responsive breakpoints.
* **Premium User Dashboard**: Command center to inspect threat level indexes, trace analytic breakdowns (Clean vs suspicious vs malicious), and launch shortcuts.
* **SaaS Marketing Landing Page**: High-conversion landing view featuring:
  * Simulated live terminal audit monitor.
  * Pricing tables (Free, Pro, Enterprise tiers).
  * Professional footer and feature showcases.
* **Human-Friendly Security Reports**: Replaces confusing fractions (e.g. "8/72 engines") with plain-English risk narratives detailing Trojan, Stealer, or Phishing behaviors, together with confidence scores and recommended actions.
* **Curated Threat Packs**: Collaborative space to compile list registries of known bad hashes, phishing domains, or malicious IPs for internal audits.
* **Gemini AI Narations**: Text-to-speech engine reading out a detailed spoken summary of scanned targets.
* **WHOIS & Location Mapping**: Dynamic geolocation extraction displaying domain server origins on interactive open-source maps.

---

## 🛠️ Technology Stack

* **Frontend**: Vanilla HTML5, CSS3 (Custom Cybergrid, neon glow effects, and variables), ES6 JavaScript modules (Backdrop filtering, SVG gauges).
* **Backend Functions**: Python 3.9 serverless architecture deployed via Vercel Serverless Functions.
* **Local Proxy Server**: Flask backend hosting proxy requests to external APIs with secure rate-limiting shields and CSP headers.
* **Authentication**: Firebase Authentication compatibility (Email/Password credentials and OAuth popups for Google and GitHub).
* **Threat APIs**: VirusTotal v3 API, IP-API Geolocation Engine, python-whois domain registers.

---

## 📸 Screenshots

*(Visual interface mockups of the premium command center)*

```
+-------------------------------------------------------------------+
|  [Logo] TraceX   Home  Dashboard  Reports  History  About  [User] |
+-------------------------------------------------------------------+
|                                                                   |
|   SECURITY COMMAND CENTER                                         |
|   Welcome back! Monitor your digital asset reputation status.     |
|                                                                   |
|   +-----------------------+   +-------------------------------+   |
|   |  THREAT OVERVIEW      |   |  SCANS: 148  |  THREATS: 32   |   |
|   |         (82%)         |   +-------------------------------+   |
|   |  Critical Alert       |   |  SECURITY ANALYTICS           |   |
|   +-----------------------+   |  Clean [===========] 70%      |   |
|   |  SHORTCUTS            |   |  Malicious [====] 30%         |   |
|   |  [Scan Link] [Upload] |   +-------------------------------+   |
|   +-----------------------+                                       |
|                                                                   |
+-------------------------------------------------------------------+
```

---

## ⚙️ Environment Variables

TraceX utilizes secure server-side variables to connect with external telemetry APIs. Create a `.env` file in the root directory:

```env
# VirusTotal v3 API Credentials
VT_API_KEY=your_virustotal_api_key_here

# Google Gemini API Developer Credentials
GEMINI_KEY=your_gemini_api_key_here
```

---

## 💻 Installation & Setup

Ensure you have Python 3.9+ installed on your system.

1. **Clone the Repository**:
   ```bash
   git clone https://github.com/rakshitha-dotpy/TraceX.git
   cd TraceX
   ```

2. **Set up Environment**:
   ```bash
   copy .env.example .env
   # Add your actual API keys in the newly generated .env file
   ```

3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch Local Server**:
   ```bash
   python server.py
   ```
   Open your browser and navigate to `http://localhost:8080`.

---

## 📂 Architecture Overview

```mermaid
graph TD
    A[Client Browser] -->|HTML/CSS/JS| B[Firebase Auth]
    A -->|Proxy Calls| C[Local Proxy / Vercel Functions]
    C -->|Secure Query| D[VirusTotal API v3]
    C -->|WHOIS Query| E[WHOIS Registry]
    C -->|Location Query| F[IP-API Geolocation]
    C -->|AI Telemetry| G[Google Gemini AI]
```

* **Client**: Standard vanilla frontend communicating directly with Firebase Auth (session state) and routing telemetry calls through local proxies.
* **Serverless Functions (`api/*.py`)**: Server-side proxies executing key calls to third-party endpoints. Credentials are safe on the server and never exposed to the client side.

---

## 🤝 Contributing

Contributions are welcome! If you identify bugs or wish to expand SaaS features:
1. Fork the repository.
2. Create a branch: `git checkout -b feature/cool-feature`.
3. Commit edits: `git commit -m 'Add some feature'`.
4. Push to branch: `git push origin feature/cool-feature`.
5. Submit a Pull Request.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for details.