# Telegram & Web Data Loss Prevention (DLP) - 3D File Leak Protection

An enterprise-hardened, in-house Data Loss Prevention (DLP) solution designed to prevent unauthorized leakage of proprietary 3D assets (`.fbx`, `.blend`, `.max`, `.obj`, `.ztl`, `.step`, etc.), compressed archives (`.zip`, `.rar`, `.7z`), and disguised binaries through Telegram and web upload channels.

---

## 1. Problem & Defense Architecture

### The Threat Vectors
* **Telegram Desktop App:** Uses proprietary, encrypted MTProto sockets. Network firewalls cannot inspect individual payload files within MTProto traffic. Enforcement must happen on the endpoint (PC).
* **Telegram Web & Cloud Upload Services:** Employees can use browsers to upload files to Telegram Web, Discord, WeTransfer, Google Drive, or VirusTotal.
* **Evasion Tricks:** Employees attempting to leak assets often rename extensions (e.g., `model.fbx` -> `photo.png`) or compress them into archives.

### The Multi-Layer Defense Solution

```
                                  [Employee Workstation]
                                             │
               ┌─────────────────────────────┴────────────────────────────┐
               ▼                                                          ▼
     [Telegram Desktop App]                                     [Telegram Web Browser]
               │                                                          │
               ▼                                                          ▼
┌──────────────────────────────┐                           ┌──────────────────────────────┐
│  Layer 1: Stealth Watchdog   │                           │  Layer 2: Browser Guardian   │
│  (RuntimeBrokerHost.exe)     │                           │  (extension/)                │
│  - Deep handle inspection    │                           │  - Whitelist mode (images/doc)│
│  - Magic Byte anti-spoofing  │                           │  - Sync Drop/Paste intercept │
│  - Self-healing 0.1s respawn │                           │  - Shadow DOM compatible     │
│  - Super-hidden (+h +s)      │                           │  - Corporate alert overlay   │
└──────────────┬───────────────┘                           └──────────────┬───────────────┘
               │                                                          │
               └──────────────────────────┬───────────────────────────────┘
                                          ▼
                         ┌─────────────────────────────────┐
                         │ Layer 3: Active Directory GPO   │
                         │ (gpo_policies/)                 │
                         │ - Domain Startup Script deploy  │
                         │ - Chrome/Edge force-install     │
                         │ - AppLocker execution blocks    │
                         └─────────────────────────────────┘
```

---

## 2. Repository Structure

```
D:\Programming\Telegram_Block_Upload\
├── run_server.bat                      # 1-Click: Start Central Dashboard & open browser
├── stop_agent.bat                      # 1-Click: Stop local RuntimeBrokerHost.exe processes
├── README.md                           # Main project documentation
├── .gitignore                          # Clean repository ignore rules
│
├── server\                             # Central Incident & JIT Upload Pass Web Server
│   ├── server.py                       # Zero-dependency HTTP, SQLite & SOC Web Dashboard
│   ├── run_dashboard.bat               # Dashboard server launcher
│   ├── Open_Firewall_Port_5000.bat     # Opens TCP 5000 for teammate / LAN endpoints
│   └── dlp_incidents.db                # Local SQLite database (gitignored)
│
├── agent\                              # PC Watchdog source code & build system (Python)
│   ├── dlp_watchdog.py                 # Main agent (handle monitor, JIT passes, anti-kill)
│   ├── config.json                     # Whitelist, magic signatures, webhook URL
│   ├── build_standalone_exe.bat        # Compiles RuntimeBrokerHost.exe & syncs packages
│   ├── test_simulation.py              # Automated 10-test unit suite
│   ├── simulate_leak_attempt.py        # Live end-to-end leak demonstration script
│   ├── requirements.txt                # Dependencies (psutil)
│   └── dist\                           # Compiled standalone binary (RuntimeBrokerHost.exe)
│
├── deployment\                         # Enterprise & Stealth Deployment Packages
│   ├── stealth_payload\                # Ready-to-deploy workstation stealth installer
│   ├── admin_tools\                    # Master uninstaller & stealth payload backup
│   └── gpo_policies\                   # Active Directory GPO, AppLocker & IT Admin guide
│
├── Teammate_Testing_Package\           # Ready-to-share QA testing kit (unzipped)
├── Teammate_Testing_Package.zip        # Ready-to-share QA testing kit (zipped)
├── test_files\                         # Sample 3D models, archives & safe files
└── extension\                          # (Paused) Chrome/Edge Browser DLP Extension
```

---

## 3. Key Capabilities & Anti-Tampering Features

| Security Feature | Implementation | How It Protects |
| :--- | :--- | :--- |
| **Default Deny Whitelist** | `rules.js` & `config.json` | Blocks all 3D assets, CAD formats, and archives by default. Only standard images and office documents are allowed. |
| **Magic Byte Anti-Spoofing** | Binary header inspection | Catches `.fbx`, `.blend`, or `.exe` files even if renamed to `.png` or `.jpg`. |
| **Shadow DOM Support** | `e.composedPath()` traversal | Intercepts modern web apps and attachment menus (like Telegram's paperclip or VirusTotal). |
| **Anti-Kill / Self-Healing** | Twin Supervisor & Worker loop | If an employee ends the process in Task Manager, it respawns in **0.1 seconds**. |
| **Anti-Delete & Anti-Inspect** | NTFS ACLs (`/deny Users:(OI)(CI)F`) | "Open file location" is blocked with "Access is Denied". Folder is marked `+h +s` (Protected OS File). |
| **Domain GPO Ready** | `GPO_Computer_Startup_Deploy.bat` | Enables IT administrators to push the solution silently across the entire domain via Active Directory GPO. |

---

## 4. Quick Testing Guide

### A. Testing the Browser Extension (Edge / Chrome)
1. Open Edge or Chrome and go to `edge://extensions` or `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the [`extension/`](./extension) folder.
4. Open [web.telegram.org](https://web.telegram.org/) or [virustotal.com](https://www.virustotal.com/gui/home/upload).
5. Try uploading [`test_files/test_cube.fbx`](./test_files/test_cube.fbx) or [`test_files/fake_photo.png`](./test_files/fake_photo.png).
   * **Result:** Upload blocked immediately with the corporate alert modal.
6. Try uploading [`test_files/real_photo.png`](./test_files/real_photo.png) or [`test_files/safe_document.txt`](./test_files/safe_document.txt).
   * **Result:** Upload permitted normally.

### B. Testing the Stealth Desktop Agent
1. Start the dashboard by double-clicking [`run_server.bat`](./run_server.bat) (or `python server/server.py`).
2. From [`deployment/stealth_payload/`](./deployment/stealth_payload) (or [`Teammate_Testing_Package/1_Silent_Install/`](./Teammate_Testing_Package/1_Silent_Install)), double-click `setup_silent.vbs`.
3. Open Telegram Desktop and attempt to send `test_cube.fbx`.
   * **Result:** Telegram is terminated immediately, auto-relaunches, logs to the dashboard, and shows the security popup.
4. Try to end `RuntimeBrokerHost.exe` in Task Manager:
   * **Result:** It respawns in 0.1 seconds.

### C. Testing the Management Incident Dashboard
1. Double-click [`server/run_dashboard.bat`](./server/run_dashboard.bat) (or run `python server/server.py`).
2. Your default browser opens to `http://127.0.0.1:5000`.
3. Click **Simulate Test Incident** or run `python agent/simulate_leak_attempt.py`.
4. **Result:** The incident appears immediately on the dashboard in real-time.
5. **Offline Buffering:** If the dashboard server is closed when an employee attempts an upload, the agent quietly stores the incident in a tiny local cache (max 50 events, ~15 KB). As soon as the server is opened, all buffered incidents automatically flush to the dashboard!

---

## 5. Domain Deployment for IT Administrators
Refer to the dedicated guide:  
👉 **[`gpo_policies/README_IT_ADMIN.md`](./gpo_policies/README_IT_ADMIN.md)**
