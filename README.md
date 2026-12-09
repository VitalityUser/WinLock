<p align="center">
  <img src="src/WinLock.App/Assets/WinLockLogo.png" alt="WinLock Logo — Windows App Locker & Privacy Guard" width="112" height="112" />
</p>

<h1 align="center">WinLock — Free Windows 11 &amp; 10 App Locker, File Vault &amp; Privacy Guard</h1>

<p align="center">
  Lock installed Windows apps, encrypt private files and folders, capture intruder attempts, and secure your PC with Custom PIN/Password (Argon2id) or Windows Hello biometrics.
</p>

<p align="center">
  <a href="https://github.com/VitalityUser/WinLock/releases/latest"><strong>Download Latest WinLock.exe (Windows x64)</strong></a> ·
  <a href="https://vitalityuser.github.io/WinLock/">Official Landing Page</a> ·
  <a href="SECURITY.md">Security Architecture</a> ·
  <a href="https://github.com/VitalityUser">Dev: VitalityUser</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0A84FF?style=flat-square" alt="Windows 10 and 11 x64" />
  <img src="https://img.shields.io/github/v/release/VitalityUser/WinLock?style=flat-square&color=0A84FF" alt="Latest Release" />
  <img src="https://img.shields.io/github/downloads/VitalityUser/WinLock/total?style=flat-square&color=22C55E" alt="GitHub Downloads" />
  <img src="https://img.shields.io/badge/Auth-Argon2id%20%2B%20Windows%20Hello%20%2B%20DPAPI-1D4ED8?style=flat-square" alt="Argon2id Windows Hello DPAPI" />
</p>

---

**WinLock** is a lightweight, privacy-focused **Windows App Locker** and **Encrypted File Vault** for **Windows 11** and **Windows 10**. Designed with a frosted dark glass Bento dashboard, WinLock discovers your installed desktop apps automatically and lets you lock any application (such as Chrome, WhatsApp, Discord, Telegram, Outlook, Steam, or any custom `.exe`) behind a **Custom PIN**, **Password**, or **Windows Hello** (fingerprint, face, or OS PIN).

---

## Key Features

### 1. Installed App Discovery & Real-Time App Privacy Guard
- Automatically scans **Start Menu shortcuts**, **App Paths**, **32/64-bit Uninstall registry entries**, and **currently running GUI apps**, plus a **+ Add App** `.exe` browser for portable apps.
- **Two Privacy Enforcement Modes + DWM Privacy Cloaking:**
  - **Minimize & Shield:** Immediately minimizes and optionally **DWM-cloaks** (`DWMWA_CLOAK`) locked windows so private content never leaks via `Alt+Tab` or Taskbar hover previews.
  - **Strict Terminate:** Blocks unauthorized launches immediately until you verify your PIN, password, or Windows Hello, then launches the app cleanly.
- **Microsoft Store / UWP App Coverage:** Resolves hosted `ApplicationFrameHost.exe` Store apps automatically alongside Win32 `.exe` apps.
- **Window-Title & Website Keyword Locking:** Lock specific browser tabs or windows by keyword (e.g. `WhatsApp`, `Gmail`) either per-app or via **+ Lock Site/Title** — zero browser extension required.
- **Quick Privacy Profiles & Tray IPC:** Switch between **Standard**, **Guest Mode** (locks Browsers, Messaging & Productivity apps), and **Work Focus** (locks Gaming & Media) in one click; re-launching `WinLock.exe` smoothly brings the active Dashboard forward.
- **Smart Session Management:** Automatically re-locks apps when closed (`RelockOnExit`), when your workstation locks, or via one-click **Re-lock All**.

### 2. Per-App Rules & Scheduled Time-Window Locks
- Customize each application independently via the **Rules** editor:
  - Set custom **Unlock Grace Periods** (in minutes, or `0` to stay unlocked until exit).
  - Configure **Scheduled Time-Window Locks** by active days (`Mon`–`Sun`) and 24-hour time ranges (supporting both daytime schedules like `09:00–17:00` and overnight windows like `22:00–06:00`).

### 3. Encrypted Privacy Vault (Files & Folders)
- Lock sensitive documents, photos, and entire folders inside WinLock's local vault (`%LOCALAPPDATA%\WinLock\Vault\`).
- Protected with a `CurrentUser` DPAPI-wrapped master key and streaming **AES-256-CBC + HMAC-SHA256** integrity verification, with open-handle warnings if an original file is still locked by another app.
- **In-App Safe Preview & Zero-Wipe:** Preview vaulted images and text documents directly in memory (zero plaintext written to disk) or stage temporary previews that are automatically zero-wiped on Close, Boss-Key, Lock, or Exit.
- **Portable Vault Master Key Backup (`WLVK1`):** Export and restore your AES-256 vault master key protected by a passphrase or your Recovery Key (`PBKDF2-SHA256` 600k iterations + AES-256 + HMAC) so files survive OS reinstalls.

### 4. Intruder Alerts & Webcam Snapshot Capture
- Automatically logs an **Intruder Alert** when failed unlock attempts reach your configured threshold (default: `2` attempts).
- Optionally captures a local webcam snapshot via `Windows.Media.Capture` (DPAPI-encrypted at rest, viewable only after authentication in the **Vault & Intruder Alerts** tab).

### 5. Idle Auto-Relock, Boss-Key Panic & Anti-Tamper Hardening
- **Idle Auto-Relock:** Automatically re-locks all temporarily unlocked apps (and optionally locks your entire Windows screen) after $N$ minutes of mouse/keyboard inactivity.
- **Boss-Key Panic Hotkey (`Ctrl+Alt+H`):** Instantly minimizes and re-locks every guarded app in one keystroke.
- **Auto-Start on Windows Boot Toggle:** One-click Dashboard toggle supporting both `HKCU\Run` (with Windows `StartupApproved` sync) and **Windows Task Scheduler (`On-Logon`)**.
- **Anti-Tamper Admin Tools & Shells Guard:** Optional protection requiring authentication before opening `Taskmgr.exe`, `regedit.exe`, `cmd.exe`, `powershell.exe`, `pwsh.exe`, Windows Terminal, `msconfig.exe`, or `mmc.exe`, plus an optional **1-minute Task Scheduler Watchdog** and **GitHub Releases Update Checker**.

### 6. Hybrid Workstation Lock, Portable Recovery Key & Audit Log
- **Hybrid Screen Lock:** Full multi-monitor privacy overlay supporting **Argon2id (64 MiB)** custom PIN/password, **Windows Hello**, exponential brute-force lockout, and automatic escalation to native `LockWorkStation()`.
- **Portable 24-Character Recovery Key:** Generate an offline backup key to verify identity or reset a forgotten PIN without losing access.
- **Tamper-Evident Audit Log:** Every lock, unlock, block, and settings change is chained with SHA-256 hashes and verifiable inside the Dashboard.

---

## Security Summary

| Protection Layer | Implementation |
| --- | --- |
| **Password / PIN Hashing** | Argon2id v1.3 (`65,536 KiB`, 4 iterations, 2 parallelism) + constant-time verification |
| **Biometric / OS Auth** | Native Windows Hello (`UserConsentVerifierInterop`) & `LockWorkStation()` |
| **Local Rule & Key Storage** | Windows DPAPI (`DataProtectionScope.CurrentUser`) + current-user NTFS ACL hardening |
| **File & Folder Vault** | AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) |
| **Audit Integrity** | Append-only SHA-256 hash-chained `audit.jsonl` |

---

## Download & Quick Start

1. Go to the [**Latest Release**](https://github.com/VitalityUser/WinLock/releases/latest) page and download **`WinLock.exe`** (standalone single-file build for Windows 10/11 x64 — no extra runtime installation required).
2. Run `WinLock.exe` to open the frosted dark glass Dashboard.
3. Open **Authentication & Privacy Guard** (shield icon) to set your Custom PIN/Password (or confirm Windows Hello) and optionally generate your **Portable Recovery Key**.
4. Toggle **Locked** next to any installed app on the Dashboard, enable **Auto-Start on Boot**, and close the window anytime to keep WinLock running quietly in the system tray.

---

## Frequently Asked Questions (FAQ)

### How do I lock installed apps like Chrome, WhatsApp, or Discord on Windows 11/10?
Open WinLock, browse or search the **Installed Applications** list on the Dashboard (or click **+ Add App** to pick any `.exe`), and switch the toggle to **Locked**. Whenever someone opens that app, WinLock immediately hides/blocks it and requires your PIN, password, or Windows Hello.

### Does WinLock support Windows Hello fingerprint, face, or Windows PIN?
Yes. WinLock uses Windows' official `UserConsentVerifierInterop` API so you can unlock protected apps and the Hybrid lock screen using Windows Hello without WinLock ever accessing your Windows credentials directly.

### Can WinLock lock private files and folders too?
Yes. Open the **Vault & Intruder Alerts** tab on the left navigation rail and click **+ Lock File** or **+ Lock Folder** to encrypt items with AES-256 + HMAC-SHA256.

### What happens if I forget my custom PIN?
If you generated a **24-character Portable Recovery Key** in Security Settings, click **Forgot PIN? Use Portable Recovery Key** in any verification dialog or use **Reset Forgotten PIN with Key** in Settings.

### Can WinLock start automatically when Windows boots?
Yes. Flip the **Auto-Start on Boot** toggle directly on the Dashboard's **Privacy Policy** card (or enable **Windows Task Scheduler On-Logon** in Security Settings) so WinLock starts minimized in the system tray at sign-in.

---

<p align="center">
  Developed by <a href="https://github.com/VitalityUser"><strong>VitalityUser</strong></a> ·
  <a href="https://github.com/VitalityUser/WinLock">GitHub Repository</a> ·
  <a href="https://github.com/VitalityUser/WinLock/releases">Releases</a>
</p>
