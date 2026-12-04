# WinLock

WinLock is a native Windows desktop screen-locking application built with C# / .NET 8 (WPF) that lets you lock your PC using:

- **Native Windows Lock** (`LockWorkStation` / Windows PIN, Windows Hello, or Windows account password)
- **Windows Hello Verification** (`Windows.Security.Credentials.UI.UserConsentVerifierInterop`) directly from WinLock's hybrid lock overlay
- **Custom PIN or Password** hashed with **Argon2id (64 MiB)** and stored encrypted via **Windows DPAPI (`CurrentUser`)**

---

## Features

- **Three Lock Modes**
  - **Hybrid (Default):** Multi-monitor full-screen overlay supporting your custom PIN/password, Windows Hello verification, and one-click or automatic escalation to Native Windows Lock.
  - **Native Windows Lock (`NativeWindows`):** Immediately locks Windows via `LockWorkStation()`, switching to the kernel-isolated Winlogon desktop.
  - **Custom Overlay (`CustomOverlay`):** Multi-monitor overlay unlocked with your custom PIN or password, plus a fallback button to switch to Native Windows Lock.
- **Strong Local Cryptography & Storage**
  - Custom PINs/passwords are hashed with **Argon2id v1.3** (`65,536 KiB` / 64 MiB memory, 4 iterations, 2 parallelism, 16-byte CSPRNG salt, constant-time comparison, immediate buffer zeroing) and fallback verification support for **PBKDF2-SHA256** (600,000 iterations).
  - Verifiers and lockout state are stored under `%LOCALAPPDATA%\WinLock\` encrypted with **Windows DPAPI (`DataProtectionScope.CurrentUser`)** and protected with best-effort current-user-only NTFS ACLs.
- **Brute-Force Protection & Auto-Escalation**
  - Exponential backoff cooldown starting after configurable failed attempts (default: 5 failures -> 30s, doubling up to 900s).
  - Pre-KDF lockout check prevents repeated Argon2id CPU/memory abuse during active cooldowns.
  - Automatically triggers **Native Windows Lock (`LockWorkStation`)** when consecutive failures reach the escalation threshold (default: 10 attempts).
- **System Tray, Global Hotkeys & Overlay Hardening**
  - Single-instance system tray icon with quick-lock menu, status notifications, and optional authentication before exiting or opening Settings.
  - Configurable global hotkeys (defaults: `Ctrl+Alt+L` to lock, `Ctrl+Alt+Shift+L` for immediate Native Windows Lock).
  - Low-level keyboard hook (`WH_KEYBOARD_LL`) active only while the custom overlay is displayed to block shell-escape keys (`Win`, `Alt+Tab`, `Alt+Esc`, `Ctrl+Esc`, `Alt+F4`, `Ctrl+Shift+Esc`).
- **Tamper-Evident Audit Log**
  - Append-only `%LOCALAPPDATA%\WinLock\audit.jsonl` where every entry is SHA-256 hash-chained to the previous entry, with built-in chain verification in the UI.

---

## Project Structure

- `src/WinLock.Core/` — Platform-independent domain models, Argon2id & PBKDF2-SHA256 hashers, PIN/password policy validator, DPAPI-abstracted credential/lockout stores, hash-chained audit logger, and `LockCoordinator`.
- `src/WinLock.App/` — Windows WPF + WinForms tray application targeting `net8.0-windows10.0.19041.0` (`LockOverlayWindow`, `MainWindow`, `VerifyAuthDialog`, `WindowsSystemLockProvider`, `DpapiDataProtector`, `GlobalHotkeyService`, `KeyboardInterceptor`, `TrayIconService`, `StartupRegistryService`).
- `tests/WinLock.Core.Tests/` — xUnit test suite covering cryptography, policy rules, exponential lockout, DPAPI store wrappers, audit chain tamper detection, and coordinator workflows.

---

## Build, Test, and Run

### Requirements (Windows Runtime)
- Windows 10 (build 19041+) or Windows 11
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) (or .NET 8 Desktop Runtime for running a published binary)

### Build & Run Unit Tests
```bash
dotnet restore WinLock.sln
dotnet build WinLock.sln -c Release --no-restore
dotnet test tests/WinLock.Core.Tests/WinLock.Core.Tests.csproj -c Release --no-build
```

### Run & Publish on Windows
```powershell
# Run directly on Windows
dotnet run --project src/WinLock.App/WinLock.App.csproj -c Release

# Publish a Windows x64 executable bundle (recommended to run on Windows)
dotnet publish src/WinLock.App/WinLock.App.csproj -c Release -r win-x64 --self-contained false
```

> **Cross-compilation note:** `WinLock.App.csproj` enables `<EnableWindowsTargeting>true</EnableWindowsTargeting>` so the entire solution can compile and `WinLock.Core.Tests` can run on Linux/macOS CI environments. Live Windows behaviors (WPF rendering, multi-monitor `Screen.AllScreens`, `LockWorkStation()`, Windows Hello `UserConsentVerifierInterop`, `ProtectedData` DPAPI, `RegisterHotKey`, `WH_KEYBOARD_LL`, and tray icon integration) require running on Windows 10/11.
