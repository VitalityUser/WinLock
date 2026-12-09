# WinLock Security Model & Threat Boundaries

WinLock is designed with defense-in-depth while remaining transparent about what user-mode Windows applications can and cannot enforce.

---

## 1. Why Desktop Apps Cannot Read Your Windows PIN or Password

Windows isolates account passwords, Windows Hello PINs, and biometric credentials inside **Winlogon**, **LSA**, and **TPM-backed NGC (Next Generation Credentials)** storage. Desktop applications are intentionally prevented from reading or verifying your Windows PIN directly in app memory.

WinLock respects this boundary by using official OS mechanisms:
- **Native Windows Lock (`LockWorkStation()`):** Switches directly to the secure Winlogon desktop (`Ctrl+Alt+Del` Secure Attention Sequence protected) so Windows itself handles PIN, password, or biometric unlock.
- **Windows Hello (`UserConsentVerifierInterop`):** Delegates user verification in Hybrid mode to the Windows Security OS consent dialog attached to the overlay window handle (`HWND`), without WinLock ever touching your Windows PIN or biometric data.

---

## 2. Custom PIN & Password Protection

When you configure an optional custom PIN or password for **Custom Overlay** or **Hybrid** mode:

1. **Policy Validation (`SecretPolicyValidator`):**
   - PINs require 4–16 ASCII digits and reject trivial repeated (`0000`) or strictly sequential (`1234`, `9876`) values.
   - Passwords require 8–128 characters with at least 2 character classes (or 14+ characters for passphrases), rejecting leading/trailing whitespace and control characters.
2. **Memory-Hard Key Derivation (`Argon2idPasswordHasher`):**
   - Uses **Argon2id v1.3** (`65,536 KiB` / 64 MiB RAM, 4 iterations, 2 lanes, 16-byte CSPRNG salt, 32-byte digest).
   - Secret byte arrays and computed hashes are compared with `CryptographicOperations.FixedTimeEquals` and zeroed in `finally` blocks via `CryptographicOperations.ZeroMemory`.
   - `CompositePasswordHasher` also supports verifying legacy `pbkdf2-sha256-v1` records (600,000 iterations).
3. **Storage Encryption (`DpapiDataProtector` + `CredentialStore`):**
   - Stored credential envelopes (`%LOCALAPPDATA%\WinLock\credentials.dat`) and lockout counters (`lockout.dat`) are encrypted and authenticated using `ProtectedData.Protect(..., DataProtectionScope.CurrentUser)` with application-specific entropy.
   - Writes use atomic temp-file replacement (`File.Move(..., overwrite: true)`).
   - `%LOCALAPPDATA%\WinLock\` is hardened on creation with current-user-only NTFS ACLs (`WindowsStorageHardening`).

---

## 3. Brute-Force Defense & Auto-Escalation

- **Pre-KDF Lockout Check:** `LockCoordinator.VerifyCustomSecret` checks `LockoutManager` *before* running Argon2id, preventing both password guessing and CPU/RAM exhaustion during cooldown.
- **Exponential Backoff:** After `MaxFailedAttemptsBeforeLockout` consecutive failures (default 5), cooldown starts at `BaseLockoutSeconds` (30s) and doubles each failure up to `MaxLockoutSeconds` (900s).
- **Automatic Native Escalation:** Upon reaching `AutoEscalateToWindowsLockAttempts` (default 10), WinLock automatically calls `LockWorkStation()`, handing lock enforcement over to Windows Winlogon.
- **Tamper Fail-Safe:** If `lockout.dat` exists and fails DPAPI decryption or structural parsing, `LockoutManager` treats it as tampered and enforces a cooldown rather than resetting failures to zero. If `credentials.dat` fails DPAPI/structural validation, custom unlock fails closed and instructs the user to use Windows Hello or Native Windows Lock.

---

## 4. User-Mode Overlay Boundaries (Honest Threat Model)

A user-mode application running in the standard interactive Windows desktop (`WinSta0\Default`) has known OS-enforced limits:

- **`Ctrl+Alt+Del` (Secure Attention Sequence):** Windows reserves `Ctrl+Alt+Del` exclusively for Winlogon. No user-mode `WH_KEYBOARD_LL` hook can intercept `Ctrl+Alt+Del` or `Win+L`. Pressing `Ctrl+Alt+Del` allows an attacker with physical keyboard access to open **Task Manager** and terminate a user-mode overlay unless Windows itself is locked.
- **Physical / Same-User Local File Access:** Because `%LOCALAPPDATA%\WinLock` belongs to the signed-in Windows user, a process already running as that user (or an administrator) could delete local files such as `lockout.dat` or `audit.jsonl` while the session is unlocked.
- **Vault Key Portability (`WLVK1`):** Vault payloads use streaming AES-256-CBC + HMAC-SHA256 under a random 64-byte master key (`vault_key.dat`). Users can optionally export/import a passphrase-wrapped `WLVK1` backup (PBKDF2-HMAC-SHA256, 600,000 iterations + AES-256 + HMAC-SHA256) to prevent permanent data loss across Windows reinstalls.
- **Safe Preview & Zero-Wipe:** Small images/text decrypt strictly in RAM (`MemoryStream`); temporary disk previews are overwritten with zeros prior to deletion on close, Boss-Key, lock, idle, or exit.
- **DWM Window Cloaking:** `DWMWA_CLOAK` hides shielded windows from Desktop Window Manager (`Alt+Tab` & Taskbar thumbnail capture) until authenticated.
- **Recommendation for High-Security Environments:** Use **Native Windows Lock** (or Hybrid mode's quick/automatic escalation to `LockWorkStation()`) whenever leaving a machine unattended in untrusted physical environments, and configure Windows sleep/screensaver lock policies as a secondary OS backstop.

---

## 5. Tamper-Evident Audit Log

All security events (lock/unlock attempts, lockouts, escalations, credential changes, settings updates, tamper alerts) are logged to `%LOCALAPPDATA%\WinLock\audit.jsonl` (never logging raw PINs or passwords). Each line embeds a SHA-256 `entryHash` computed over:

`sequence | timestampUtc | eventType | mode | detail | prevHash`

Any modification, insertion, deletion, or reordering of past lines breaks verification in `AuditLogger.VerifyChain()`, surfaced in the **Security Audit Log** tab.
