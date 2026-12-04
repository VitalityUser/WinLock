using System.Security.Cryptography;
using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Services;

public sealed record LockActionResult(
    bool NativeLockTriggered,
    bool ShowCustomOverlay,
    LockMode EffectiveMode,
    string? ErrorMessage = null);

public sealed record UnlockResult(
    bool Succeeded,
    bool IsLockedOut,
    TimeSpan LockoutRemaining,
    int ConsecutiveFailures,
    bool EscalatedToNativeLock,
    string Message);

public sealed record CredentialMutationResult(bool Succeeded, string? ErrorMessage = null);

public sealed record CredentialStatusInfo(
    bool Exists,
    CredentialKind? Kind,
    string? Algorithm,
    bool Tampered);

/// <summary>
/// Central security coordinator connecting policy validation, KDF verification,
/// encrypted credential/lockout storage, audit logging, and native Windows locking.
/// </summary>
public sealed class LockCoordinator
{
    private readonly SettingsStore _settingsStore;
    private readonly CredentialStore _credentialStore;
    private readonly IPasswordHasher _passwordHasher;
    private readonly SecretPolicyValidator _policyValidator;
    private readonly LockoutManager _lockoutManager;
    private readonly AuditLogger _auditLogger;
    private readonly ISystemLockProvider _systemLockProvider;
    private readonly IClock _clock;

    public LockCoordinator(
        SettingsStore settingsStore,
        CredentialStore credentialStore,
        IPasswordHasher passwordHasher,
        SecretPolicyValidator policyValidator,
        LockoutManager lockoutManager,
        AuditLogger auditLogger,
        ISystemLockProvider systemLockProvider,
        IClock clock)
    {
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _credentialStore = credentialStore ?? throw new ArgumentNullException(nameof(credentialStore));
        _passwordHasher = passwordHasher ?? throw new ArgumentNullException(nameof(passwordHasher));
        _policyValidator = policyValidator ?? throw new ArgumentNullException(nameof(policyValidator));
        _lockoutManager = lockoutManager ?? throw new ArgumentNullException(nameof(lockoutManager));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _systemLockProvider = systemLockProvider ?? throw new ArgumentNullException(nameof(systemLockProvider));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public AppSettings GetSettings() => _settingsStore.Load();

    public SettingsValidationResult UpdateSettings(AppSettings candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);

        var validation = candidate.Validate();
        if (!validation.IsValid)
        {
            return validation;
        }

        _settingsStore.Save(validation.Normalized);
        _auditLogger.Log(
            AuditEventType.SettingsUpdated,
            validation.Normalized.LockMode.ToString(),
            $"LockMode={validation.Normalized.LockMode}, MaxFailures={validation.Normalized.MaxFailedAttemptsBeforeLockout}, EscalateAt={validation.Normalized.AutoEscalateToWindowsLockAttempts}.");

        return validation;
    }

    public CredentialStatusInfo GetCredentialStatus()
    {
        if (!_credentialStore.HasCredential())
        {
            return new CredentialStatusInfo(false, null, null, false);
        }

        try
        {
            var record = _credentialStore.Load();
            if (record is null)
            {
                return new CredentialStatusInfo(false, null, null, false);
            }

            return new CredentialStatusInfo(true, record.Kind, record.Algorithm, false);
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            _auditLogger.Log(
                AuditEventType.TamperDetected,
                "CredentialStore",
                "Credential envelope failed decryption or structural validation.");
            return new CredentialStatusInfo(true, null, null, true);
        }
    }

    public bool HasValidCustomCredential()
    {
        var status = GetCredentialStatus();
        return status.Exists && !status.Tampered;
    }

    public async Task<LockActionResult> DetermineLockActionAsync(LockMode? overrideMode = null)
    {
        AppSettings settings = _settingsStore.Load();
        LockMode effectiveMode = overrideMode ?? settings.LockMode;

        if (effectiveMode == LockMode.NativeWindows)
        {
            bool locked = TriggerNativeWindowsLock("Lock initiated in NativeWindows mode");
            return locked
                ? new LockActionResult(true, false, effectiveMode)
                : new LockActionResult(false, false, effectiveMode, "Windows LockWorkStation failed.");
        }

        var credStatus = GetCredentialStatus();
        bool hasValidCred = credStatus.Exists && !credStatus.Tampered;

        if (effectiveMode == LockMode.CustomOverlay)
        {
            if (!hasValidCred)
            {
                string err = credStatus.Tampered
                    ? "Stored custom credential failed integrity verification. Reconfigure your PIN/password or use Native Windows Lock."
                    : "No custom PIN or password is configured. Set one in Settings before using Custom Overlay mode.";
                return new LockActionResult(false, false, effectiveMode, err);
            }

            _auditLogger.Log(
                AuditEventType.LockInitiated,
                effectiveMode.ToString(),
                "Custom lock overlay requested.");
            return new LockActionResult(false, true, effectiveMode);
        }

        // Hybrid mode: allow overlay if either a valid custom credential exists OR Windows Hello is available.
        WindowsHelloAvailability helloAvailability = await _systemLockProvider
            .CheckWindowsHelloAvailabilityAsync()
            .ConfigureAwait(false);
        bool helloAvailable = helloAvailability == WindowsHelloAvailability.Available;

        if (!hasValidCred && !helloAvailable)
        {
            string err = credStatus.Tampered
                ? "Stored credential failed integrity check and Windows Hello is unavailable. Use Native Windows Lock or reconfigure your credential."
                : "Neither a custom PIN/password nor Windows Hello is available. Configure a custom credential or switch to Native Windows Lock.";
            return new LockActionResult(false, false, effectiveMode, err);
        }

        _auditLogger.Log(
            AuditEventType.LockInitiated,
            effectiveMode.ToString(),
            $"Hybrid lock overlay requested (CustomCred={hasValidCred}, WindowsHello={helloAvailable}).");
        return new LockActionResult(false, true, effectiveMode);
    }

    public CredentialMutationResult SetCredential(
        ReadOnlySpan<char> newSecret,
        CredentialKind kind,
        ReadOnlySpan<char> currentSecret = default,
        bool currentUserVerifiedByWindowsHello = false)
    {
        bool hadExisting = _credentialStore.HasCredential();
        DateTimeOffset now = _clock.UtcNow;
        DateTimeOffset createdUtc = now;

        if (hadExisting)
        {
            var existingStatus = GetCredentialStatus();
            if (!existingStatus.Tampered)
            {
                if (!currentUserVerifiedByWindowsHello)
                {
                    if (currentSecret.IsEmpty)
                    {
                        return new CredentialMutationResult(
                            false,
                            "Current PIN/password or Windows Hello verification is required before changing your credential.");
                    }

                    var verifyResult = VerifyCustomSecret(currentSecret);
                    if (!verifyResult.Succeeded)
                    {
                        return new CredentialMutationResult(false, verifyResult.Message);
                    }
                }

                try
                {
                    var existing = _credentialStore.Load();
                    if (existing is not null)
                    {
                        createdUtc = existing.CreatedUtc;
                    }
                }
                catch
                {
                    // Fallback to current timestamp if existing load fails unexpectedly
                }
            }
            else if (!currentUserVerifiedByWindowsHello)
            {
                return new CredentialMutationResult(
                    false,
                    "Existing credential file is unreadable or tampered. Verify with Windows Hello before replacing it.");
            }
        }

        var validation = _policyValidator.Validate(newSecret, kind);
        if (!validation.IsValid)
        {
            return new CredentialMutationResult(false, validation.ErrorMessage);
        }

        CredentialRecord hashed = _passwordHasher.Hash(newSecret, kind, now);
        CredentialRecord toSave = hashed with
        {
            CreatedUtc = createdUtc,
            UpdatedUtc = now
        };

        _credentialStore.Save(toSave);
        _lockoutManager.RecordSuccess();
        _auditLogger.Log(
            hadExisting ? AuditEventType.CredentialChanged : AuditEventType.CredentialConfigured,
            kind.ToString(),
            $"Custom {kind} saved with {_passwordHasher.AlgorithmId}.");

        return new CredentialMutationResult(true);
    }

    public CredentialMutationResult RemoveCredential(
        ReadOnlySpan<char> currentSecret = default,
        bool currentUserVerifiedByWindowsHello = false)
    {
        if (!_credentialStore.HasCredential())
        {
            return new CredentialMutationResult(true);
        }

        var existingStatus = GetCredentialStatus();
        if (!currentUserVerifiedByWindowsHello)
        {
            if (existingStatus.Tampered)
            {
                return new CredentialMutationResult(
                    false,
                    "Stored credential is unreadable or tampered. Verify with Windows Hello before clearing it.");
            }

            if (currentSecret.IsEmpty)
            {
                return new CredentialMutationResult(
                    false,
                    "Current PIN/password or Windows Hello verification is required before clearing your credential.");
            }

            var verifyResult = VerifyCustomSecret(currentSecret);
            if (!verifyResult.Succeeded)
            {
                return new CredentialMutationResult(false, verifyResult.Message);
            }
        }

        _credentialStore.Delete();
        _lockoutManager.RecordSuccess();
        _auditLogger.Log(AuditEventType.CredentialCleared, "Custom", "Custom credential cleared.");

        return new CredentialMutationResult(true);
    }

    public UnlockResult VerifyCustomSecret(ReadOnlySpan<char> candidate)
    {
        AppSettings settings = _settingsStore.Load();
        LockoutStatus preStatus = _lockoutManager.GetStatus(settings);

        if (preStatus.Tampered)
        {
            _auditLogger.Log(
                AuditEventType.TamperDetected,
                "Lockout",
                "Lockout state failed integrity check; cooldown enforced.");
        }

        if (preStatus.IsLockedOut)
        {
            int seconds = Math.Max(1, (int)Math.Ceiling(preStatus.Remaining.TotalSeconds));
            return new UnlockResult(
                Succeeded: false,
                IsLockedOut: true,
                LockoutRemaining: preStatus.Remaining,
                ConsecutiveFailures: preStatus.ConsecutiveFailures,
                EscalatedToNativeLock: preStatus.ShouldEscalateToNativeLock,
                Message: $"Too many failed attempts. Try again in {seconds}s.");
        }

        CredentialRecord? record;
        try
        {
            record = _credentialStore.Load();
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            _auditLogger.Log(
                AuditEventType.TamperDetected,
                "CredentialStore",
                "Credential store failed DPAPI/integrity check during unlock.");
            return new UnlockResult(
                Succeeded: false,
                IsLockedOut: false,
                LockoutRemaining: TimeSpan.Zero,
                ConsecutiveFailures: preStatus.ConsecutiveFailures,
                EscalatedToNativeLock: false,
                Message: "Stored credential failed integrity check. Unlock with Windows Hello or Native Windows Lock.");
        }

        if (record is null)
        {
            return new UnlockResult(
                Succeeded: false,
                IsLockedOut: false,
                LockoutRemaining: TimeSpan.Zero,
                ConsecutiveFailures: preStatus.ConsecutiveFailures,
                EscalatedToNativeLock: false,
                Message: "No custom PIN or password is configured.");
        }

        if (candidate.IsEmpty)
        {
            return new UnlockResult(
                Succeeded: false,
                IsLockedOut: false,
                LockoutRemaining: TimeSpan.Zero,
                ConsecutiveFailures: preStatus.ConsecutiveFailures,
                EscalatedToNativeLock: false,
                Message: $"Please enter your {record.Kind.ToString().ToLowerInvariant()}.");
        }

        bool valid = _passwordHasher.Verify(candidate, record);
        if (valid)
        {
            _lockoutManager.RecordSuccess();
            _auditLogger.Log(
                AuditEventType.UnlockSucceeded,
                record.Kind.ToString(),
                $"Unlocked successfully using custom {record.Kind}.");
            return new UnlockResult(true, false, TimeSpan.Zero, 0, false, "Unlocked.");
        }

        LockoutStatus postStatus = _lockoutManager.RecordFailure(settings);
        _auditLogger.Log(
            AuditEventType.UnlockFailed,
            record.Kind.ToString(),
            $"Failed unlock attempt #{postStatus.ConsecutiveFailures}.");

        if (postStatus.IsLockedOut)
        {
            int lockoutSec = Math.Max(1, (int)Math.Ceiling(postStatus.Remaining.TotalSeconds));
            _auditLogger.Log(
                AuditEventType.LockoutTriggered,
                record.Kind.ToString(),
                $"Cooldown active for {lockoutSec}s after {postStatus.ConsecutiveFailures} failures.");
        }

        bool escalated = false;
        if (postStatus.ShouldEscalateToNativeLock)
        {
            escalated = _systemLockProvider.LockNativeWorkstation();
            _auditLogger.Log(
                AuditEventType.AutoEscalatedToNativeLock,
                settings.LockMode.ToString(),
                $"Auto-escalated to native Windows Lock after {postStatus.ConsecutiveFailures} failures (succeeded={escalated}).");
        }

        string failureMessage;
        if (escalated)
        {
            failureMessage = "Too many failed attempts. Locking Windows natively for security.";
        }
        else if (postStatus.IsLockedOut)
        {
            int sec = Math.Max(1, (int)Math.Ceiling(postStatus.Remaining.TotalSeconds));
            failureMessage = $"Incorrect {record.Kind.ToString().ToLowerInvariant()}. Locked out for {sec}s.";
        }
        else
        {
            failureMessage = $"Incorrect {record.Kind.ToString().ToLowerInvariant()} ({postStatus.ConsecutiveFailures}/{settings.MaxFailedAttemptsBeforeLockout} before cooldown).";
        }

        return new UnlockResult(
            Succeeded: false,
            IsLockedOut: postStatus.IsLockedOut,
            LockoutRemaining: postStatus.Remaining,
            ConsecutiveFailures: postStatus.ConsecutiveFailures,
            EscalatedToNativeLock: escalated,
            Message: failureMessage);
    }

    public async Task<WindowsHelloResult> VerifyWindowsHelloAsync(IntPtr ownerHwnd, string promptMessage)
    {
        WindowsHelloResult result = await _systemLockProvider
            .VerifyWithWindowsHelloAsync(ownerHwnd, promptMessage)
            .ConfigureAwait(false);

        _auditLogger.Log(
            AuditEventType.WindowsHelloAttempted,
            "WindowsHello",
            $"Windows Hello verification result: {result}.");

        if (result == WindowsHelloResult.Verified)
        {
            _lockoutManager.RecordSuccess();
            _auditLogger.Log(
                AuditEventType.UnlockSucceeded,
                "WindowsHello",
                "Verified via Windows Hello.");
        }

        return result;
    }

    public Task<WindowsHelloAvailability> CheckWindowsHelloAvailabilityAsync()
        => _systemLockProvider.CheckWindowsHelloAvailabilityAsync();

    public bool TriggerNativeWindowsLock(string reason)
    {
        bool ok = _systemLockProvider.LockNativeWorkstation();
        _auditLogger.Log(
            AuditEventType.NativeLockTriggered,
            "NativeWindows",
            $"{reason} (succeeded={ok}).");
        return ok;
    }

    public LockoutStatus GetLockoutStatus() => _lockoutManager.GetStatus(_settingsStore.Load());

    public IReadOnlyList<AuditEntry> ReadRecentAuditEntries(int maxCount = 100)
        => _auditLogger.ReadRecent(maxCount);

    public AuditVerificationResult VerifyAuditChain() => _auditLogger.VerifyChain();

    public void LogLifecycleEvent(AuditEventType eventType, string mode, string detail)
        => _auditLogger.Log(eventType, mode, detail);
}
