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

public sealed record AppLockMutationResult(
    bool Succeeded,
    LockedAppRule? Rule = null,
    string? ErrorMessage = null);

public sealed record AppLockRuleSnapshot(
    IReadOnlyList<LockedAppRule> Rules,
    bool Tampered);

public sealed record RecoveryKeyGenerationResult(
    bool Succeeded,
    string? FormattedRecoveryKey = null,
    string? ErrorMessage = null);

/// <summary>
/// Central security coordinator connecting policy validation, KDF verification,
/// encrypted credential/lockout/app-lock/recovery/intruder storage, audit logging, and native Windows locking.
/// </summary>
public sealed class LockCoordinator
{
    public const string AdminTaskMgrRuleId = "admin:taskmgr.exe";
    public const string AdminRegeditRuleId = "admin:regedit.exe";
    public const string AdminCmdRuleId = "admin:cmd.exe";
    public const string AdminPowerShellRuleId = "admin:powershell.exe";
    public const string AdminPwshRuleId = "admin:pwsh.exe";
    public const string AdminTerminalRuleId = "admin:windowsterminal.exe";
    public const string AdminMsConfigRuleId = "admin:msconfig.exe";
    public const string AdminMmcRuleId = "admin:mmc.exe";

    private static readonly (string RuleId, string DisplayName, string ExeName)[] CommandShellTools =
    {
        (AdminCmdRuleId, "Command Prompt (Anti-Tamper)", "cmd.exe"),
        (AdminPowerShellRuleId, "Windows PowerShell (Anti-Tamper)", "powershell.exe"),
        (AdminPwshRuleId, "PowerShell 7 (Anti-Tamper)", "pwsh.exe"),
        (AdminTerminalRuleId, "Windows Terminal (Anti-Tamper)", "windowsterminal.exe"),
        (AdminMsConfigRuleId, "System Configuration (Anti-Tamper)", "msconfig.exe"),
        (AdminMmcRuleId, "Management Console (Anti-Tamper)", "mmc.exe")
    };

    private readonly SettingsStore _settingsStore;
    private readonly CredentialStore _credentialStore;
    private readonly IPasswordHasher _passwordHasher;
    private readonly SecretPolicyValidator _policyValidator;
    private readonly LockoutManager _lockoutManager;
    private readonly AuditLogger _auditLogger;
    private readonly ISystemLockProvider _systemLockProvider;
    private readonly IClock _clock;
    private readonly AppLockStore? _appLockStore;
    private readonly RecoveryKeyStore? _recoveryKeyStore;
    private readonly IntruderAlertStore? _intruderAlertStore;
    private readonly AppSessionTracker _appSessions;
    private readonly object _appRulesSync = new();
    private List<LockedAppRule>? _cachedAppRules;

    public LockCoordinator(
        SettingsStore settingsStore,
        CredentialStore credentialStore,
        IPasswordHasher passwordHasher,
        SecretPolicyValidator policyValidator,
        LockoutManager lockoutManager,
        AuditLogger auditLogger,
        ISystemLockProvider systemLockProvider,
        IClock clock,
        AppLockStore? appLockStore = null,
        RecoveryKeyStore? recoveryKeyStore = null,
        IntruderAlertStore? intruderAlertStore = null)
    {
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _credentialStore = credentialStore ?? throw new ArgumentNullException(nameof(credentialStore));
        _passwordHasher = passwordHasher ?? throw new ArgumentNullException(nameof(passwordHasher));
        _policyValidator = policyValidator ?? throw new ArgumentNullException(nameof(policyValidator));
        _lockoutManager = lockoutManager ?? throw new ArgumentNullException(nameof(lockoutManager));
        _auditLogger = auditLogger ?? throw new ArgumentNullException(nameof(auditLogger));
        _systemLockProvider = systemLockProvider ?? throw new ArgumentNullException(nameof(systemLockProvider));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _appLockStore = appLockStore;
        _recoveryKeyStore = recoveryKeyStore;
        _intruderAlertStore = intruderAlertStore;
        _appSessions = new AppSessionTracker(_clock);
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
            if (locked && settings.RelockAppsOnScreenLock)
            {
                RelockAllApps("Screen locked");
            }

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

            if (settings.RelockAppsOnScreenLock)
            {
                RelockAllApps("Screen locked");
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

        if (settings.RelockAppsOnScreenLock)
        {
            RelockAllApps("Screen locked");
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

    public AppLockRuleSnapshot GetAppLockRules()
    {
        lock (_appRulesSync)
        {
            if (_cachedAppRules is not null)
            {
                return new AppLockRuleSnapshot(_cachedAppRules.ToArray(), false);
            }

            if (_appLockStore is null)
            {
                _cachedAppRules = new List<LockedAppRule>();
                return new AppLockRuleSnapshot(Array.Empty<LockedAppRule>(), false);
            }

            try
            {
                _cachedAppRules = _appLockStore.LoadAll().ToList();
                return new AppLockRuleSnapshot(_cachedAppRules.ToArray(), false);
            }
            catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
            {
                _auditLogger.Log(
                    AuditEventType.TamperDetected,
                    "AppLockStore",
                    "App-lock rules envelope failed DPAPI or structural verification.");
                _cachedAppRules = new List<LockedAppRule>();
                return new AppLockRuleSnapshot(Array.Empty<LockedAppRule>(), true);
            }
        }
    }

    public AppLockMutationResult SetAppLockRule(
        InstalledAppInfo app,
        bool isLocked,
        AppGuardAction guardAction = AppGuardAction.MinimizeAndPrompt,
        bool relockOnExit = true,
        int? unlockGraceMinutes = null,
        bool? scheduleEnabled = null,
        string? scheduleStartTime = null,
        string? scheduleEndTime = null,
        int? scheduleDaysMask = null,
        string? windowTitleKeywords = null)
    {
        ArgumentNullException.ThrowIfNull(app);

        string exePath = AppPathNormalizer.NormalizePath(app.ExecutablePath);
        string exeName = AppPathNormalizer.ExtractExecutableName(
            string.IsNullOrEmpty(app.ExecutableName) ? app.ExecutablePath : app.ExecutableName);

        if (string.IsNullOrEmpty(exePath) && string.IsNullOrEmpty(exeName))
        {
            return new AppLockMutationResult(false, null, "Selected application has no valid executable path or filename.");
        }

        if (AppPathNormalizer.IsProtectedSystemProcess(exeName))
        {
            return new AppLockMutationResult(
                false,
                null,
                $"'{exeName}' is a critical Windows system process and cannot be locked.");
        }

        if (scheduleEnabled == true)
        {
            if (!AppScheduleEvaluator.TryParseTime(scheduleStartTime, out _) ||
                !AppScheduleEvaluator.TryParseTime(scheduleEndTime, out _))
            {
                return new AppLockMutationResult(false, null, "Schedule start and end times must use HH:mm (24-hour) format.");
            }
        }

        string id = string.IsNullOrWhiteSpace(app.Id)
            ? AppPathNormalizer.BuildCanonicalId(exePath, exeName, app.DisplayName)
            : app.Id;
        int effectiveGrace = Math.Clamp(unlockGraceMinutes ?? _settingsStore.Load().DefaultAppUnlockMinutes, 0, 1440);
        DateTimeOffset now = _clock.UtcNow;

        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();
            int idx = FindRuleIndexUnsafe(id, exePath, exeName);

            if (!isLocked)
            {
                if (idx >= 0)
                {
                    LockedAppRule removed = _cachedAppRules![idx];
                    _cachedAppRules.RemoveAt(idx);
                    SaveAppRulesUnsafe();
                    _appSessions.RevokeUnlock(removed.Id);
                    _auditLogger.Log(
                        AuditEventType.AppLockRuleRemoved,
                        "AppGuard",
                        $"Unlocked and removed protection rule for {removed.DisplayName} ({removed.ExecutableName}).");
                    return new AppLockMutationResult(true, removed with { IsLocked = false });
                }

                return new AppLockMutationResult(true);
            }

            LockedAppRule? prev = idx >= 0 ? _cachedAppRules![idx] : null;
            bool effSchedEnabled = scheduleEnabled ?? prev?.ScheduleEnabled ?? false;
            string effStart = !string.IsNullOrWhiteSpace(scheduleStartTime)
                ? scheduleStartTime.Trim()
                : (prev?.ScheduleStartTime ?? "09:00");
            string effEnd = !string.IsNullOrWhiteSpace(scheduleEndTime)
                ? scheduleEndTime.Trim()
                : (prev?.ScheduleEndTime ?? "17:00");
            int effDays = scheduleDaysMask ?? prev?.ScheduleDaysMask ?? AppScheduleEvaluator.AllDaysMask;
            string effKeywords = windowTitleKeywords is not null
                ? windowTitleKeywords.Trim()
                : (prev?.WindowTitleKeywords ?? string.Empty);

            LockedAppRule updated = prev is not null
                ? prev with
                {
                    DisplayName = string.IsNullOrWhiteSpace(app.DisplayName) ? prev.DisplayName : app.DisplayName,
                    ExecutablePath = string.IsNullOrEmpty(exePath) ? prev.ExecutablePath : exePath,
                    ExecutableName = string.IsNullOrEmpty(exeName) ? prev.ExecutableName : exeName,
                    Publisher = string.IsNullOrWhiteSpace(app.Publisher) ? prev.Publisher : app.Publisher,
                    Category = app.Category == AppCategory.Other ? prev.Category : app.Category,
                    IsLocked = true,
                    GuardAction = guardAction,
                    RelockOnExit = relockOnExit,
                    UnlockGraceMinutes = effectiveGrace,
                    ScheduleEnabled = effSchedEnabled,
                    ScheduleStartTime = effStart,
                    ScheduleEndTime = effEnd,
                    ScheduleDaysMask = effDays,
                    WindowTitleKeywords = effKeywords
                }
                : new LockedAppRule
                {
                    Id = id,
                    DisplayName = string.IsNullOrWhiteSpace(app.DisplayName) ? exeName : app.DisplayName,
                    ExecutablePath = exePath,
                    ExecutableName = exeName,
                    Publisher = app.Publisher ?? string.Empty,
                    Category = app.Category,
                    IsLocked = true,
                    GuardAction = guardAction,
                    RelockOnExit = relockOnExit,
                    UnlockGraceMinutes = effectiveGrace,
                    ScheduleEnabled = effSchedEnabled,
                    ScheduleStartTime = effStart,
                    ScheduleEndTime = effEnd,
                    ScheduleDaysMask = effDays,
                    WindowTitleKeywords = effKeywords,
                    AddedUtc = now,
                    BlockedCount = 0
                };

            if (idx >= 0)
            {
                _cachedAppRules![idx] = updated;
            }
            else
            {
                _cachedAppRules!.Add(updated);
            }

            SaveAppRulesUnsafe();
            _appSessions.RevokeUnlock(updated.Id);
            _auditLogger.Log(
                AuditEventType.AppLockRuleAdded,
                guardAction.ToString(),
                $"Locked application: {updated.DisplayName} ({updated.ExecutableName}, Grace={updated.UnlockGraceMinutes}m, Schedule={(updated.ScheduleEnabled ? AppScheduleEvaluator.FormatScheduleSummary(updated) : "Always")}).");

            return new AppLockMutationResult(true, updated);
        }
    }

    public AppLockMutationResult SetTitleKeywordRule(
        string displayName,
        string keywords,
        AppGuardAction guardAction = AppGuardAction.MinimizeAndPrompt,
        int? unlockGraceMinutes = null)
    {
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return new AppLockMutationResult(false, null, "Rule name cannot be empty.");
        }

        IReadOnlyList<string> parsed = WindowTitleMatcher.ParseKeywords(keywords);
        if (parsed.Count == 0)
        {
            return new AppLockMutationResult(false, null, "Enter at least one window title or website keyword.");
        }

        string cleanName = displayName.Trim();
        string slug = new string(cleanName.ToLowerInvariant().Where(c => char.IsLetterOrDigit(c) || c == '-').ToArray());
        if (string.IsNullOrWhiteSpace(slug))
        {
            slug = Guid.NewGuid().ToString("N")[..8];
        }

        string id = $"title:{slug}";
        int effectiveGrace = Math.Clamp(unlockGraceMinutes ?? _settingsStore.Load().DefaultAppUnlockMinutes, 0, 1440);
        DateTimeOffset now = _clock.UtcNow;

        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();
            int idx = _cachedAppRules!.FindIndex(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
            LockedAppRule? prev = idx >= 0 ? _cachedAppRules[idx] : null;
            string joinedKeywords = string.Join(", ", parsed);

            LockedAppRule rule = prev is not null
                ? prev with
                {
                    DisplayName = cleanName,
                    IsLocked = true,
                    GuardAction = guardAction,
                    UnlockGraceMinutes = effectiveGrace,
                    WindowTitleKeywords = joinedKeywords
                }
                : new LockedAppRule
                {
                    Id = id,
                    DisplayName = cleanName,
                    ExecutablePath = string.Empty,
                    ExecutableName = string.Empty,
                    Publisher = "Window Title Guard",
                    Category = AppCategory.Browser,
                    IsLocked = true,
                    GuardAction = guardAction,
                    RelockOnExit = true,
                    UnlockGraceMinutes = effectiveGrace,
                    WindowTitleKeywords = joinedKeywords,
                    AddedUtc = now,
                    BlockedCount = 0
                };

            if (idx >= 0) _cachedAppRules[idx] = rule;
            else _cachedAppRules.Add(rule);

            SaveAppRulesUnsafe();
            _appSessions.RevokeUnlock(rule.Id);
            _auditLogger.Log(
                AuditEventType.AppLockRuleAdded,
                guardAction.ToString(),
                $"Locked window/website keywords '{rule.DisplayName}' ({rule.WindowTitleKeywords}).");

            return new AppLockMutationResult(true, rule);
        }
    }

    public SettingsValidationResult SetActiveProfile(LockProfilePreset profile)
    {
        AppSettings current = _settingsStore.Load();
        AppSettings candidate = current with { ActiveProfile = profile };
        SettingsValidationResult validation = candidate.Validate();
        if (!validation.IsValid)
        {
            return validation;
        }

        _settingsStore.Save(validation.Normalized);
        if (profile != LockProfilePreset.Standard)
        {
            RelockAllApps($"Profile switched to {profile}");
        }

        _auditLogger.Log(
            AuditEventType.LockProfileChanged,
            profile.ToString(),
            $"Active privacy profile switched from {current.ActiveProfile} to {profile}.");

        return validation;
    }

    public LockedAppRule? FindMatchingLockedRule(string? executablePath, string? executableName = null, string? windowTitle = null)
    {
        string normPath = AppPathNormalizer.NormalizePath(executablePath);
        string normExe = AppPathNormalizer.ExtractExecutableName(
            string.IsNullOrEmpty(executableName) ? executablePath : executableName);

        if (AppPathNormalizer.IsProtectedSystemProcess(normExe))
        {
            return null;
        }

        DateTimeOffset localNow = _clock.UtcNow.ToLocalTime();
        AppSettings settings = _settingsStore.Load();

        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();

            if (!string.IsNullOrEmpty(normPath))
            {
                LockedAppRule? exact = _cachedAppRules!.FirstOrDefault(r =>
                    r.IsLocked &&
                    !string.IsNullOrEmpty(r.ExecutablePath) &&
                    string.Equals(r.ExecutablePath, normPath, StringComparison.OrdinalIgnoreCase) &&
                    AppScheduleEvaluator.IsRuleActiveAt(r, localNow) &&
                    WindowTitleMatcher.Matches(r, windowTitle));
                if (exact is not null)
                {
                    return exact;
                }
            }

            if (!string.IsNullOrEmpty(normExe))
            {
                LockedAppRule? byExe = _cachedAppRules!.FirstOrDefault(r =>
                    r.IsLocked &&
                    string.Equals(r.ExecutableName, normExe, StringComparison.OrdinalIgnoreCase) &&
                    (string.IsNullOrEmpty(r.ExecutablePath) || string.IsNullOrEmpty(normPath)) &&
                    AppScheduleEvaluator.IsRuleActiveAt(r, localNow) &&
                    WindowTitleMatcher.Matches(r, windowTitle));
                if (byExe is not null)
                {
                    return byExe;
                }
            }

            // Standalone window title / website keyword rules
            if (!string.IsNullOrWhiteSpace(windowTitle))
            {
                LockedAppRule? titleRule = _cachedAppRules!.FirstOrDefault(r =>
                    r.IsLocked &&
                    string.IsNullOrEmpty(r.ExecutablePath) &&
                    string.IsNullOrEmpty(r.ExecutableName) &&
                    !string.IsNullOrWhiteSpace(r.WindowTitleKeywords) &&
                    AppScheduleEvaluator.IsRuleActiveAt(r, localNow) &&
                    WindowTitleMatcher.Matches(r, windowTitle));
                if (titleRule is not null)
                {
                    return titleRule;
                }
            }

            // Active quick privacy preset profile rules (GuestMode / WorkFocus)
            if (!string.IsNullOrEmpty(normExe) && settings.ActiveProfile != LockProfilePreset.Standard)
            {
                AppCategory cat = AppCategoryClassifier.Classify(Path.GetFileNameWithoutExtension(normExe), normExe, null);
                if (settings.ActiveProfile == LockProfilePreset.GuestMode &&
                    cat is AppCategory.Browser or AppCategory.Messaging or AppCategory.Productivity)
                {
                    return BuildProfileRule($"profile:guest:{normExe}", $"{Path.GetFileNameWithoutExtension(normExe)} (Guest Mode)", normExe, normPath, cat);
                }

                if (settings.ActiveProfile == LockProfilePreset.WorkFocus &&
                    cat is AppCategory.Gaming or AppCategory.Media)
                {
                    return BuildProfileRule($"profile:focus:{normExe}", $"{Path.GetFileNameWithoutExtension(normExe)} (Work Focus)", normExe, normPath, cat);
                }
            }

            bool hasProtectionActive = _cachedAppRules!.Any(r => r.IsLocked) ||
                                       HasValidCustomCredential() ||
                                       settings.ActiveProfile != LockProfilePreset.Standard;

            if (settings.ProtectSystemAdminTools && hasProtectionActive)
            {
                if (string.Equals(normExe, "taskmgr.exe", StringComparison.OrdinalIgnoreCase))
                {
                    return BuildAdminToolRule(AdminTaskMgrRuleId, "Task Manager (Anti-Tamper)", "taskmgr.exe", normPath);
                }

                if (string.Equals(normExe, "regedit.exe", StringComparison.OrdinalIgnoreCase))
                {
                    return BuildAdminToolRule(AdminRegeditRuleId, "Registry Editor (Anti-Tamper)", "regedit.exe", normPath);
                }
            }

            if (settings.ProtectCommandShells && hasProtectionActive && !string.IsNullOrEmpty(normExe))
            {
                foreach (var tool in CommandShellTools)
                {
                    if (string.Equals(normExe, tool.ExeName, StringComparison.OrdinalIgnoreCase))
                    {
                        return BuildAdminToolRule(tool.RuleId, tool.DisplayName, tool.ExeName, normPath);
                    }
                }
            }

            return null;
        }
    }

    public IReadOnlyList<LockedAppRule> GetEffectiveEnforcedRules()
    {
        DateTimeOffset localNow = _clock.UtcNow.ToLocalTime();
        AppSettings settings = _settingsStore.Load();

        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();
            var list = _cachedAppRules!
                .Where(r => AppScheduleEvaluator.IsRuleActiveAt(r, localNow))
                .ToList();

            bool hasProtectionActive = list.Count > 0 ||
                                       HasValidCustomCredential() ||
                                       settings.ActiveProfile != LockProfilePreset.Standard;

            if (settings.ProtectSystemAdminTools && hasProtectionActive)
            {
                if (!list.Any(r => string.Equals(r.ExecutableName, "taskmgr.exe", StringComparison.OrdinalIgnoreCase)))
                {
                    list.Add(BuildAdminToolRule(AdminTaskMgrRuleId, "Task Manager (Anti-Tamper)", "taskmgr.exe", string.Empty));
                }

                if (!list.Any(r => string.Equals(r.ExecutableName, "regedit.exe", StringComparison.OrdinalIgnoreCase)))
                {
                    list.Add(BuildAdminToolRule(AdminRegeditRuleId, "Registry Editor (Anti-Tamper)", "regedit.exe", string.Empty));
                }
            }

            if (settings.ProtectCommandShells && hasProtectionActive)
            {
                foreach (var tool in CommandShellTools)
                {
                    if (!list.Any(r => string.Equals(r.ExecutableName, tool.ExeName, StringComparison.OrdinalIgnoreCase)))
                    {
                        list.Add(BuildAdminToolRule(tool.RuleId, tool.DisplayName, tool.ExeName, string.Empty));
                    }
                }
            }

            return list;
        }
    }

    public bool IsAppTemporarilyUnlocked(string ruleId, IReadOnlyCollection<int>? activeProcessIds = null)
        => _appSessions.IsUnlocked(ruleId, activeProcessIds);

    public IReadOnlyCollection<string> GetTemporarilyUnlockedAppIds()
        => _appSessions.GetUnlockedRuleIds();

    public void GrantTemporaryAppUnlock(string ruleId, string method, int? processId = null)
    {
        LockedAppRule? rule;
        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();
            rule = _cachedAppRules!.FirstOrDefault(r => string.Equals(r.Id, ruleId, StringComparison.OrdinalIgnoreCase));
        }

        if (rule is null)
        {
            if (TryResolveSyntheticRule(ruleId, out LockedAppRule? synthetic))
            {
                rule = synthetic;
            }
            else
            {
                return;
            }
        }

        int grace = rule!.UnlockGraceMinutes > 0
            ? rule.UnlockGraceMinutes
            : _settingsStore.Load().DefaultAppUnlockMinutes;

        _appSessions.GrantUnlock(rule.Id, grace, rule.RelockOnExit, processId);
        _auditLogger.Log(
            AuditEventType.AppAccessUnlocked,
            method,
            $"Granted temporary access to {rule.DisplayName} ({(string.IsNullOrEmpty(rule.ExecutableName) ? rule.WindowTitleKeywords : rule.ExecutableName)}).");
    }

    public void RecordAppLaunchBlocked(string ruleId, string detail)
    {
        if (IsSyntheticRuleId(ruleId))
        {
            _auditLogger.Log(AuditEventType.AppLaunchBlocked, ruleId.StartsWith("profile:", StringComparison.OrdinalIgnoreCase) ? "ProfileGuard" : "AntiTamper", $"{ruleId}: {detail}");
            return;
        }

        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();
            int idx = _cachedAppRules!.FindIndex(r => string.Equals(r.Id, ruleId, StringComparison.OrdinalIgnoreCase));
            if (idx < 0)
            {
                return;
            }

            LockedAppRule updated = _cachedAppRules[idx] with
            {
                BlockedCount = _cachedAppRules[idx].BlockedCount + 1,
                LastBlockedUtc = _clock.UtcNow
            };
            _cachedAppRules[idx] = updated;
            SaveAppRulesUnsafe();

            _auditLogger.Log(
                AuditEventType.AppLaunchBlocked,
                updated.GuardAction.ToString(),
                $"{updated.DisplayName}: {detail}");
        }
    }

    public void RecordAppUnlockFailed(string ruleId, string detail)
    {
        LockedAppRule? rule;
        lock (_appRulesSync)
        {
            EnsureAppRulesLoadedUnsafe();
            rule = _cachedAppRules!.FirstOrDefault(r => string.Equals(r.Id, ruleId, StringComparison.OrdinalIgnoreCase));
        }

        string appName = rule?.DisplayName ?? ruleId;
        _auditLogger.Log(
            AuditEventType.AppAccessUnlockFailed,
            "AppGuard",
            $"{appName}: {detail}");
    }

    public void RelockApp(string ruleId)
    {
        _appSessions.RevokeUnlock(ruleId);
    }

    public int RelockAllApps(string reason = "Manual re-lock")
    {
        int count = _appSessions.RevokeAll();
        if (count > 0)
        {
            AuditEventType evt = reason.Contains("Boss-Key", StringComparison.OrdinalIgnoreCase)
                ? AuditEventType.BossKeyTriggered
                : (reason.Contains("Idle", StringComparison.OrdinalIgnoreCase)
                    ? AuditEventType.IdleRelockTriggered
                    : AuditEventType.AllAppsRelocked);
            _auditLogger.Log(
                evt,
                "AppGuard",
                $"{reason}: re-locked {count} temporarily unlocked app(s).");
        }

        return count;
    }

    public bool HasRecoveryKey() => _recoveryKeyStore?.HasRecoveryKey() == true;

    public RecoveryKeyGenerationResult GenerateRecoveryKey(
        ReadOnlySpan<char> currentSecret = default,
        bool currentUserVerifiedByWindowsHello = false)
    {
        if (_recoveryKeyStore is null)
        {
            return new RecoveryKeyGenerationResult(false, ErrorMessage: "Recovery key store is not configured.");
        }

        if (_credentialStore.HasCredential())
        {
            var status = GetCredentialStatus();
            if (!currentUserVerifiedByWindowsHello)
            {
                if (status.Tampered)
                {
                    return new RecoveryKeyGenerationResult(false, ErrorMessage: "Stored credential is tampered. Verify with Windows Hello first.");
                }

                if (currentSecret.IsEmpty)
                {
                    return new RecoveryKeyGenerationResult(false, ErrorMessage: "Verify your current PIN/password or Windows Hello before generating a recovery key.");
                }

                var verify = VerifyCustomSecret(currentSecret);
                if (!verify.Succeeded)
                {
                    return new RecoveryKeyGenerationResult(false, ErrorMessage: verify.Message);
                }
            }
        }

        string formatted = CreateFormattedRecoveryKey();
        string normalized = NormalizeRecoveryKey(formatted);
        CredentialRecord hashed = _passwordHasher.Hash(normalized.AsSpan(), CredentialKind.Password, _clock.UtcNow);
        _recoveryKeyStore.Save(hashed);
        _auditLogger.Log(AuditEventType.RecoveryKeyGenerated, "RecoveryKey", "Generated new 24-character portable recovery key.");

        return new RecoveryKeyGenerationResult(true, formatted);
    }

    public UnlockResult VerifyRecoveryKey(ReadOnlySpan<char> candidate)
    {
        if (_recoveryKeyStore is null || !_recoveryKeyStore.HasRecoveryKey())
        {
            return new UnlockResult(false, false, TimeSpan.Zero, 0, false, "No recovery key has been generated.");
        }

        AppSettings settings = _settingsStore.Load();
        LockoutStatus preStatus = _lockoutManager.GetStatus(settings);
        if (preStatus.IsLockedOut)
        {
            int sec = Math.Max(1, (int)Math.Ceiling(preStatus.Remaining.TotalSeconds));
            return new UnlockResult(false, true, preStatus.Remaining, preStatus.ConsecutiveFailures, preStatus.ShouldEscalateToNativeLock,
                $"Too many failed attempts. Try again in {sec}s.");
        }

        CredentialRecord? record;
        try
        {
            record = _recoveryKeyStore.Load();
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            _auditLogger.Log(AuditEventType.TamperDetected, "RecoveryKeyStore", "Recovery key store failed DPAPI verification.");
            return new UnlockResult(false, false, TimeSpan.Zero, preStatus.ConsecutiveFailures, false,
                "Stored recovery key failed integrity verification.");
        }

        if (record is null)
        {
            return new UnlockResult(false, false, TimeSpan.Zero, preStatus.ConsecutiveFailures, false, "No recovery key is configured.");
        }

        string normalized = NormalizeRecoveryKey(candidate);
        if (normalized.Length < 12)
        {
            return new UnlockResult(false, false, TimeSpan.Zero, preStatus.ConsecutiveFailures, false, "Enter your 24-character recovery key.");
        }

        if (_passwordHasher.Verify(normalized.AsSpan(), record))
        {
            _lockoutManager.RecordSuccess();
            _auditLogger.Log(AuditEventType.RecoveryKeyUsed, "RecoveryKey", "Verified identity using portable recovery key.");
            return new UnlockResult(true, false, TimeSpan.Zero, 0, false, "Recovery key verified.");
        }

        LockoutStatus postStatus = _lockoutManager.RecordFailure(settings);
        _auditLogger.Log(AuditEventType.UnlockFailed, "RecoveryKey", $"Invalid recovery key attempt #{postStatus.ConsecutiveFailures}.");
        return new UnlockResult(false, postStatus.IsLockedOut, postStatus.Remaining, postStatus.ConsecutiveFailures, false,
            "Invalid recovery key.");
    }

    public CredentialMutationResult ResetCredentialWithRecoveryKey(
        ReadOnlySpan<char> recoveryKey,
        ReadOnlySpan<char> newSecret,
        CredentialKind newKind)
    {
        UnlockResult keyCheck = VerifyRecoveryKey(recoveryKey);
        if (!keyCheck.Succeeded)
        {
            return new CredentialMutationResult(false, keyCheck.Message);
        }

        var validation = _policyValidator.Validate(newSecret, newKind);
        if (!validation.IsValid)
        {
            return new CredentialMutationResult(false, validation.ErrorMessage);
        }

        DateTimeOffset now = _clock.UtcNow;
        CredentialRecord hashed = _passwordHasher.Hash(newSecret, newKind, now);
        _credentialStore.Save(hashed with { CreatedUtc = now, UpdatedUtc = now });
        _lockoutManager.RecordSuccess();
        _auditLogger.Log(AuditEventType.CredentialChanged, newKind.ToString(), "Reset custom credential using portable recovery key.");
        return new CredentialMutationResult(true);
    }

    public bool ShouldTriggerIntruderAlert(int consecutiveFailures)
    {
        AppSettings settings = _settingsStore.Load();
        return settings.CaptureIntruderAlerts && consecutiveFailures >= settings.IntruderAlertThreshold;
    }

    public IntruderAlertRecord? RecordIntruderAlert(string target, string method, int failureCount, byte[]? jpegPhotoBytes = null)
    {
        if (_intruderAlertStore is null)
        {
            return null;
        }

        IntruderAlertRecord record = _intruderAlertStore.RecordAlert(
            _clock.UtcNow,
            target,
            method,
            failureCount,
            jpegPhotoBytes);

        _auditLogger.Log(
            AuditEventType.IntruderAlertRecorded,
            method,
            $"Intruder alert logged on {target} after {failureCount} failed attempt(s) (PhotoCaptured={record.HasPhoto}).");
        return record;
    }

    public IReadOnlyList<IntruderAlertRecord> GetIntruderAlerts()
    {
        if (_intruderAlertStore is null)
        {
            return Array.Empty<IntruderAlertRecord>();
        }

        try
        {
            return _intruderAlertStore.LoadAll();
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            _auditLogger.Log(AuditEventType.TamperDetected, "IntruderAlertStore", "Intruder alert store failed DPAPI verification.");
            return Array.Empty<IntruderAlertRecord>();
        }
    }

    public byte[]? GetIntruderPhotoBytes(string alertId)
    {
        if (_intruderAlertStore is null)
        {
            return null;
        }

        try
        {
            return _intruderAlertStore.LoadPhotoBytes(alertId);
        }
        catch
        {
            return null;
        }
    }

    public void ClearIntruderAlerts() => _intruderAlertStore?.ClearAll();

    private static LockedAppRule BuildAdminToolRule(string id, string displayName, string exeName, string exePath) => new()
    {
        Id = id,
        DisplayName = displayName,
        ExecutablePath = exePath,
        ExecutableName = exeName,
        Publisher = "Microsoft Windows",
        Category = AppCategory.Other,
        IsLocked = true,
        GuardAction = AppGuardAction.MinimizeAndPrompt,
        RelockOnExit = true,
        UnlockGraceMinutes = 5
    };

    private static LockedAppRule BuildProfileRule(string id, string displayName, string exeName, string exePath, AppCategory category) => new()
    {
        Id = id,
        DisplayName = displayName,
        ExecutablePath = exePath,
        ExecutableName = exeName,
        Publisher = "Active Privacy Profile",
        Category = category,
        IsLocked = true,
        GuardAction = AppGuardAction.MinimizeAndPrompt,
        RelockOnExit = true,
        UnlockGraceMinutes = 0
    };

    private static bool IsSyntheticRuleId(string ruleId)
        => ruleId.StartsWith("admin:", StringComparison.OrdinalIgnoreCase) ||
           ruleId.StartsWith("profile:", StringComparison.OrdinalIgnoreCase);

    private static bool TryResolveSyntheticRule(string ruleId, out LockedAppRule? rule)
    {
        if (string.Equals(ruleId, AdminTaskMgrRuleId, StringComparison.OrdinalIgnoreCase))
        {
            rule = BuildAdminToolRule(AdminTaskMgrRuleId, "Task Manager (Anti-Tamper)", "taskmgr.exe", string.Empty);
            return true;
        }

        if (string.Equals(ruleId, AdminRegeditRuleId, StringComparison.OrdinalIgnoreCase))
        {
            rule = BuildAdminToolRule(AdminRegeditRuleId, "Registry Editor (Anti-Tamper)", "regedit.exe", string.Empty);
            return true;
        }

        foreach (var tool in CommandShellTools)
        {
            if (string.Equals(ruleId, tool.RuleId, StringComparison.OrdinalIgnoreCase))
            {
                rule = BuildAdminToolRule(tool.RuleId, tool.DisplayName, tool.ExeName, string.Empty);
                return true;
            }
        }

        if (ruleId.StartsWith("profile:guest:", StringComparison.OrdinalIgnoreCase))
        {
            string exe = ruleId["profile:guest:".Length..];
            rule = BuildProfileRule(ruleId, $"{Path.GetFileNameWithoutExtension(exe)} (Guest Mode)", exe, string.Empty, AppCategory.Browser);
            return true;
        }

        if (ruleId.StartsWith("profile:focus:", StringComparison.OrdinalIgnoreCase))
        {
            string exe = ruleId["profile:focus:".Length..];
            rule = BuildProfileRule(ruleId, $"{Path.GetFileNameWithoutExtension(exe)} (Work Focus)", exe, string.Empty, AppCategory.Gaming);
            return true;
        }

        rule = null;
        return false;
    }

    private static string CreateFormattedRecoveryKey()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var chars = new char[29]; // 24 chars + 5 hyphens
        int outIdx = 0;
        for (int i = 0; i < 24; i++)
        {
            if (i > 0 && i % 4 == 0)
            {
                chars[outIdx++] = '-';
            }

            chars[outIdx++] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }

        return new string(chars);
    }

    private static string NormalizeRecoveryKey(ReadOnlySpan<char> raw)
    {
        var sb = new System.Text.StringBuilder(raw.Length);
        foreach (char ch in raw)
        {
            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(char.ToUpperInvariant(ch));
            }
        }

        return sb.ToString();
    }

    private void EnsureAppRulesLoadedUnsafe()
    {
        if (_cachedAppRules is not null)
        {
            return;
        }

        if (_appLockStore is null)
        {
            _cachedAppRules = new List<LockedAppRule>();
            return;
        }

        try
        {
            _cachedAppRules = _appLockStore.LoadAll().ToList();
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            _auditLogger.Log(
                AuditEventType.TamperDetected,
                "AppLockStore",
                "App-lock rules envelope failed DPAPI or structural verification.");
            _cachedAppRules = new List<LockedAppRule>();
        }
    }

    private void SaveAppRulesUnsafe()
    {
        if (_appLockStore is not null && _cachedAppRules is not null)
        {
            _appLockStore.SaveAll(_cachedAppRules);
        }
    }

    private int FindRuleIndexUnsafe(string id, string normPath, string normExe)
    {
        for (int i = 0; i < _cachedAppRules!.Count; i++)
        {
            LockedAppRule r = _cachedAppRules[i];
            if (string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }

            if (!string.IsNullOrEmpty(normPath) &&
                !string.IsNullOrEmpty(r.ExecutablePath) &&
                string.Equals(r.ExecutablePath, normPath, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }

            if (string.IsNullOrEmpty(normPath) &&
                string.IsNullOrEmpty(r.ExecutablePath) &&
                !string.IsNullOrEmpty(normExe) &&
                string.Equals(r.ExecutableName, normExe, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }
}
