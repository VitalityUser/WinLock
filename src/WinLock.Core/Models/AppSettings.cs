namespace WinLock.Core.Models;

/// <summary>
/// Persisted application configuration and security policy thresholds.
/// </summary>
public sealed record AppSettings
{
    public int Version { get; init; } = 1;
    public LockMode LockMode { get; init; } = LockMode.Hybrid;
    public HotkeyBinding LockHotkey { get; init; } = HotkeyBinding.DefaultLock;
    public HotkeyBinding NativeLockHotkey { get; init; } = HotkeyBinding.DefaultNativeLock;

    public int MaxFailedAttemptsBeforeLockout { get; init; } = 5;
    public int AutoEscalateToWindowsLockAttempts { get; init; } = 10;
    public int BaseLockoutSeconds { get; init; } = 30;
    public int MaxLockoutSeconds { get; init; } = 900;

    public bool RequireAuthToExit { get; init; } = true;
    public bool RequireAuthForSettings { get; init; } = false;
    public bool StartWithWindows { get; init; } = false;
    public bool StartMinimizedToTray { get; init; } = false;
    public bool CoverAllMonitors { get; init; } = true;

    public bool AppGuardEnabled { get; init; } = true;
    public bool RequireAuthForAppChanges { get; init; } = true;
    public bool RelockAppsOnScreenLock { get; init; } = true;
    public int DefaultAppUnlockMinutes { get; init; } = 0;

    public static AppSettings CreateDefault() => new();

    /// <summary>
    /// Validates user-supplied settings and produces a normalized copy with safe bounds.
    /// </summary>
    public SettingsValidationResult Validate()
    {
        var errors = new List<string>();

        if (!Enum.IsDefined(LockMode))
        {
            errors.Add("Selected lock mode is invalid.");
        }

        var lockHotkey = LockHotkey ?? HotkeyBinding.DefaultLock;
        var nativeHotkey = NativeLockHotkey ?? HotkeyBinding.DefaultNativeLock;

        if (!lockHotkey.IsValid())
        {
            errors.Add("Quick Lock hotkey must include at least one modifier and a valid key (and cannot be Ctrl+Alt+Del).");
        }

        if (!nativeHotkey.IsValid())
        {
            errors.Add("Native Windows Lock hotkey must include at least one modifier and a valid key (and cannot be Ctrl+Alt+Del).");
        }

        if (lockHotkey.IsValid() && nativeHotkey.IsValid() &&
            lockHotkey.Modifiers == nativeHotkey.Modifiers &&
            lockHotkey.VirtualKey == nativeHotkey.VirtualKey)
        {
            errors.Add("Quick Lock hotkey and Native Windows Lock hotkey must be distinct.");
        }

        if (MaxFailedAttemptsBeforeLockout is < 1 or > 20)
        {
            errors.Add("Failed attempts before lockout must be between 1 and 20.");
        }

        if (AutoEscalateToWindowsLockAttempts < MaxFailedAttemptsBeforeLockout ||
            AutoEscalateToWindowsLockAttempts > 50)
        {
            errors.Add("Auto-escalate threshold must be >= lockout threshold and at most 50.");
        }

        if (BaseLockoutSeconds is < 5 or > 300)
        {
            errors.Add("Base lockout duration must be between 5 and 300 seconds.");
        }

        if (MaxLockoutSeconds < BaseLockoutSeconds || MaxLockoutSeconds > 86400)
        {
            errors.Add("Maximum lockout duration must be >= base lockout and at most 86400 seconds.");
        }

        if (DefaultAppUnlockMinutes is < 0 or > 1440)
        {
            errors.Add("Default app unlock grace period must be between 0 and 1440 minutes.");
        }

        var normalizedMaxAttempts = Math.Clamp(MaxFailedAttemptsBeforeLockout, 1, 20);
        var normalizedEscalate = Math.Clamp(AutoEscalateToWindowsLockAttempts, normalizedMaxAttempts, 50);
        var normalizedBaseLockout = Math.Clamp(BaseLockoutSeconds, 5, 300);
        var normalizedMaxLockout = Math.Clamp(MaxLockoutSeconds, normalizedBaseLockout, 86400);
        var normalizedUnlockMinutes = Math.Clamp(DefaultAppUnlockMinutes, 0, 1440);

        var normalized = this with
        {
            LockMode = Enum.IsDefined(LockMode) ? LockMode : LockMode.Hybrid,
            LockHotkey = lockHotkey.IsValid() ? lockHotkey : HotkeyBinding.DefaultLock,
            NativeLockHotkey = nativeHotkey.IsValid() ? nativeHotkey : HotkeyBinding.DefaultNativeLock,
            MaxFailedAttemptsBeforeLockout = normalizedMaxAttempts,
            AutoEscalateToWindowsLockAttempts = normalizedEscalate,
            BaseLockoutSeconds = normalizedBaseLockout,
            MaxLockoutSeconds = normalizedMaxLockout,
            DefaultAppUnlockMinutes = normalizedUnlockMinutes
        };

        return new SettingsValidationResult(errors.Count == 0, errors, normalized);
    }
}

public sealed record SettingsValidationResult(
    bool IsValid,
    IReadOnlyList<string> Errors,
    AppSettings Normalized);
