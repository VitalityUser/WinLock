namespace WinLock.Core.Models;

/// <summary>
/// Security-relevant lifecycle and authentication events recorded in the tamper-evident audit log.
/// </summary>
public enum AuditEventType
{
    AppStarted = 0,
    AppExited = 1,
    LockInitiated = 2,
    NativeLockTriggered = 3,
    UnlockSucceeded = 4,
    UnlockFailed = 5,
    LockoutTriggered = 6,
    AutoEscalatedToNativeLock = 7,
    CredentialConfigured = 8,
    CredentialChanged = 9,
    CredentialCleared = 10,
    SettingsUpdated = 11,
    WindowsHelloAttempted = 12,
    TamperDetected = 13,
    AppLockRuleAdded = 14,
    AppLockRuleRemoved = 15,
    AppLaunchBlocked = 16,
    AppAccessUnlocked = 17,
    AppAccessUnlockFailed = 18,
    AllAppsRelocked = 19,
    BossKeyTriggered = 20,
    IdleRelockTriggered = 21,
    IntruderAlertRecorded = 22,
    RecoveryKeyGenerated = 23,
    RecoveryKeyUsed = 24,
    VaultItemLocked = 25,
    VaultItemRestored = 26,
    AdminToolsGuardToggled = 27,
    VaultKeyBackedUp = 28,
    VaultKeyRestored = 29,
    VaultItemPreviewed = 30,
    LockProfileChanged = 31,
    WatchdogToggled = 32
}

/// <summary>
/// Single hash-chained audit record persisted as one JSON line in audit.jsonl.
/// </summary>
public sealed record AuditEntry
{
    public long Sequence { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }
    public AuditEventType EventType { get; init; }
    public string Mode { get; init; } = string.Empty;
    public string Detail { get; init; } = string.Empty;
    public string PrevHash { get; init; } = string.Empty;
    public string EntryHash { get; init; } = string.Empty;
}

/// <summary>
/// Result of verifying the SHA-256 hash chain across the entire audit log.
/// </summary>
public sealed record AuditVerificationResult(
    bool IsValid,
    int TotalEntries,
    long? FirstBrokenSequence,
    string? ErrorMessage);
