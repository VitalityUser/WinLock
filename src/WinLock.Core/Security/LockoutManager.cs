using System.Security.Cryptography;
using System.Text.Json;
using WinLock.Core.Models;
using WinLock.Core.Services;

namespace WinLock.Core.Security;

public sealed record LockoutStatus(
    bool IsLockedOut,
    TimeSpan Remaining,
    int ConsecutiveFailures,
    bool ShouldEscalateToNativeLock,
    bool Tampered = false);

/// <summary>
/// Persists failed unlock attempts and enforces exponential backoff cooldowns
/// plus automatic escalation to native Windows Lock.
/// </summary>
public sealed class LockoutManager
{
    private const int StateVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _filePath;
    private readonly IDataProtector _protector;
    private readonly IClock _clock;
    private readonly object _sync = new();

    public LockoutManager(string dataDirectory, IDataProtector protector, IClock clock)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "lockout.dat");
    }

    public LockoutStatus GetStatus(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        lock (_sync)
        {
            var (state, tampered) = LoadStateUnsafe();
            if (tampered)
            {
                return new LockoutStatus(
                    IsLockedOut: true,
                    Remaining: TimeSpan.FromSeconds(settings.BaseLockoutSeconds),
                    ConsecutiveFailures: settings.MaxFailedAttemptsBeforeLockout,
                    ShouldEscalateToNativeLock: false,
                    Tampered: true);
            }

            DateTimeOffset now = _clock.UtcNow;
            TimeSpan remaining = state.LockoutUntilUtc.HasValue && state.LockoutUntilUtc.Value > now
                ? state.LockoutUntilUtc.Value - now
                : TimeSpan.Zero;

            bool shouldEscalate = state.ConsecutiveFailures >= settings.AutoEscalateToWindowsLockAttempts;

            return new LockoutStatus(
                IsLockedOut: remaining > TimeSpan.Zero,
                Remaining: remaining,
                ConsecutiveFailures: state.ConsecutiveFailures,
                ShouldEscalateToNativeLock: shouldEscalate,
                Tampered: false);
        }
    }

    public LockoutStatus RecordFailure(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        lock (_sync)
        {
            var (current, tampered) = LoadStateUnsafe();
            DateTimeOffset now = _clock.UtcNow;

            int baseFailures = tampered
                ? Math.Max(current.ConsecutiveFailures, settings.MaxFailedAttemptsBeforeLockout)
                : current.ConsecutiveFailures;

            int newFailures = checked(baseFailures + 1);
            DateTimeOffset? lockoutUntil = current.LockoutUntilUtc;

            if (newFailures >= settings.MaxFailedAttemptsBeforeLockout)
            {
                int exponent = Math.Min(newFailures - settings.MaxFailedAttemptsBeforeLockout, 20);
                double delaySeconds = settings.BaseLockoutSeconds * Math.Pow(2, exponent);
                long clampedSeconds = (long)Math.Min(settings.MaxLockoutSeconds, delaySeconds);
                DateTimeOffset candidateUntil = now.AddSeconds(clampedSeconds);
                if (!lockoutUntil.HasValue || candidateUntil > lockoutUntil.Value)
                {
                    lockoutUntil = candidateUntil;
                }
            }

            var updated = new LockoutState(StateVersion, newFailures, lockoutUntil, now);
            SaveStateUnsafe(updated);

            TimeSpan remaining = lockoutUntil.HasValue && lockoutUntil.Value > now
                ? lockoutUntil.Value - now
                : TimeSpan.Zero;

            return new LockoutStatus(
                IsLockedOut: remaining > TimeSpan.Zero,
                Remaining: remaining,
                ConsecutiveFailures: newFailures,
                ShouldEscalateToNativeLock: newFailures >= settings.AutoEscalateToWindowsLockAttempts,
                Tampered: tampered);
        }
    }

    public void RecordSuccess()
    {
        lock (_sync)
        {
            if (File.Exists(_filePath))
            {
                File.Delete(_filePath);
            }
        }
    }

    private (LockoutState State, bool Tampered) LoadStateUnsafe()
    {
        if (!File.Exists(_filePath))
        {
            return (new LockoutState(StateVersion, 0, null, null), false);
        }

        try
        {
            byte[] ciphertext = File.ReadAllBytes(_filePath);
            byte[] plaintext = _protector.Unprotect(ciphertext);
            try
            {
                var state = JsonSerializer.Deserialize<LockoutState>(plaintext, JsonOptions);
                if (state is null || state.Version != StateVersion || state.ConsecutiveFailures < 0)
                {
                    return (new LockoutState(StateVersion, 0, null, null), true);
                }

                return (state, false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or IOException)
        {
            return (new LockoutState(StateVersion, 0, null, null), true);
        }
    }

    private void SaveStateUnsafe(LockoutState state)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(state, JsonOptions);
        byte[]? ciphertext = null;
        string tempPath = Path.Combine(
            Path.GetDirectoryName(_filePath)!,
            $".lockout.{Guid.NewGuid():N}.tmp");

        try
        {
            ciphertext = _protector.Protect(plaintext);
            File.WriteAllBytes(tempPath, ciphertext);
            File.Move(tempPath, _filePath, overwrite: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (ciphertext is not null)
            {
                CryptographicOperations.ZeroMemory(ciphertext);
            }

            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* best-effort cleanup */ }
            }
        }
    }

    private sealed record LockoutState(
        int Version,
        int ConsecutiveFailures,
        DateTimeOffset? LockoutUntilUtc,
        DateTimeOffset? LastFailureUtc);
}
