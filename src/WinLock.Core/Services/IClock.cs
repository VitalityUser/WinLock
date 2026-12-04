namespace WinLock.Core.Services;

/// <summary>
/// Abstraction over wall-clock UTC time to enable deterministic security testing.
/// </summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}
