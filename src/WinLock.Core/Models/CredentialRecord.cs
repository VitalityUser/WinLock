namespace WinLock.Core.Models;

/// <summary>
/// Serialized salted password/PIN verifier record stored encrypted under DPAPI.
/// </summary>
public sealed record CredentialRecord
{
    public int Version { get; init; } = 1;
    public string Algorithm { get; init; } = string.Empty;
    public CredentialKind Kind { get; init; }
    public string SaltBase64 { get; init; } = string.Empty;
    public string HashBase64 { get; init; } = string.Empty;
    public int MemoryKiB { get; init; }
    public int Iterations { get; init; }
    public int Parallelism { get; init; }
    public DateTimeOffset CreatedUtc { get; init; }
    public DateTimeOffset UpdatedUtc { get; init; }
}
