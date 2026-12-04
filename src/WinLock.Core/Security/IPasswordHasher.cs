using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// Derives and verifies salted cryptographic password/PIN verifiers.
/// </summary>
public interface IPasswordHasher
{
    string AlgorithmId { get; }

    CredentialRecord Hash(ReadOnlySpan<char> secret, CredentialKind kind, DateTimeOffset nowUtc);

    bool Verify(ReadOnlySpan<char> secret, CredentialRecord record);
}
