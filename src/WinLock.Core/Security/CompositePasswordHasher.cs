using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// Hashes new secrets using a primary algorithm (Argon2id) while verifying stored records
/// across all supported algorithms (Argon2id and PBKDF2-SHA256).
/// </summary>
public sealed class CompositePasswordHasher : IPasswordHasher
{
    private readonly IPasswordHasher _primary;
    private readonly Dictionary<string, IPasswordHasher> _verifiers;

    public CompositePasswordHasher()
        : this(new Argon2idPasswordHasher(), new IPasswordHasher[] { new Pbkdf2PasswordHasher() })
    {
    }

    public CompositePasswordHasher(IPasswordHasher primary, IEnumerable<IPasswordHasher>? additionalVerifiers = null)
    {
        _primary = primary ?? throw new ArgumentNullException(nameof(primary));
        _verifiers = new Dictionary<string, IPasswordHasher>(StringComparer.Ordinal)
        {
            [primary.AlgorithmId] = primary
        };

        if (additionalVerifiers is not null)
        {
            foreach (var verifier in additionalVerifiers)
            {
                _verifiers[verifier.AlgorithmId] = verifier;
            }
        }
    }

    public string AlgorithmId => _primary.AlgorithmId;

    public CredentialRecord Hash(ReadOnlySpan<char> secret, CredentialKind kind, DateTimeOffset nowUtc)
        => _primary.Hash(secret, kind, nowUtc);

    public bool Verify(ReadOnlySpan<char> secret, CredentialRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (!_verifiers.TryGetValue(record.Algorithm, out var hasher))
        {
            return false;
        }

        return hasher.Verify(secret, record);
    }
}
