using System.Security.Cryptography;
using System.Text;
using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// PBKDF2-HMAC-SHA256 fallback/compatibility hasher.
/// </summary>
public sealed class Pbkdf2PasswordHasher : IPasswordHasher
{
    public const string Id = "pbkdf2-sha256-v1";
    public const int DefaultIterations = 600_000;
    public const int SaltSizeBytes = 16;
    public const int HashSizeBytes = 32;

    private const int MinIterations = 1_000;
    private const int MaxIterations = 5_000_000;

    private readonly int _iterations;

    public Pbkdf2PasswordHasher(int iterations = DefaultIterations)
    {
        if (iterations is < MinIterations or > MaxIterations)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations));
        }

        _iterations = iterations;
    }

    public string AlgorithmId => Id;

    public CredentialRecord Hash(ReadOnlySpan<char> secret, CredentialKind kind, DateTimeOffset nowUtc)
    {
        if (secret.IsEmpty)
        {
            throw new ArgumentException("Secret cannot be empty.", nameof(secret));
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[]? secretBytes = null;
        byte[] hash = new byte[HashSizeBytes];

        try
        {
            int byteCount = Encoding.UTF8.GetByteCount(secret);
            secretBytes = new byte[byteCount];
            Encoding.UTF8.GetBytes(secret, secretBytes);

            Rfc2898DeriveBytes.Pbkdf2(secretBytes, salt, hash, _iterations, HashAlgorithmName.SHA256);

            return new CredentialRecord
            {
                Version = 1,
                Algorithm = AlgorithmId,
                Kind = kind,
                SaltBase64 = Convert.ToBase64String(salt),
                HashBase64 = Convert.ToBase64String(hash),
                MemoryKiB = 0,
                Iterations = _iterations,
                Parallelism = 1,
                CreatedUtc = nowUtc,
                UpdatedUtc = nowUtc
            };
        }
        finally
        {
            if (secretBytes is not null)
            {
                CryptographicOperations.ZeroMemory(secretBytes);
            }
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    public bool Verify(ReadOnlySpan<char> secret, CredentialRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        if (secret.IsEmpty ||
            record.Version != 1 ||
            !string.Equals(record.Algorithm, AlgorithmId, StringComparison.Ordinal))
        {
            return false;
        }

        if (record.Iterations is < MinIterations or > MaxIterations)
        {
            return false;
        }

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(record.SaltBase64);
            expectedHash = Convert.FromBase64String(record.HashBase64);
        }
        catch (FormatException)
        {
            return false;
        }

        if (salt.Length is < 8 or > 64 || expectedHash.Length is < 16 or > 128)
        {
            return false;
        }

        byte[]? secretBytes = null;
        byte[] computedHash = new byte[expectedHash.Length];

        try
        {
            int byteCount = Encoding.UTF8.GetByteCount(secret);
            secretBytes = new byte[byteCount];
            Encoding.UTF8.GetBytes(secret, secretBytes);

            Rfc2898DeriveBytes.Pbkdf2(secretBytes, salt, computedHash, record.Iterations, HashAlgorithmName.SHA256);
            return CryptographicOperations.FixedTimeEquals(computedHash, expectedHash);
        }
        finally
        {
            if (secretBytes is not null)
            {
                CryptographicOperations.ZeroMemory(secretBytes);
            }
            CryptographicOperations.ZeroMemory(computedHash);
            CryptographicOperations.ZeroMemory(expectedHash);
            CryptographicOperations.ZeroMemory(salt);
        }
    }
}
