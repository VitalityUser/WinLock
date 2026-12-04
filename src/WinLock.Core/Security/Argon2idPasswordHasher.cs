using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// Argon2id password/PIN hasher (RFC 9106 v1.3) backed by BouncyCastle.
/// </summary>
public sealed class Argon2idPasswordHasher : IPasswordHasher
{
    public const string Id = "argon2id-v1";
    public const int DefaultMemoryKiB = 65_536; // 64 MiB
    public const int DefaultIterations = 4;
    public const int DefaultParallelism = 2;
    public const int SaltSizeBytes = 16;
    public const int HashSizeBytes = 32;

    private const int MinMemoryKiB = 8;
    private const int MaxMemoryKiB = 524_288; // 512 MiB cap against DoS from tampered records
    private const int MaxIterations = 100;
    private const int MaxParallelism = 16;

    private readonly int _memoryKiB;
    private readonly int _iterations;
    private readonly int _parallelism;

    public Argon2idPasswordHasher(
        int memoryKiB = DefaultMemoryKiB,
        int iterations = DefaultIterations,
        int parallelism = DefaultParallelism)
    {
        if (memoryKiB is < MinMemoryKiB or > MaxMemoryKiB)
        {
            throw new ArgumentOutOfRangeException(nameof(memoryKiB));
        }

        if (iterations is < 1 or > MaxIterations)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations));
        }

        if (parallelism is < 1 or > MaxParallelism)
        {
            throw new ArgumentOutOfRangeException(nameof(parallelism));
        }

        _memoryKiB = memoryKiB;
        _iterations = iterations;
        _parallelism = parallelism;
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

            ComputeArgon2id(secretBytes, salt, _memoryKiB, _iterations, _parallelism, hash);

            return new CredentialRecord
            {
                Version = 1,
                Algorithm = AlgorithmId,
                Kind = kind,
                SaltBase64 = Convert.ToBase64String(salt),
                HashBase64 = Convert.ToBase64String(hash),
                MemoryKiB = _memoryKiB,
                Iterations = _iterations,
                Parallelism = _parallelism,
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

        if (record.MemoryKiB is < MinMemoryKiB or > MaxMemoryKiB ||
            record.Iterations is < 1 or > MaxIterations ||
            record.Parallelism is < 1 or > MaxParallelism)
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

            ComputeArgon2id(secretBytes, salt, record.MemoryKiB, record.Iterations, record.Parallelism, computedHash);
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

    private static void ComputeArgon2id(
        byte[] secretBytes,
        byte[] salt,
        int memoryKiB,
        int iterations,
        int parallelism,
        byte[] output)
    {
        var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithSalt(salt)
            .WithMemoryAsKB(memoryKiB)
            .WithIterations(iterations)
            .WithParallelism(parallelism)
            .Build();

        var generator = new Argon2BytesGenerator();
        generator.Init(parameters);
        generator.GenerateBytes(secretBytes, output);
    }
}
