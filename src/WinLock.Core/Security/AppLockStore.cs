using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// Persists per-application lock rules encrypted and integrity-protected via IDataProtector (DPAPI on Windows).
/// </summary>
public sealed class AppLockStore
{
    private const int EnvelopeVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _filePath;
    private readonly IDataProtector _protector;
    private readonly object _sync = new();

    public AppLockStore(string dataDirectory, IDataProtector protector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "applocks.dat");
    }

    public string FilePath => _filePath;

    public IReadOnlyList<LockedAppRule> LoadAll()
    {
        lock (_sync)
        {
            if (!File.Exists(_filePath))
            {
                return Array.Empty<LockedAppRule>();
            }

            byte[] ciphertext = File.ReadAllBytes(_filePath);
            byte[] plaintext = _protector.Unprotect(ciphertext);
            try
            {
                var envelope = JsonSerializer.Deserialize<AppLockEnvelope>(plaintext, JsonOptions);
                if (envelope is null || envelope.FormatVersion != EnvelopeVersion || envelope.Rules is null)
                {
                    throw new InvalidDataException("Stored app-lock rules envelope is malformed.");
                }

                return envelope.Rules;
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException("Stored app-lock rules envelope could not be parsed.", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    public void SaveAll(IReadOnlyList<LockedAppRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        lock (_sync)
        {
            var envelope = new AppLockEnvelope(EnvelopeVersion, rules);
            byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
            byte[]? ciphertext = null;
            string tempPath = Path.Combine(
                Path.GetDirectoryName(_filePath)!,
                $".applocks.{Guid.NewGuid():N}.tmp");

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
    }

    private sealed record AppLockEnvelope(int FormatVersion, IReadOnlyList<LockedAppRule> Rules);
}
