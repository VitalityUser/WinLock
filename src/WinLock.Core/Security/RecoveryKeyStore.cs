using System.Security.Cryptography;
using System.Text.Json;
using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// Persists the Argon2id-hashed portable recovery key verifier encrypted via IDataProtector (DPAPI on Windows).
/// </summary>
public sealed class RecoveryKeyStore
{
    private const int EnvelopeVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _filePath;
    private readonly IDataProtector _protector;
    private readonly object _sync = new();

    public RecoveryKeyStore(string dataDirectory, IDataProtector protector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "recovery.dat");
    }

    public string FilePath => _filePath;

    public bool HasRecoveryKey()
    {
        lock (_sync)
        {
            return File.Exists(_filePath);
        }
    }

    public CredentialRecord? Load()
    {
        lock (_sync)
        {
            if (!File.Exists(_filePath))
            {
                return null;
            }

            byte[] ciphertext = File.ReadAllBytes(_filePath);
            byte[] plaintext = _protector.Unprotect(ciphertext);
            try
            {
                var envelope = JsonSerializer.Deserialize<RecoveryEnvelope>(plaintext, JsonOptions);
                if (envelope is null ||
                    envelope.FormatVersion != EnvelopeVersion ||
                    envelope.Record is null ||
                    string.IsNullOrWhiteSpace(envelope.Record.HashBase64))
                {
                    throw new InvalidDataException("Stored recovery key envelope is malformed.");
                }

                return envelope.Record;
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException("Stored recovery key envelope could not be parsed.", ex);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    public void Save(CredentialRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        lock (_sync)
        {
            var envelope = new RecoveryEnvelope(EnvelopeVersion, record);
            byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
            byte[]? ciphertext = null;
            string tempPath = Path.Combine(
                Path.GetDirectoryName(_filePath)!,
                $".recovery.{Guid.NewGuid():N}.tmp");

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
                    try { File.Delete(tempPath); } catch { /* ignore */ }
                }
            }
        }
    }

    public void Delete()
    {
        lock (_sync)
        {
            if (File.Exists(_filePath))
            {
                File.Delete(_filePath);
            }
        }
    }

    private sealed record RecoveryEnvelope(int FormatVersion, CredentialRecord Record);
}
