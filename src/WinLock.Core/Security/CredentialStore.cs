using System.Security.Cryptography;
using System.Text.Json;
using WinLock.Core.Models;

namespace WinLock.Core.Security;

/// <summary>
/// Stores the hashed custom PIN/password verifier encrypted with IDataProtector (DPAPI on Windows).
/// </summary>
public sealed class CredentialStore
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

    public CredentialStore(string dataDirectory, IDataProtector protector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "credentials.dat");
    }

    public string FilePath => _filePath;

    public bool HasCredential()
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
                var envelope = JsonSerializer.Deserialize<CredentialEnvelope>(plaintext, JsonOptions);
                if (envelope is null ||
                    envelope.FormatVersion != EnvelopeVersion ||
                    envelope.Record is null ||
                    string.IsNullOrWhiteSpace(envelope.Record.Algorithm) ||
                    string.IsNullOrWhiteSpace(envelope.Record.SaltBase64) ||
                    string.IsNullOrWhiteSpace(envelope.Record.HashBase64))
                {
                    throw new InvalidDataException("Stored credential envelope is malformed.");
                }

                return envelope.Record;
            }
            catch (JsonException ex)
            {
                throw new InvalidDataException("Stored credential envelope could not be parsed.", ex);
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
            var envelope = new CredentialEnvelope(EnvelopeVersion, record);
            byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
            byte[]? ciphertext = null;
            string tempPath = Path.Combine(
                Path.GetDirectoryName(_filePath)!,
                $".credentials.{Guid.NewGuid():N}.tmp");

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

    private sealed record CredentialEnvelope(int FormatVersion, CredentialRecord Record);
}
