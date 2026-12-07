using System.Security.Cryptography;
using System.Text.Json;

namespace WinLock.Core.Security;

public sealed record IntruderAlertRecord
{
    public string Id { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string Target { get; init; } = string.Empty;
    public string Method { get; init; } = string.Empty;
    public int FailureCount { get; init; }
    public bool HasPhoto { get; init; }
    public string? EncryptedPhotoFileName { get; init; }
}

/// <summary>
/// Persists failed-attempt intruder alerts and optional DPAPI-encrypted webcam JPEG snapshots.
/// </summary>
public sealed class IntruderAlertStore
{
    private const int EnvelopeVersion = 1;
    private const int MaxStoredAlerts = 50;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _indexFilePath;
    private readonly string _photosDir;
    private readonly IDataProtector _protector;
    private readonly object _sync = new();

    public IntruderAlertStore(string dataDirectory, IDataProtector protector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        Directory.CreateDirectory(dataDirectory);
        _indexFilePath = Path.Combine(dataDirectory, "intruders.dat");
        _photosDir = Path.Combine(dataDirectory, "intruders");
        Directory.CreateDirectory(_photosDir);
    }

    public IReadOnlyList<IntruderAlertRecord> LoadAll()
    {
        lock (_sync)
        {
            return LoadAllUnsafe();
        }
    }

    public IntruderAlertRecord RecordAlert(
        DateTimeOffset timestampUtc,
        string target,
        string method,
        int failureCount,
        byte[]? jpegPhotoBytes = null)
    {
        lock (_sync)
        {
            List<IntruderAlertRecord> list = LoadAllSafeForAppendUnsafe();
            string id = Guid.NewGuid().ToString("N");
            string? photoFileName = null;
            bool hasPhoto = false;

            if (jpegPhotoBytes is { Length: > 0 })
            {
                photoFileName = $"{id}.wli";
                string photoPath = Path.Combine(_photosDir, photoFileName);
                byte[] encrypted = _protector.Protect(jpegPhotoBytes);
                try
                {
                    File.WriteAllBytes(photoPath, encrypted);
                    hasPhoto = true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encrypted);
                }
            }

            var record = new IntruderAlertRecord
            {
                Id = id,
                TimestampUtc = timestampUtc,
                Target = target ?? string.Empty,
                Method = method ?? string.Empty,
                FailureCount = failureCount,
                HasPhoto = hasPhoto,
                EncryptedPhotoFileName = photoFileName
            };

            list.Insert(0, record);

            while (list.Count > MaxStoredAlerts)
            {
                IntruderAlertRecord evicted = list[^1];
                list.RemoveAt(list.Count - 1);
                DeletePhotoFileUnsafe(evicted.EncryptedPhotoFileName);
            }

            SaveAllUnsafe(list);
            return record;
        }
    }

    public byte[]? LoadPhotoBytes(string alertId)
    {
        if (string.IsNullOrWhiteSpace(alertId))
        {
            return null;
        }

        lock (_sync)
        {
            var list = LoadAllUnsafe();
            IntruderAlertRecord? match = list.FirstOrDefault(a => string.Equals(a.Id, alertId, StringComparison.OrdinalIgnoreCase));
            if (match is null || !match.HasPhoto || string.IsNullOrWhiteSpace(match.EncryptedPhotoFileName))
            {
                return null;
            }

            string path = Path.Combine(_photosDir, match.EncryptedPhotoFileName);
            if (!File.Exists(path))
            {
                return null;
            }

            byte[] encrypted = File.ReadAllBytes(path);
            return _protector.Unprotect(encrypted);
        }
    }

    public void ClearAll()
    {
        lock (_sync)
        {
            if (File.Exists(_indexFilePath))
            {
                File.Delete(_indexFilePath);
            }

            if (Directory.Exists(_photosDir))
            {
                foreach (string file in Directory.GetFiles(_photosDir, "*.wli"))
                {
                    try { File.Delete(file); } catch { /* ignore */ }
                }
            }
        }
    }

    private List<IntruderAlertRecord> LoadAllUnsafe()
    {
        if (!File.Exists(_indexFilePath))
        {
            return new List<IntruderAlertRecord>();
        }

        byte[] ciphertext = File.ReadAllBytes(_indexFilePath);
        byte[] plaintext = _protector.Unprotect(ciphertext);
        try
        {
            var envelope = JsonSerializer.Deserialize<IntruderEnvelope>(plaintext, JsonOptions);
            if (envelope is null || envelope.FormatVersion != EnvelopeVersion || envelope.Alerts is null)
            {
                throw new InvalidDataException("Stored intruder alert index is malformed.");
            }

            return envelope.Alerts.ToList();
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Stored intruder alert index could not be parsed.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private List<IntruderAlertRecord> LoadAllSafeForAppendUnsafe()
    {
        try
        {
            return LoadAllUnsafe();
        }
        catch
        {
            return new List<IntruderAlertRecord>();
        }
    }

    private void SaveAllUnsafe(IReadOnlyList<IntruderAlertRecord> alerts)
    {
        var envelope = new IntruderEnvelope(EnvelopeVersion, alerts);
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(envelope, JsonOptions);
        byte[]? ciphertext = null;
        string tempPath = Path.Combine(
            Path.GetDirectoryName(_indexFilePath)!,
            $".intruders.{Guid.NewGuid():N}.tmp");

        try
        {
            ciphertext = _protector.Protect(plaintext);
            File.WriteAllBytes(tempPath, ciphertext);
            File.Move(tempPath, _indexFilePath, overwrite: true);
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

    private void DeletePhotoFileUnsafe(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return;
        }

        string path = Path.Combine(_photosDir, fileName);
        if (File.Exists(path))
        {
            try { File.Delete(path); } catch { /* ignore */ }
        }
    }

    private sealed record IntruderEnvelope(int FormatVersion, IReadOnlyList<IntruderAlertRecord> Alerts);
}
