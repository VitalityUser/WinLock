using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WinLock.Core.Models;
using WinLock.Core.Services;

namespace WinLock.Core.Security;

/// <summary>
/// Thread-safe append-only JSONL security audit logger with SHA-256 hash chaining.
/// Never stores raw PINs or passwords.
/// </summary>
public sealed class AuditLogger
{
    public static readonly string GenesisPrevHash = new('0', 64);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly string _filePath;
    private readonly IClock _clock;
    private readonly object _sync = new();

    public AuditLogger(string dataDirectory, IClock clock)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "audit.jsonl");
    }

    public string FilePath => _filePath;

    public AuditEntry Log(AuditEventType eventType, string mode, string detail)
    {
        lock (_sync)
        {
            long nextSeq = 1;
            string prevHash = GenesisPrevHash;

            if (File.Exists(_filePath))
            {
                string? lastLine = null;
                long lineCount = 0;
                foreach (string rawLine in File.ReadLines(_filePath))
                {
                    if (string.IsNullOrWhiteSpace(rawLine))
                    {
                        continue;
                    }

                    lineCount++;
                    lastLine = rawLine;
                }

                if (lastLine is not null)
                {
                    try
                    {
                        var lastEntry = JsonSerializer.Deserialize<AuditEntry>(lastLine, JsonOptions);
                        if (lastEntry is not null && !string.IsNullOrWhiteSpace(lastEntry.EntryHash))
                        {
                            nextSeq = lastEntry.Sequence + 1;
                            prevHash = lastEntry.EntryHash;
                        }
                        else
                        {
                            nextSeq = lineCount + 1;
                        }
                    }
                    catch (JsonException)
                    {
                        nextSeq = lineCount + 1;
                    }
                }
            }

            string cleanMode = SanitizeField(mode);
            string cleanDetail = SanitizeField(detail);
            DateTimeOffset timestampUtc = _clock.UtcNow.ToUniversalTime();

            var draft = new AuditEntry
            {
                Sequence = nextSeq,
                TimestampUtc = timestampUtc,
                EventType = eventType,
                Mode = cleanMode,
                Detail = cleanDetail,
                PrevHash = prevHash,
                EntryHash = string.Empty
            };

            AuditEntry completed = draft with { EntryHash = ComputeEntryHash(draft) };
            string jsonLine = JsonSerializer.Serialize(completed, JsonOptions);
            File.AppendAllText(_filePath, jsonLine + Environment.NewLine, Encoding.UTF8);

            return completed;
        }
    }

    /// <summary>
    /// Returns up to <paramref name="maxCount"/> most recent audit entries ordered newest-first.
    /// </summary>
    public IReadOnlyList<AuditEntry> ReadRecent(int maxCount = 100)
    {
        if (maxCount <= 0)
        {
            return Array.Empty<AuditEntry>();
        }

        lock (_sync)
        {
            if (!File.Exists(_filePath))
            {
                return Array.Empty<AuditEntry>();
            }

            var entries = new List<AuditEntry>();
            foreach (string rawLine in File.ReadLines(_filePath))
            {
                if (string.IsNullOrWhiteSpace(rawLine))
                {
                    continue;
                }

                try
                {
                    var entry = JsonSerializer.Deserialize<AuditEntry>(rawLine, JsonOptions);
                    if (entry is not null)
                    {
                        entries.Add(entry);
                    }
                }
                catch (JsonException)
                {
                    // Skip unparseable lines in display view; VerifyChain reports tampering explicitly.
                }
            }

            entries.Reverse();
            if (entries.Count > maxCount)
            {
                return entries.Take(maxCount).ToArray();
            }

            return entries;
        }
    }

    public AuditVerificationResult VerifyChain()
    {
        lock (_sync)
        {
            if (!File.Exists(_filePath))
            {
                return new AuditVerificationResult(true, 0, null, null);
            }

            long expectedSeq = 1;
            string expectedPrevHash = GenesisPrevHash;
            int totalEntries = 0;

            foreach (string rawLine in File.ReadLines(_filePath))
            {
                if (string.IsNullOrWhiteSpace(rawLine))
                {
                    continue;
                }

                totalEntries++;
                AuditEntry? entry;
                try
                {
                    entry = JsonSerializer.Deserialize<AuditEntry>(rawLine, JsonOptions);
                }
                catch (JsonException)
                {
                    return new AuditVerificationResult(
                        false,
                        totalEntries,
                        expectedSeq,
                        $"Entry {expectedSeq} contains invalid JSON.");
                }

                if (entry is null)
                {
                    return new AuditVerificationResult(
                        false,
                        totalEntries,
                        expectedSeq,
                        $"Entry {expectedSeq} deserialized as null.");
                }

                if (entry.Sequence != expectedSeq)
                {
                    return new AuditVerificationResult(
                        false,
                        totalEntries,
                        expectedSeq,
                        $"Expected sequence {expectedSeq}, found {entry.Sequence} (possible deletion or reordering).");
                }

                if (!string.Equals(entry.PrevHash, expectedPrevHash, StringComparison.Ordinal))
                {
                    return new AuditVerificationResult(
                        false,
                        totalEntries,
                        entry.Sequence,
                        $"Previous-hash link broken at sequence {entry.Sequence}.");
                }

                string recomputed = ComputeEntryHash(entry);
                if (!string.Equals(entry.EntryHash, recomputed, StringComparison.Ordinal))
                {
                    return new AuditVerificationResult(
                        false,
                        totalEntries,
                        entry.Sequence,
                        $"Entry hash mismatch at sequence {entry.Sequence} (entry was modified).");
                }

                expectedPrevHash = entry.EntryHash;
                expectedSeq++;
            }

            return new AuditVerificationResult(true, totalEntries, null, null);
        }
    }

    public static string ComputeEntryHash(AuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        string ts = entry.TimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
        string payload = string.Join(
            '|',
            entry.Sequence.ToString(CultureInfo.InvariantCulture),
            ts,
            entry.EventType.ToString(),
            entry.Mode,
            entry.Detail,
            entry.PrevHash);

        byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexString(hashBytes).ToLowerInvariant();
    }

    private static string SanitizeField(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return value.Replace('\r', ' ').Replace('\n', ' ').Trim();
    }
}
