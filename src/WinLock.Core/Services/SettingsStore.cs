using System.Text.Json;
using System.Text.Json.Serialization;
using WinLock.Core.Models;

namespace WinLock.Core.Services;

/// <summary>
/// Atomically reads and persists non-secret application settings in settings.json.
/// </summary>
public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _filePath;
    private readonly object _sync = new();

    public SettingsStore(string dataDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        Directory.CreateDirectory(dataDirectory);
        _filePath = Path.Combine(dataDirectory, "settings.json");
    }

    public string FilePath => _filePath;

    public AppSettings Load()
    {
        lock (_sync)
        {
            if (!File.Exists(_filePath))
            {
                return AppSettings.CreateDefault();
            }

            try
            {
                string json = File.ReadAllText(_filePath);
                var parsed = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
                if (parsed is null)
                {
                    return AppSettings.CreateDefault();
                }

                return parsed.Validate().Normalized;
            }
            catch (Exception ex) when (ex is JsonException or IOException)
            {
                return AppSettings.CreateDefault();
            }
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        lock (_sync)
        {
            var normalized = settings.Validate().Normalized;
            string json = JsonSerializer.Serialize(normalized, JsonOptions);
            string tempPath = Path.Combine(
                Path.GetDirectoryName(_filePath)!,
                $".settings.{Guid.NewGuid():N}.tmp");

            try
            {
                File.WriteAllText(tempPath, json);
                File.Move(tempPath, _filePath, overwrite: true);
            }
            finally
            {
                if (File.Exists(tempPath))
                {
                    try { File.Delete(tempPath); } catch { /* best-effort cleanup */ }
                }
            }
        }
    }
}
