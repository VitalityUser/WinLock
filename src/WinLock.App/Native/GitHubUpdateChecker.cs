using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;

namespace WinLock.App.Native;

public sealed record UpdateCheckResult(
    bool Succeeded,
    bool UpdateAvailable,
    string CurrentVersion,
    string? LatestVersion = null,
    string? ReleaseUrl = null,
    string? Sha256AssetUrl = null,
    string? ErrorMessage = null);

/// <summary>
/// Queries GitHub Releases to check for newer verified WinLock versions.
/// </summary>
public sealed class GitHubUpdateChecker
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/VitalityUser/WinLock/releases/latest";

    private static readonly HttpClient Client = CreateClient();

    private static HttpClient CreateClient()
    {
        var http = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(10)
        };
        http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("WinLock", "2.0.0"));
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return http;
    }

    public async Task<UpdateCheckResult> CheckForUpdateAsync(string currentVersion)
    {
        try
        {
            using HttpResponseMessage resp = await Client.GetAsync(LatestReleaseApiUrl).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(false, false, currentVersion,
                    ErrorMessage: $"GitHub returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).");
            }

            string json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;

            string rawTag = root.TryGetProperty("tag_name", out var tagProp) ? tagProp.GetString() ?? string.Empty : string.Empty;
            string htmlUrl = root.TryGetProperty("html_url", out var urlProp) ? urlProp.GetString() ?? "https://github.com/VitalityUser/WinLock/releases/latest" : "https://github.com/VitalityUser/WinLock/releases/latest";
            string latestClean = rawTag.Trim().TrimStart('v', 'V');

            string? shaUrl = null;
            if (root.TryGetProperty("assets", out var assetsProp) && assetsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement asset in assetsProp.EnumerateArray())
                {
                    string name = asset.TryGetProperty("name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
                    if (name.Contains("SHA256SUMS", StringComparison.OrdinalIgnoreCase))
                    {
                        shaUrl = asset.TryGetProperty("browser_download_url", out var d) ? d.GetString() : null;
                        break;
                    }
                }
            }

            bool newer = IsNewerVersion(currentVersion, latestClean);
            return new UpdateCheckResult(
                Succeeded: true,
                UpdateAvailable: newer,
                CurrentVersion: currentVersion,
                LatestVersion: string.IsNullOrWhiteSpace(latestClean) ? rawTag : latestClean,
                ReleaseUrl: htmlUrl,
                Sha256AssetUrl: shaUrl);
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(false, false, currentVersion, ErrorMessage: $"Update check failed: {ex.Message}");
        }
    }

    private static bool IsNewerVersion(string current, string latest)
    {
        if (Version.TryParse(current.TrimStart('v', 'V'), out Version? curVer) &&
            Version.TryParse(latest.TrimStart('v', 'V'), out Version? latVer))
        {
            return latVer > curVer;
        }

        return !string.IsNullOrWhiteSpace(latest) &&
               !string.Equals(current.TrimStart('v', 'V'), latest.TrimStart('v', 'V'), StringComparison.OrdinalIgnoreCase);
    }
}
