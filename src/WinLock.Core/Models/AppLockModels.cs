namespace WinLock.Core.Models;

/// <summary>
/// Action taken by the background privacy guard when a locked application is opened or brought to foreground.
/// </summary>
public enum AppGuardAction
{
    MinimizeAndPrompt = 0,
    TerminateAndPrompt = 1
}

/// <summary>
/// High-level application categories displayed in dashboard analytics and filters.
/// </summary>
public enum AppCategory
{
    Other = 0,
    Browser = 1,
    Messaging = 2,
    Media = 3,
    Productivity = 4,
    Developer = 5,
    Gaming = 6
}

/// <summary>
/// Represents an installed or running Windows application discovered on the machine.
/// </summary>
public sealed record InstalledAppInfo
{
    public string Id { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string ExecutableName { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public string? IconSourcePath { get; init; }
    public AppCategory Category { get; init; } = AppCategory.Other;
    public string Source { get; init; } = "Installed";
}

/// <summary>
/// Persisted per-application lock rule encrypted with IDataProtector (DPAPI on Windows).
/// </summary>
public sealed record LockedAppRule
{
    public string Id { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string ExecutableName { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public AppCategory Category { get; init; } = AppCategory.Other;
    public bool IsLocked { get; init; } = true;
    public AppGuardAction GuardAction { get; init; } = AppGuardAction.MinimizeAndPrompt;
    public bool RelockOnExit { get; init; } = true;
    public int UnlockGraceMinutes { get; init; } = 0;
    public DateTimeOffset AddedUtc { get; init; }
    public DateTimeOffset? LastBlockedUtc { get; init; }
    public long BlockedCount { get; init; }
}

/// <summary>
/// Normalization and safety helpers for Windows executable rules.
/// </summary>
public static class AppPathNormalizer
{
    private static readonly HashSet<string> CriticalSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "winlock.exe",
        "explorer.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "lsass.exe",
        "services.exe",
        "smss.exe",
        "dwm.exe",
        "conhost.exe",
        "svchost.exe",
        "sihost.exe",
        "fontdrvhost.exe",
        "audiodg.exe",
        "searchhost.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "applicationframehost.exe",
        "systemsettings.exe"
    };

    public static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return string.Empty;
        }

        try
        {
            return Path.GetFullPath(trimmed).TrimEnd('\\', '/').ToLowerInvariant();
        }
        catch
        {
            return trimmed.Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();
        }
    }

    public static string ExtractExecutableName(string? pathOrExe)
    {
        if (string.IsNullOrWhiteSpace(pathOrExe))
        {
            return string.Empty;
        }

        string cleaned = pathOrExe.Trim().Trim('"');
        try
        {
            string fileName = Path.GetFileName(cleaned);
            return fileName.ToLowerInvariant();
        }
        catch
        {
            return cleaned.ToLowerInvariant();
        }
    }

    public static string BuildCanonicalId(string? executablePath, string? executableName, string? displayName = null)
    {
        string normPath = NormalizePath(executablePath);
        if (!string.IsNullOrEmpty(normPath))
        {
            return normPath;
        }

        string normExe = ExtractExecutableName(executableName);
        if (!string.IsNullOrEmpty(normExe))
        {
            return $"exe:{normExe}";
        }

        string cleanName = (displayName ?? string.Empty).Trim().ToLowerInvariant();
        return string.IsNullOrEmpty(cleanName) ? Guid.NewGuid().ToString("N") : $"app:{cleanName}";
    }

    public static bool IsProtectedSystemProcess(string? pathOrExe)
    {
        string exeName = ExtractExecutableName(pathOrExe);
        return !string.IsNullOrEmpty(exeName) && CriticalSystemProcesses.Contains(exeName);
    }
}

/// <summary>
/// Heuristic classifier grouping installed Windows applications into dashboard categories.
/// </summary>
public static class AppCategoryClassifier
{
    public static AppCategory Classify(string? displayName, string? executableName, string? publisher = null)
    {
        string text = $"{displayName} {executableName} {publisher}".ToLowerInvariant();

        if (ContainsAny(text, "chrome", "msedge", "edge", "firefox", "brave", "opera", "vivaldi", "arc", "browser", "tor"))
        {
            return AppCategory.Browser;
        }

        if (ContainsAny(text, "whatsapp", "telegram", "discord", "slack", "teams", "signal", "zoom", "skype", "messenger", "thunderbird", "outlook", "mail"))
        {
            return AppCategory.Messaging;
        }

        if (ContainsAny(text, "code.exe", "visual studio", "devenv", "rider", "intellij", "pycharm", "webstorm", "git", "docker", "postman", "terminal", "powershell", "notepad++", "sublime", "cursor"))
        {
            return AppCategory.Developer;
        }

        if (ContainsAny(text, "spotify", "vlc", "obs", "audacity", "premiere", "photoshop", "gimp", "blender", "itunes", "foobar", "mpv", "plex"))
        {
            return AppCategory.Media;
        }

        if (ContainsAny(text, "steam", "epicgames", "battle.net", "riot", "valorant", "minecraft", "ubisoft", "origin", "gog galaxy", "roblox"))
        {
            return AppCategory.Gaming;
        }

        if (ContainsAny(text, "word", "excel", "powerpoint", "onenote", "notion", "obsidian", "acrobat", "foxit", "libreoffice", "1password", "bitwarden", "keepass", "dropbox", "onedrive"))
        {
            return AppCategory.Productivity;
        }

        return AppCategory.Other;
    }

    private static bool ContainsAny(string haystack, params string[] needles)
    {
        foreach (string needle in needles)
        {
            if (haystack.Contains(needle, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
