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
    public bool ScheduleEnabled { get; init; } = false;
    public string ScheduleStartTime { get; init; } = "09:00";
    public string ScheduleEndTime { get; init; } = "17:00";
    public int ScheduleDaysMask { get; init; } = 127;
    public string WindowTitleKeywords { get; init; } = string.Empty;
    public DateTimeOffset AddedUtc { get; init; }
    public DateTimeOffset? LastBlockedUtc { get; init; }
    public long BlockedCount { get; init; }
}

/// <summary>
/// Evaluates per-application time-window schedules (supporting same-day and overnight ranges).
/// </summary>
public static class AppScheduleEvaluator
{
    public const int AllDaysMask = 127; // Bits 0..6 correspond to DayOfWeek (Sunday=0..Saturday=6)

    public static bool IsDaySelected(int mask, DayOfWeek day)
        => (mask & (1 << (int)day)) != 0;

    public static int ToggleDay(int mask, DayOfWeek day, bool enabled)
    {
        int bit = 1 << (int)day;
        return enabled ? (mask | bit) : (mask & ~bit);
    }

    public static bool TryParseTime(string? value, out TimeSpan result)
    {
        if (!string.IsNullOrWhiteSpace(value) &&
            TimeSpan.TryParseExact(value.Trim(), new[] { @"hh\:mm", @"h\:mm" }, null, out result) &&
            result >= TimeSpan.Zero &&
            result < TimeSpan.FromDays(1))
        {
            return true;
        }

        result = TimeSpan.Zero;
        return false;
    }

    public static bool IsRuleActiveAt(LockedAppRule rule, DateTimeOffset localNow)
    {
        ArgumentNullException.ThrowIfNull(rule);

        if (!rule.IsLocked)
        {
            return false;
        }

        if (!rule.ScheduleEnabled)
        {
            return true;
        }

        int mask = rule.ScheduleDaysMask & AllDaysMask;
        if (mask == 0)
        {
            return false;
        }

        if (!TryParseTime(rule.ScheduleStartTime, out TimeSpan start) ||
            !TryParseTime(rule.ScheduleEndTime, out TimeSpan end))
        {
            // Fail closed if schedule strings are malformed.
            return true;
        }

        TimeSpan tod = localNow.TimeOfDay;
        if (start == end)
        {
            return IsDaySelected(mask, localNow.DayOfWeek);
        }

        if (start < end)
        {
            return IsDaySelected(mask, localNow.DayOfWeek) && tod >= start && tod < end;
        }

        // Overnight window (e.g. 22:00 -> 06:00)
        if (tod >= start && IsDaySelected(mask, localNow.DayOfWeek))
        {
            return true;
        }

        if (tod < end && IsDaySelected(mask, localNow.AddDays(-1).DayOfWeek))
        {
            return true;
        }

        return false;
    }

    public static string FormatScheduleSummary(LockedAppRule rule)
    {
        if (!rule.ScheduleEnabled)
        {
            return "Always active";
        }

        string start = string.IsNullOrWhiteSpace(rule.ScheduleStartTime) ? "09:00" : rule.ScheduleStartTime;
        string end = string.IsNullOrWhiteSpace(rule.ScheduleEndTime) ? "17:00" : rule.ScheduleEndTime;
        return $"{start}–{end}";
    }
}

/// <summary>
/// Matches comma- or semicolon-separated window title / website keywords against a foreground window title.
/// </summary>
public static class WindowTitleMatcher
{
    public static IReadOnlyList<string> ParseKeywords(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return Array.Empty<string>();
        }

        return raw
            .Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(k => !string.IsNullOrWhiteSpace(k))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static bool Matches(LockedAppRule rule, string? windowTitle)
    {
        ArgumentNullException.ThrowIfNull(rule);

        IReadOnlyList<string> keywords = ParseKeywords(rule.WindowTitleKeywords);
        if (keywords.Count == 0)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(windowTitle))
        {
            return false;
        }

        foreach (string kw in keywords)
        {
            if (windowTitle.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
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
