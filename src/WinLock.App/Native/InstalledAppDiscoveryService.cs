using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using WinLock.Core.Models;

namespace WinLock.App.Native;

public sealed record DiscoveredAppSnapshot(
    InstalledAppInfo Info,
    ImageSource? Icon,
    bool IsRunning,
    IReadOnlyList<int> RunningProcessIds);

/// <summary>
/// Discovers installed Windows applications (Start Menu, Uninstall registry, App Paths,
/// and running GUI processes) and caches their extracted icons for the dashboard UI.
/// </summary>
public sealed class InstalledAppDiscoveryService
{
    private static readonly string[] IgnoredExeSubstrings =
    {
        "unins", "uninstall", "setup", "installer", "msiexec", "updater", "update.exe",
        "crashreporter", "crashpad", "helper.exe", "elevate", "vc_redist", "vcredist"
    };

    private static readonly string[] IgnoredNameSubstrings =
    {
        "uninstall", "redistributable", "visual c++", "sdk", "windows app runtime",
        "webview2 runtime", "update for", "security update", "hotfix", "language pack"
    };

    private readonly ConcurrentDictionary<string, ImageSource?> _iconCache = new(StringComparer.OrdinalIgnoreCase);

    public Task<IReadOnlyList<DiscoveredAppSnapshot>> DiscoverAsync(IReadOnlyList<LockedAppRule> existingRules)
    {
        return Task.Run(() => DiscoverCore(existingRules));
    }

    public ImageSource? GetOrExtractIcon(string? executablePath, string? fallbackIconPath = null)
    {
        string? probePath = !string.IsNullOrWhiteSpace(executablePath) && File.Exists(executablePath)
            ? executablePath
            : (!string.IsNullOrWhiteSpace(fallbackIconPath) && File.Exists(fallbackIconPath) ? fallbackIconPath : null);

        if (string.IsNullOrWhiteSpace(probePath))
        {
            return null;
        }

        return _iconCache.GetOrAdd(probePath, ExtractFrozenIcon);
    }

    public static Dictionary<string, List<int>> GetRunningGuiProcessesByExePathOrName()
    {
        var map = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        int currentPid = Environment.ProcessId;

        foreach (Process proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id == currentPid || proc.MainWindowHandle == IntPtr.Zero)
                {
                    continue;
                }

                string? path = TryGetProcessPath(proc);
                if (string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                string normPath = AppPathNormalizer.NormalizePath(path);
                string exeName = AppPathNormalizer.ExtractExecutableName(path);
                if (AppPathNormalizer.IsProtectedSystemProcess(exeName))
                {
                    continue;
                }

                AddPid(map, normPath, proc.Id);
                if (!string.IsNullOrEmpty(exeName))
                {
                    AddPid(map, $"exe:{exeName}", proc.Id);
                }
            }
            catch
            {
                // Ignore inaccessible processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        return map;
    }

    private IReadOnlyList<DiscoveredAppSnapshot> DiscoverCore(IReadOnlyList<LockedAppRule> existingRules)
    {
        var appsById = new Dictionary<string, InstalledAppInfo>(StringComparer.OrdinalIgnoreCase);

        // 1. Start Menu shortcuts give the cleanest user-facing app names and launch targets.
        ScanStartMenuFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), appsById);
        ScanStartMenuFolder(Environment.GetFolderPath(Environment.SpecialFolder.Programs), appsById);

        // 2. App Paths registry entries.
        ScanAppPaths(RegistryHive.LocalMachine, RegistryView.Registry64, appsById);
        ScanAppPaths(RegistryHive.CurrentUser, RegistryView.Registry64, appsById);

        // 3. Installed Programs (Uninstall registry).
        ScanUninstallRegistry(RegistryHive.LocalMachine, RegistryView.Registry64, appsById);
        ScanUninstallRegistry(RegistryHive.LocalMachine, RegistryView.Registry32, appsById);
        ScanUninstallRegistry(RegistryHive.CurrentUser, RegistryView.Registry64, appsById);

        // 4. Merge currently running GUI processes (catches portable or Microsoft Store apps).
        var runningGuiByKey = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        int selfPid = Environment.ProcessId;
        foreach (Process proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id == selfPid || proc.MainWindowHandle == IntPtr.Zero)
                {
                    continue;
                }

                string? rawPath = TryGetProcessPath(proc);
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    continue;
                }

                string normPath = AppPathNormalizer.NormalizePath(rawPath);
                string exeName = AppPathNormalizer.ExtractExecutableName(rawPath);
                if (string.IsNullOrEmpty(exeName) || AppPathNormalizer.IsProtectedSystemProcess(exeName))
                {
                    continue;
                }

                AddPid(runningGuiByKey, normPath, proc.Id);
                AddPid(runningGuiByKey, $"exe:{exeName}", proc.Id);

                if (!appsById.ContainsKey(normPath))
                {
                    string title = !string.IsNullOrWhiteSpace(proc.MainWindowTitle)
                        ? CleanWindowTitleToAppName(proc.MainWindowTitle, exeName)
                        : Path.GetFileNameWithoutExtension(rawPath);

                    appsById[normPath] = new InstalledAppInfo
                    {
                        Id = normPath,
                        DisplayName = title,
                        ExecutablePath = rawPath,
                        ExecutableName = exeName,
                        Publisher = "Running Application",
                        Category = AppCategoryClassifier.Classify(title, exeName),
                        IconSourcePath = rawPath,
                        Source = "Running"
                    };
                }
            }
            catch
            {
                // Ignore protected system processes
            }
            finally
            {
                proc.Dispose();
            }
        }

        // 4b. Inspect ApplicationFrameHost windows to discover hosted UWP / MSIX Microsoft Store apps.
        NativeMethods.EnumWindows((hWnd, _) =>
        {
            try
            {
                if (!NativeMethods.IsWindowVisible(hWnd))
                {
                    return true;
                }

                int effectivePid = NativeMethods.TryResolveEffectiveProcessId(hWnd);
                if (effectivePid <= 0 || effectivePid == selfPid)
                {
                    return true;
                }

                string? rawPath = NativeMethods.TryGetProcessExecutablePath(effectivePid);
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    return true;
                }

                string normPath = AppPathNormalizer.NormalizePath(rawPath);
                string exeName = AppPathNormalizer.ExtractExecutableName(rawPath);
                if (string.IsNullOrEmpty(exeName) || AppPathNormalizer.IsProtectedSystemProcess(exeName))
                {
                    return true;
                }

                AddPid(runningGuiByKey, normPath, effectivePid);
                AddPid(runningGuiByKey, $"exe:{exeName}", effectivePid);

                if (!appsById.ContainsKey(normPath))
                {
                    string? wTitle = NativeMethods.TryGetWindowTitle(hWnd);
                    string title = !string.IsNullOrWhiteSpace(wTitle)
                        ? CleanWindowTitleToAppName(wTitle, exeName)
                        : Path.GetFileNameWithoutExtension(rawPath);

                    appsById[normPath] = new InstalledAppInfo
                    {
                        Id = normPath,
                        DisplayName = title,
                        ExecutablePath = rawPath,
                        ExecutableName = exeName,
                        Publisher = "Microsoft Store / Running App",
                        Category = AppCategoryClassifier.Classify(title, exeName),
                        IconSourcePath = rawPath,
                        Source = "Store/Running"
                    };
                }
            }
            catch
            {
                // Ignore protected Store host windows
            }

            return true;
        }, IntPtr.Zero);

        // 5. Ensure all existing locked rules remain visible even if temporarily uninstalled/moved.
        foreach (LockedAppRule rule in existingRules)
        {
            if (!appsById.ContainsKey(rule.Id))
            {
                appsById[rule.Id] = new InstalledAppInfo
                {
                    Id = rule.Id,
                    DisplayName = rule.DisplayName,
                    ExecutablePath = rule.ExecutablePath,
                    ExecutableName = rule.ExecutableName,
                    Publisher = string.IsNullOrWhiteSpace(rule.Publisher) ? "Custom Rule" : rule.Publisher,
                    Category = rule.Category,
                    IconSourcePath = File.Exists(rule.ExecutablePath) ? rule.ExecutablePath : null,
                    Source = "Custom"
                };
            }
        }

        var lockedIds = new HashSet<string>(
            existingRules.Where(r => r.IsLocked).Select(r => r.Id),
            StringComparer.OrdinalIgnoreCase);

        var snapshots = new List<DiscoveredAppSnapshot>(appsById.Count);
        foreach (InstalledAppInfo app in appsById.Values)
        {
            string normPath = AppPathNormalizer.NormalizePath(app.ExecutablePath);
            List<int> pids = new();
            if (!string.IsNullOrEmpty(normPath) && runningGuiByKey.TryGetValue(normPath, out var byPath))
            {
                pids.AddRange(byPath);
            }
            else if (!string.IsNullOrEmpty(app.ExecutableName) &&
                     runningGuiByKey.TryGetValue($"exe:{app.ExecutableName}", out var byExe))
            {
                pids.AddRange(byExe);
            }

            ImageSource? icon = GetOrExtractIcon(app.ExecutablePath, app.IconSourcePath);
            snapshots.Add(new DiscoveredAppSnapshot(
                app,
                icon,
                pids.Count > 0,
                pids.Distinct().ToArray()));
        }

        return snapshots
            .OrderByDescending(s => lockedIds.Contains(s.Info.Id))
            .ThenByDescending(s => s.IsRunning)
            .ThenBy(s => s.Info.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static void ScanStartMenuFolder(string? rootFolder, Dictionary<string, InstalledAppInfo> appsById)
    {
        if (string.IsNullOrWhiteSpace(rootFolder) || !Directory.Exists(rootFolder))
        {
            return;
        }

        IEnumerable<string> shortcutFiles;
        try
        {
            shortcutFiles = Directory.EnumerateFiles(rootFolder, "*.lnk", SearchOption.AllDirectories);
        }
        catch
        {
            return;
        }

        foreach (string lnkPath in shortcutFiles)
        {
            try
            {
                string shortcutName = Path.GetFileNameWithoutExtension(lnkPath).Trim();
                if (string.IsNullOrWhiteSpace(shortcutName) || IsIgnoredName(shortcutName))
                {
                    continue;
                }

                var (targetPath, iconPath) = ShellLinkResolver.ResolveShortcut(lnkPath);
                if (string.IsNullOrWhiteSpace(targetPath) ||
                    !targetPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(targetPath))
                {
                    continue;
                }

                string exeName = AppPathNormalizer.ExtractExecutableName(targetPath);
                if (IsIgnoredExe(exeName) || AppPathNormalizer.IsProtectedSystemProcess(exeName))
                {
                    continue;
                }

                string id = AppPathNormalizer.BuildCanonicalId(targetPath, exeName, shortcutName);
                if (appsById.ContainsKey(id))
                {
                    continue;
                }

                string? company = TryGetFileCompany(targetPath);
                appsById[id] = new InstalledAppInfo
                {
                    Id = id,
                    DisplayName = shortcutName,
                    ExecutablePath = targetPath,
                    ExecutableName = exeName,
                    Publisher = company ?? string.Empty,
                    InstallLocation = Path.GetDirectoryName(targetPath) ?? string.Empty,
                    IconSourcePath = CleanIconPath(iconPath) ?? targetPath,
                    Category = AppCategoryClassifier.Classify(shortcutName, exeName, company),
                    Source = "StartMenu"
                };
            }
            catch
            {
                // Skip unreadable shortcuts
            }
        }
    }

    private static void ScanAppPaths(RegistryHive hive, RegistryView view, Dictionary<string, InstalledAppInfo> appsById)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
            using RegistryKey? appPathsKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths");
            if (appPathsKey is null)
            {
                return;
            }

            foreach (string subName in appPathsKey.GetSubKeyNames())
            {
                if (!subName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                using RegistryKey? subKey = appPathsKey.OpenSubKey(subName);
                string? rawPath = subKey?.GetValue(null) as string;
                string? exePath = ExtractValidExePath(rawPath);
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    continue;
                }

                string exeName = AppPathNormalizer.ExtractExecutableName(exePath);
                if (IsIgnoredExe(exeName) || AppPathNormalizer.IsProtectedSystemProcess(exeName))
                {
                    continue;
                }

                string id = AppPathNormalizer.BuildCanonicalId(exePath, exeName);
                if (appsById.ContainsKey(id))
                {
                    continue;
                }

                string displayName = TryGetFileProductName(exePath) ?? Path.GetFileNameWithoutExtension(exePath);
                if (IsIgnoredName(displayName))
                {
                    continue;
                }

                string? company = TryGetFileCompany(exePath);
                appsById[id] = new InstalledAppInfo
                {
                    Id = id,
                    DisplayName = displayName,
                    ExecutablePath = exePath,
                    ExecutableName = exeName,
                    Publisher = company ?? string.Empty,
                    InstallLocation = Path.GetDirectoryName(exePath) ?? string.Empty,
                    IconSourcePath = exePath,
                    Category = AppCategoryClassifier.Classify(displayName, exeName, company),
                    Source = "AppPaths"
                };
            }
        }
        catch
        {
            // Ignore registry permission failures
        }
    }

    private static void ScanUninstallRegistry(RegistryHive hive, RegistryView view, Dictionary<string, InstalledAppInfo> appsById)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
            using RegistryKey? uninstallKey = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            if (uninstallKey is null)
            {
                return;
            }

            foreach (string subName in uninstallKey.GetSubKeyNames())
            {
                try
                {
                    using RegistryKey? sub = uninstallKey.OpenSubKey(subName);
                    if (sub is null)
                    {
                        continue;
                    }

                    object? sysComp = sub.GetValue("SystemComponent");
                    if (sysComp is int sc && sc == 1)
                    {
                        continue;
                    }

                    if (!string.IsNullOrWhiteSpace(sub.GetValue("ParentKeyName") as string))
                    {
                        continue;
                    }

                    string? displayName = (sub.GetValue("DisplayName") as string)?.Trim();
                    if (string.IsNullOrWhiteSpace(displayName) || IsIgnoredName(displayName))
                    {
                        continue;
                    }

                    string? displayIcon = sub.GetValue("DisplayIcon") as string;
                    string? installLocation = sub.GetValue("InstallLocation") as string;
                    string? publisher = (sub.GetValue("Publisher") as string)?.Trim() ?? string.Empty;
                    string? version = (sub.GetValue("DisplayVersion") as string)?.Trim() ?? string.Empty;

                    string? exePath = ResolveExecutableFromUninstallEntry(displayName, displayIcon, installLocation);
                    if (string.IsNullOrWhiteSpace(exePath))
                    {
                        continue;
                    }

                    string exeName = AppPathNormalizer.ExtractExecutableName(exePath);
                    if (IsIgnoredExe(exeName) || AppPathNormalizer.IsProtectedSystemProcess(exeName))
                    {
                        continue;
                    }

                    string id = AppPathNormalizer.BuildCanonicalId(exePath, exeName, displayName);
                    if (appsById.TryGetValue(id, out InstalledAppInfo? existing))
                    {
                        // Enrich StartMenu/AppPaths record with publisher/version from Uninstall registry
                        appsById[id] = existing with
                        {
                            Publisher = string.IsNullOrWhiteSpace(existing.Publisher) ? publisher : existing.Publisher,
                            Version = string.IsNullOrWhiteSpace(existing.Version) ? version : existing.Version
                        };
                        continue;
                    }

                    appsById[id] = new InstalledAppInfo
                    {
                        Id = id,
                        DisplayName = displayName,
                        ExecutablePath = exePath,
                        ExecutableName = exeName,
                        Publisher = publisher,
                        Version = version,
                        InstallLocation = installLocation ?? Path.GetDirectoryName(exePath) ?? string.Empty,
                        IconSourcePath = CleanIconPath(displayIcon) ?? exePath,
                        Category = AppCategoryClassifier.Classify(displayName, exeName, publisher),
                        Source = "Registry"
                    };
                }
                catch
                {
                    // Skip malformed entry
                }
            }
        }
        catch
        {
            // Ignore registry access failures
        }
    }

    private static string? ResolveExecutableFromUninstallEntry(string displayName, string? displayIcon, string? installLocation)
    {
        string? fromIcon = ExtractValidExePath(displayIcon);
        if (!string.IsNullOrWhiteSpace(fromIcon) &&
            !IsIgnoredExe(AppPathNormalizer.ExtractExecutableName(fromIcon)))
        {
            return fromIcon;
        }

        if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
        {
            try
            {
                string[] exes = Directory.GetFiles(installLocation, "*.exe", SearchOption.TopDirectoryOnly);
                string? matchingName = exes.FirstOrDefault(e =>
                {
                    string stem = Path.GetFileNameWithoutExtension(e);
                    return !IsIgnoredExe(Path.GetFileName(e)) &&
                           displayName.Contains(stem, StringComparison.OrdinalIgnoreCase);
                });

                if (matchingName is not null)
                {
                    return matchingName;
                }

                string? firstNonIgnored = exes.FirstOrDefault(e => !IsIgnoredExe(Path.GetFileName(e)));
                if (firstNonIgnored is not null)
                {
                    return firstNonIgnored;
                }
            }
            catch
            {
                // Ignore directory access issues
            }
        }

        return null;
    }

    private static string? ExtractValidExePath(string? rawValue)
    {
        string? cleaned = CleanIconPath(rawValue);
        if (!string.IsNullOrWhiteSpace(cleaned) &&
            cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(cleaned))
        {
            return cleaned;
        }

        return null;
    }

    private static string? CleanIconPath(string? rawValue)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return null;
        }

        string trimmed = Environment.ExpandEnvironmentVariables(rawValue.Trim());
        if (trimmed.StartsWith('"'))
        {
            int closing = trimmed.IndexOf('"', 1);
            if (closing > 1)
            {
                trimmed = trimmed[1..closing];
            }
        }
        else
        {
            int commaIdx = trimmed.LastIndexOf(',');
            if (commaIdx > 0 && commaIdx > trimmed.LastIndexOf('\\'))
            {
                trimmed = trimmed[..commaIdx];
            }
        }

        trimmed = trimmed.Trim().Trim('"');
        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    private static bool IsIgnoredExe(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return true;
        }

        string lower = exeName.ToLowerInvariant();
        foreach (string token in IgnoredExeSubstrings)
        {
            if (lower.Contains(token, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return lower is "cmd.exe" or "conhost.exe" or "powershell.exe" or "rundll32.exe" or "regsvr32.exe";
    }

    private static bool IsIgnoredName(string name)
    {
        string lower = name.ToLowerInvariant();
        foreach (string token in IgnoredNameSubstrings)
        {
            if (lower.Contains(token, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string? TryGetProcessPath(Process proc)
    {
        string? path = NativeMethods.TryGetProcessExecutablePath(proc.Id);
        if (!string.IsNullOrWhiteSpace(path))
        {
            return path;
        }

        try
        {
            return proc.MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryGetFileCompany(string exePath)
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(exePath);
            return string.IsNullOrWhiteSpace(info.CompanyName) ? null : info.CompanyName.Trim();
        }
        catch
        {
            return null;
        }
    }

    private static string? TryGetFileProductName(string exePath)
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(exePath);
            return string.IsNullOrWhiteSpace(info.ProductName) ? null : info.ProductName.Trim();
        }
        catch
        {
            return null;
        }
    }

    private static string CleanWindowTitleToAppName(string title, string exeName)
    {
        int dash = title.LastIndexOf(" - ", StringComparison.Ordinal);
        if (dash > 0 && dash + 3 < title.Length)
        {
            string tail = title[(dash + 3)..].Trim();
            if (tail.Length is >= 2 and <= 40)
            {
                return tail;
            }
        }

        return Path.GetFileNameWithoutExtension(exeName);
    }

    private static ImageSource? ExtractFrozenIcon(string exePath)
    {
        try
        {
            using System.Drawing.Icon? icon = System.Drawing.Icon.ExtractAssociatedIcon(exePath);
            if (icon is null)
            {
                return null;
            }

            BitmapSource src = Imaging.CreateBitmapSourceFromHIcon(
                icon.Handle,
                Int32Rect.Empty,
                BitmapSizeOptions.FromWidthAndHeight(36, 36));
            src.Freeze();
            return src;
        }
        catch
        {
            return null;
        }
    }

    private static void AddPid(Dictionary<string, List<int>> map, string key, int pid)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return;
        }

        if (!map.TryGetValue(key, out List<int>? list))
        {
            list = new List<int>(2);
            map[key] = list;
        }

        list.Add(pid);
    }
}
