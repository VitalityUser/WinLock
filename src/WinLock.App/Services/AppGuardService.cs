using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using WinLock.App.Native;
using WinLock.App.Views;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.App.Services;

/// <summary>
/// Monitors foreground windows, active window titles (browser tabs), UWP Store hosts,
/// and running processes in real time to enforce per-application &amp; keyword privacy locks.
/// </summary>
public sealed class AppGuardService : IDisposable
{
    private readonly LockCoordinator _coordinator;
    private readonly InstalledAppDiscoveryService _discoveryService;
    private readonly LockScreenManager _lockScreenManager;
    private readonly FileVaultService? _fileVaultService;
    private readonly DispatcherTimer _pollTimer;
    private readonly Dictionary<string, DateTime> _cancelDebounceUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<IntPtr>> _cloakedWindowsByRule = new(StringComparer.OrdinalIgnoreCase);

    private IntPtr _winEventHook;
    private IntPtr _titleChangeHook;
    private NativeMethods.WinEventDelegate? _winEventDelegate;
    private NativeMethods.WinEventDelegate? _titleEventDelegate;
    private bool _isPromptOpen;
    private bool _started;
    private bool _disposed;
    private bool _idleTriggeredForStretch;

    public event EventHandler? GuardActivityChanged;
    public event EventHandler? IdleScreenLockRequested;

    public AppGuardService(
        LockCoordinator coordinator,
        InstalledAppDiscoveryService discoveryService,
        LockScreenManager lockScreenManager,
        FileVaultService? fileVaultService = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _discoveryService = discoveryService ?? throw new ArgumentNullException(nameof(discoveryService));
        _lockScreenManager = lockScreenManager ?? throw new ArgumentNullException(nameof(lockScreenManager));
        _fileVaultService = fileVaultService;

        _pollTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(500)
        };
        _pollTimer.Tick += (_, _) => ScanAndEnforce();
    }

    public void Start()
    {
        if (_disposed || _started)
        {
            return;
        }

        _started = true;
        _winEventDelegate = OnForegroundChanged;
        _winEventHook = NativeMethods.SetWinEventHook(
            NativeMethods.EVENT_SYSTEM_FOREGROUND,
            NativeMethods.EVENT_SYSTEM_FOREGROUND,
            IntPtr.Zero,
            _winEventDelegate,
            0,
            0,
            NativeMethods.WINEVENT_OUTOFCONTEXT);

        _titleEventDelegate = OnForegroundTitleChanged;
        _titleChangeHook = NativeMethods.SetWinEventHook(
            NativeMethods.EVENT_OBJECT_NAMECHANGE,
            NativeMethods.EVENT_OBJECT_NAMECHANGE,
            IntPtr.Zero,
            _titleEventDelegate,
            0,
            0,
            NativeMethods.WINEVENT_OUTOFCONTEXT);

        _pollTimer.Start();
    }

    public void EnforceNow()
    {
        if (!_disposed && _started)
        {
            ScanAndEnforce();
        }
    }

    public int TriggerBossKeyPanic()
    {
        int relocked = _coordinator.RelockAllApps("Boss-Key panic");
        _fileVaultService?.CleanupAllPreviews();
        MinimizeAllLockedWindows();
        GuardActivityChanged?.Invoke(this, EventArgs.Empty);
        return relocked;
    }

    public void MinimizeAllLockedWindows()
    {
        AppSettings settings = _coordinator.GetSettings();
        IReadOnlyList<LockedAppRule> lockedRules = _coordinator.GetEffectiveEnforcedRules();
        Dictionary<string, List<int>> runningMap = BuildAllRunningProcessMap();

        foreach (LockedAppRule rule in lockedRules)
        {
            if (string.IsNullOrEmpty(rule.ExecutableName) && !string.IsNullOrWhiteSpace(rule.WindowTitleKeywords))
            {
                ShieldMatchingTitleWindows(rule, settings.CloakLockedWindows);
                continue;
            }

            IReadOnlyCollection<int> pids = ResolveRunningPidsForRule(rule, runningMap);
            foreach (int pid in pids)
            {
                ShieldProcessWindows(rule.Id, pid, settings.CloakLockedWindows);
            }
        }
    }

    private void OnForegroundChanged(
        IntPtr hWinEventHook,
        uint eventType,
        IntPtr hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime)
    {
        if (_disposed || hwnd == IntPtr.Zero)
        {
            return;
        }

        System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => InspectForegroundWindow(hwnd));
    }

    private void OnForegroundTitleChanged(
        IntPtr hWinEventHook,
        uint eventType,
        IntPtr hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime)
    {
        if (_disposed || hwnd == IntPtr.Zero || idObject != 0)
        {
            return;
        }

        if (hwnd != NativeMethods.GetForegroundWindow())
        {
            return;
        }

        System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => InspectForegroundWindow(hwnd));
    }

    private void ScanAndEnforce()
    {
        if (_disposed || _lockScreenManager.IsOverlayActive)
        {
            return;
        }

        AppSettings settings = _coordinator.GetSettings();

        // Check system idle auto-relock / screen lock.
        if (settings.IdleRelockMinutes > 0)
        {
            TimeSpan idle = NativeMethods.GetSystemIdleTime();
            TimeSpan threshold = TimeSpan.FromMinutes(settings.IdleRelockMinutes);
            if (idle >= threshold)
            {
                if (!_idleTriggeredForStretch)
                {
                    _idleTriggeredForStretch = true;
                    _coordinator.RelockAllApps($"Idle timeout ({settings.IdleRelockMinutes}m)");
                    _fileVaultService?.CleanupAllPreviews();
                    MinimizeAllLockedWindows();
                    GuardActivityChanged?.Invoke(this, EventArgs.Empty);

                    if (settings.IdleLockScreen)
                    {
                        IdleScreenLockRequested?.Invoke(this, EventArgs.Empty);
                        return;
                    }
                }
            }
            else
            {
                _idleTriggeredForStretch = false;
            }
        }
        else
        {
            _idleTriggeredForStretch = false;
        }

        if (!settings.AppGuardEnabled)
        {
            return;
        }

        IReadOnlyList<LockedAppRule> lockedRules = _coordinator.GetEffectiveEnforcedRules();
        if (lockedRules.Count == 0)
        {
            return;
        }

        // Refresh temporary unlock expiration / RelockOnExit state against live processes.
        Dictionary<string, List<int>> runningMap = BuildAllRunningProcessMap();
        foreach (LockedAppRule rule in lockedRules)
        {
            IReadOnlyCollection<int> pids = ResolveRunningPidsForRule(rule, runningMap);
            _coordinator.IsAppTemporarilyUnlocked(rule.Id, pids);
        }

        // Strict TerminateAndPrompt rules block unauthorized processes even before foreground switch.
        foreach (LockedAppRule rule in lockedRules)
        {
            if (rule.GuardAction != AppGuardAction.TerminateAndPrompt ||
                !string.IsNullOrWhiteSpace(rule.WindowTitleKeywords))
            {
                continue;
            }

            IReadOnlyCollection<int> pids = ResolveRunningPidsForRule(rule, runningMap);
            if (pids.Count == 0 || _coordinator.IsAppTemporarilyUnlocked(rule.Id, pids))
            {
                continue;
            }

            TerminateProcesses(pids);
            PromptIfNotDebounced(rule, IntPtr.Zero, 0, launchedByTermination: true);
            return;
        }

        IntPtr fg = NativeMethods.GetForegroundWindow();
        if (fg != IntPtr.Zero)
        {
            InspectForegroundWindow(fg, runningMap);
        }
    }

    private void InspectForegroundWindow(IntPtr hwnd, Dictionary<string, List<int>>? runningMap = null)
    {
        if (_disposed || _lockScreenManager.IsOverlayActive || _isPromptOpen)
        {
            return;
        }

        AppSettings settings = _coordinator.GetSettings();
        if (!settings.AppGuardEnabled)
        {
            return;
        }

        int effectivePid = NativeMethods.TryResolveEffectiveProcessId(hwnd);
        if (effectivePid <= 0 || effectivePid == Environment.ProcessId)
        {
            return;
        }

        string? exePath = NativeMethods.TryGetProcessExecutablePath(effectivePid);
        string? exeName = exePath is not null ? Path.GetFileName(exePath) : TryGetProcessNameById(effectivePid);
        string? windowTitle = NativeMethods.TryGetWindowTitle(hwnd);

        LockedAppRule? rule = _coordinator.FindMatchingLockedRule(exePath, exeName, windowTitle);
        if (rule is null)
        {
            return;
        }

        runningMap ??= BuildAllRunningProcessMap();
        IReadOnlyCollection<int> pids = ResolveRunningPidsForRule(rule, runningMap);
        if (_coordinator.IsAppTemporarilyUnlocked(rule.Id, pids))
        {
            return;
        }

        if (rule.GuardAction == AppGuardAction.TerminateAndPrompt &&
            string.IsNullOrWhiteSpace(rule.WindowTitleKeywords))
        {
            TerminateProcesses(pids.Count > 0 ? pids : new[] { effectivePid });
            PromptIfNotDebounced(rule, IntPtr.Zero, 0, launchedByTermination: true);
            return;
        }

        // Immediately shield privacy by cloaking & minimizing the target window(s).
        if (!string.IsNullOrEmpty(rule.WindowTitleKeywords))
        {
            ShieldSingleWindow(rule.Id, hwnd, settings.CloakLockedWindows);
        }
        else
        {
            ShieldProcessWindows(rule.Id, effectivePid, settings.CloakLockedWindows);
        }

        PromptIfNotDebounced(rule, hwnd, effectivePid, launchedByTermination: false);
    }

    private void PromptIfNotDebounced(LockedAppRule rule, IntPtr hwnd, int pid, bool launchedByTermination)
    {
        if (_isPromptOpen)
        {
            return;
        }

        if (_cancelDebounceUtc.TryGetValue(rule.Id, out DateTime untilUtc) && DateTime.UtcNow < untilUtc)
        {
            return;
        }

        _isPromptOpen = true;
        try
        {
            _coordinator.RecordAppLaunchBlocked(
                rule.Id,
                launchedByTermination
                    ? "Blocked launch under TerminateAndPrompt privacy mode."
                    : "Minimized window under MinimizeAndPrompt privacy mode.");
            GuardActivityChanged?.Invoke(this, EventArgs.Empty);

            ImageSource? icon = _discoveryService.GetOrExtractIcon(rule.ExecutablePath);
            var prompt = new AppUnlockWindow(_coordinator, rule, icon);
            bool? unlocked = prompt.ShowDialog();

            if (unlocked == true)
            {
                _coordinator.GrantTemporaryAppUnlock(rule.Id, prompt.UnlockMethod, pid > 0 ? pid : null);
                _cancelDebounceUtc.Remove(rule.Id);
                UncloakRuleWindows(rule.Id);

                if (launchedByTermination && !string.IsNullOrWhiteSpace(rule.ExecutablePath) && File.Exists(rule.ExecutablePath))
                {
                    try
                    {
                        Process? started = Process.Start(new ProcessStartInfo(rule.ExecutablePath)
                        {
                            UseShellExecute = true
                        });
                        if (started is not null)
                        {
                            _coordinator.GrantTemporaryAppUnlock(rule.Id, prompt.UnlockMethod, started.Id);
                        }
                    }
                    catch
                    {
                        // Ignore launch failure if executable moved
                    }
                }
                else if (hwnd != IntPtr.Zero)
                {
                    NativeMethods.SetWindowCloaked(hwnd, false);
                    NativeMethods.ShowWindow(hwnd, NativeMethods.SW_RESTORE);
                    NativeMethods.BringWindowToTop(hwnd);
                    NativeMethods.SetForegroundWindow(hwnd);
                }
            }
            else
            {
                // Short debounce so focus returning after Cancel does not immediately re-pop if user stays away.
                _cancelDebounceUtc[rule.Id] = DateTime.UtcNow.AddMilliseconds(1600);
                if (!launchedByTermination && pid > 0)
                {
                    bool cloak = _coordinator.GetSettings().CloakLockedWindows;
                    if (!string.IsNullOrEmpty(rule.WindowTitleKeywords))
                    {
                        ShieldSingleWindow(rule.Id, hwnd, cloak);
                    }
                    else
                    {
                        ShieldProcessWindows(rule.Id, pid, cloak);
                    }
                }
            }

            GuardActivityChanged?.Invoke(this, EventArgs.Empty);
        }
        finally
        {
            _isPromptOpen = false;
        }
    }

    private static Dictionary<string, List<int>> BuildAllRunningProcessMap()
    {
        var map = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
        int selfPid = Environment.ProcessId;

        foreach (Process proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id == selfPid)
                {
                    continue;
                }

                string? path = NativeMethods.TryGetProcessExecutablePath(proc.Id);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    string normPath = AppPathNormalizer.NormalizePath(path);
                    AddPid(map, normPath, proc.Id);
                    string exeName = AppPathNormalizer.ExtractExecutableName(path);
                    if (!string.IsNullOrEmpty(exeName))
                    {
                        AddPid(map, $"exe:{exeName}", proc.Id);
                    }
                }
                else
                {
                    string exeName = AppPathNormalizer.ExtractExecutableName(proc.ProcessName + ".exe");
                    if (!string.IsNullOrEmpty(exeName))
                    {
                        AddPid(map, $"exe:{exeName}", proc.Id);
                    }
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

    private static IReadOnlyCollection<int> ResolveRunningPidsForRule(
        LockedAppRule rule,
        Dictionary<string, List<int>> runningMap)
    {
        if (!string.IsNullOrEmpty(rule.ExecutablePath) &&
            runningMap.TryGetValue(rule.ExecutablePath, out List<int>? byPath))
        {
            return byPath;
        }

        if (!string.IsNullOrEmpty(rule.ExecutableName) &&
            runningMap.TryGetValue($"exe:{rule.ExecutableName}", out List<int>? byExe))
        {
            return byExe;
        }

        return Array.Empty<int>();
    }

    private void ShieldSingleWindow(string ruleId, IntPtr hWnd, bool cloak)
    {
        if (hWnd == IntPtr.Zero)
        {
            return;
        }

        if (cloak && NativeMethods.SetWindowCloaked(hWnd, true))
        {
            TrackCloakedWindow(ruleId, hWnd);
        }

        if (!NativeMethods.IsIconic(hWnd))
        {
            NativeMethods.ShowWindow(hWnd, NativeMethods.SW_MINIMIZE);
        }
    }

    private void ShieldProcessWindows(string ruleId, int targetPid, bool cloak)
    {
        NativeMethods.EnumWindows((hWnd, _) =>
        {
            if (!NativeMethods.IsWindowVisible(hWnd))
            {
                return true;
            }

            NativeMethods.GetWindowThreadProcessId(hWnd, out uint rawPid);
            int effPid = NativeMethods.TryResolveEffectiveProcessId(hWnd);
            if ((int)rawPid == targetPid || effPid == targetPid)
            {
                ShieldSingleWindow(ruleId, hWnd, cloak);
            }

            return true;
        }, IntPtr.Zero);
    }

    private void ShieldMatchingTitleWindows(LockedAppRule rule, bool cloak)
    {
        NativeMethods.EnumWindows((hWnd, _) =>
        {
            if (!NativeMethods.IsWindowVisible(hWnd))
            {
                return true;
            }

            NativeMethods.GetWindowThreadProcessId(hWnd, out uint rawPid);
            if ((int)rawPid == Environment.ProcessId)
            {
                return true;
            }

            string? title = NativeMethods.TryGetWindowTitle(hWnd);
            if (!string.IsNullOrWhiteSpace(title) && WindowTitleMatcher.Matches(rule, title))
            {
                ShieldSingleWindow(rule.Id, hWnd, cloak);
            }

            return true;
        }, IntPtr.Zero);
    }

    private void TrackCloakedWindow(string ruleId, IntPtr hWnd)
    {
        if (!_cloakedWindowsByRule.TryGetValue(ruleId, out List<IntPtr>? list))
        {
            list = new List<IntPtr>(2);
            _cloakedWindowsByRule[ruleId] = list;
        }

        if (!list.Contains(hWnd))
        {
            list.Add(hWnd);
        }
    }

    private void UncloakRuleWindows(string ruleId)
    {
        if (!_cloakedWindowsByRule.TryGetValue(ruleId, out List<IntPtr>? list))
        {
            return;
        }

        foreach (IntPtr hWnd in list)
        {
            NativeMethods.SetWindowCloaked(hWnd, false);
        }

        _cloakedWindowsByRule.Remove(ruleId);
    }

    private void UncloakAllWindows()
    {
        foreach (string ruleId in _cloakedWindowsByRule.Keys.ToArray())
        {
            UncloakRuleWindows(ruleId);
        }
    }

    private static void TerminateProcesses(IReadOnlyCollection<int> pids)
    {
        foreach (int pid in pids)
        {
            try
            {
                using Process proc = Process.GetProcessById(pid);
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: false);
                }
            }
            catch
            {
                // Ignore race conditions on exiting processes
            }
        }
    }

    private static string? TryGetProcessNameById(int pid)
    {
        try
        {
            using Process p = Process.GetProcessById(pid);
            return p.ProcessName + ".exe";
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

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _pollTimer.Stop();
        UncloakAllWindows();

        if (_winEventHook != IntPtr.Zero)
        {
            NativeMethods.UnhookWinEvent(_winEventHook);
            _winEventHook = IntPtr.Zero;
        }

        if (_titleChangeHook != IntPtr.Zero)
        {
            NativeMethods.UnhookWinEvent(_titleChangeHook);
            _titleChangeHook = IntPtr.Zero;
        }

        _winEventDelegate = null;
        _titleEventDelegate = null;
    }
}
