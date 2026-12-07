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
using WinLock.Core.Services;

namespace WinLock.App.Services;

/// <summary>
/// Monitors foreground windows and running processes in real time to enforce per-application
/// privacy locks while allowing authenticated temporary unlock sessions.
/// </summary>
public sealed class AppGuardService : IDisposable
{
    private readonly LockCoordinator _coordinator;
    private readonly InstalledAppDiscoveryService _discoveryService;
    private readonly LockScreenManager _lockScreenManager;
    private readonly DispatcherTimer _pollTimer;
    private readonly Dictionary<string, DateTime> _cancelDebounceUtc = new(StringComparer.OrdinalIgnoreCase);

    private IntPtr _winEventHook;
    private NativeMethods.WinEventDelegate? _winEventDelegate;
    private bool _isPromptOpen;
    private bool _started;
    private bool _disposed;
    private bool _idleTriggeredForStretch;

    public event EventHandler? GuardActivityChanged;
    public event EventHandler? IdleScreenLockRequested;

    public AppGuardService(
        LockCoordinator coordinator,
        InstalledAppDiscoveryService discoveryService,
        LockScreenManager lockScreenManager)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _discoveryService = discoveryService ?? throw new ArgumentNullException(nameof(discoveryService));
        _lockScreenManager = lockScreenManager ?? throw new ArgumentNullException(nameof(lockScreenManager));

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
        MinimizeAllLockedWindows();
        GuardActivityChanged?.Invoke(this, EventArgs.Empty);
        return relocked;
    }

    public void MinimizeAllLockedWindows()
    {
        IReadOnlyList<LockedAppRule> lockedRules = _coordinator.GetEffectiveEnforcedRules();
        if (lockedRules.Count == 0)
        {
            return;
        }

        Dictionary<string, List<int>> runningMap = BuildAllRunningProcessMap();
        foreach (LockedAppRule rule in lockedRules)
        {
            IReadOnlyCollection<int> pids = ResolveRunningPidsForRule(rule, runningMap);
            foreach (int pid in pids)
            {
                MinimizeProcessWindows(pid);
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
            if (rule.GuardAction != AppGuardAction.TerminateAndPrompt)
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

        NativeMethods.GetWindowThreadProcessId(hwnd, out uint pidU);
        int pid = unchecked((int)pidU);
        if (pid <= 0 || pid == Environment.ProcessId)
        {
            return;
        }

        string? exePath = NativeMethods.TryGetProcessExecutablePath(pid);
        string? exeName = exePath is not null ? Path.GetFileName(exePath) : TryGetProcessNameById(pid);

        LockedAppRule? rule = _coordinator.FindMatchingLockedRule(exePath, exeName);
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

        if (rule.GuardAction == AppGuardAction.TerminateAndPrompt)
        {
            TerminateProcesses(pids.Count > 0 ? pids : new[] { pid });
            PromptIfNotDebounced(rule, IntPtr.Zero, 0, launchedByTermination: true);
            return;
        }

        // Immediately shield privacy by minimizing all visible top-level windows of this process.
        MinimizeProcessWindows(pid);
        PromptIfNotDebounced(rule, hwnd, pid, launchedByTermination: false);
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
                    MinimizeProcessWindows(pid);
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

    private static void MinimizeProcessWindows(int targetPid)
    {
        NativeMethods.EnumWindows((hWnd, _) =>
        {
            if (!NativeMethods.IsWindowVisible(hWnd))
            {
                return true;
            }

            NativeMethods.GetWindowThreadProcessId(hWnd, out uint pid);
            if ((int)pid == targetPid && !NativeMethods.IsIconic(hWnd))
            {
                NativeMethods.ShowWindow(hWnd, NativeMethods.SW_MINIMIZE);
            }

            return true;
        }, IntPtr.Zero);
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

        if (_winEventHook != IntPtr.Zero)
        {
            NativeMethods.UnhookWinEvent(_winEventHook);
            _winEventHook = IntPtr.Zero;
        }

        _winEventDelegate = null;
    }
}
