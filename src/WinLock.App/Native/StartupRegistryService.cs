using System;
using System.Diagnostics;
using Microsoft.Win32;

namespace WinLock.App.Native;

/// <summary>
/// Manages current-user Windows boot/sign-in startup via either HKCU\...\Run (with StartupApproved sync)
/// or Windows Task Scheduler On-Logon registration for faster startup.
/// </summary>
public sealed class StartupRegistryService
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupApprovedRunPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ValueName = "WinLock";
    private const string ScheduledTaskName = "WinLockGuard";
    private const string WatchdogTaskName = "WinLockWatchdog";

    public bool IsEnabled()
    {
        return IsRegistryRunEnabled() || IsScheduledTaskEnabled();
    }

    public bool IsRegistryRunEnabled()
    {
        try
        {
            using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            if (runKey?.GetValue(ValueName) is not string existing || string.IsNullOrWhiteSpace(existing))
            {
                return false;
            }

            using RegistryKey? approvedKey = Registry.CurrentUser.OpenSubKey(StartupApprovedRunPath, writable: false);
            if (approvedKey?.GetValue(ValueName) is byte[] state && state.Length > 0)
            {
                return (state[0] & 0x01) == 0;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool IsScheduledTaskEnabled()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo("schtasks.exe", $"/Query /TN \"{ScheduledTaskName}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc is null)
            {
                return false;
            }

            proc.WaitForExit(2500);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public bool SetEnabled(bool enabled, bool useTaskScheduler = false)
    {
        if (!enabled)
        {
            bool regOk = SetRegistryRunEnabled(false);
            DeleteScheduledTask();
            return regOk;
        }

        if (useTaskScheduler)
        {
            if (CreateOrUpdateScheduledTask())
            {
                SetRegistryRunEnabled(false);
                return true;
            }

            // Graceful fallback to HKCU\Run if schtasks is restricted by policy
            return SetRegistryRunEnabled(true);
        }

        DeleteScheduledTask();
        return SetRegistryRunEnabled(true);
    }

    public void SyncIfEnabled(bool settingEnabled, bool useTaskScheduler = false)
    {
        if (!settingEnabled)
        {
            return;
        }

        SetEnabled(true, useTaskScheduler);
    }

    public bool IsWatchdogEnabled()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo("schtasks.exe", $"/Query /TN \"{WatchdogTaskName}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc is null)
            {
                return false;
            }

            proc.WaitForExit(2500);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public bool SetWatchdogEnabled(bool enabled)
    {
        if (!enabled)
        {
            try
            {
                using var del = Process.Start(new ProcessStartInfo("schtasks.exe", $"/Delete /TN \"{WatchdogTaskName}\" /F")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                del?.WaitForExit(2500);
                return true;
            }
            catch
            {
                return false;
            }
        }

        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        try
        {
            // Runs every 1 minute to ensure WinLock stays alive under SingleInstance mutex (--minimized).
            string args = $"/Create /TN \"{WatchdogTaskName}\" /TR \"\\\"{exePath}\\\" --minimized\" /SC MINUTE /MO 1 /RL LIMITED /F";
            using var proc = Process.Start(new ProcessStartInfo("schtasks.exe", args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc is null)
            {
                return false;
            }

            proc.WaitForExit(3500);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool SetRegistryRunEnabled(bool enabled)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
            if (key is null)
            {
                return false;
            }

            if (enabled)
            {
                string? exePath = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    return false;
                }

                key.SetValue(ValueName, $"\"{exePath}\" --minimized", RegistryValueKind.String);
                EnsureStartupApprovedEnabled();
            }
            else
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
                DeleteStartupApprovedEntry();
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool CreateOrUpdateScheduledTask()
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        try
        {
            string args = $"/Create /TN \"{ScheduledTaskName}\" /TR \"\\\"{exePath}\\\" --minimized\" /SC ONLOGON /RL LIMITED /F";
            using var proc = Process.Start(new ProcessStartInfo("schtasks.exe", args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc is null)
            {
                return false;
            }

            proc.WaitForExit(3500);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static void DeleteScheduledTask()
    {
        try
        {
            using var proc = Process.Start(new ProcessStartInfo("schtasks.exe", $"/Delete /TN \"{ScheduledTaskName}\" /F")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            proc?.WaitForExit(2500);
        }
        catch
        {
            // Ignore cleanup failure
        }
    }

    private static void EnsureStartupApprovedEnabled()
    {
        try
        {
            using RegistryKey? approvedKey = Registry.CurrentUser.CreateSubKey(StartupApprovedRunPath, writable: true);
            if (approvedKey is null)
            {
                return;
            }

            if (approvedKey.GetValue(ValueName) is byte[] existing && existing.Length >= 1 && (existing[0] & 0x01) == 0)
            {
                return;
            }

            byte[] enabledBytes = new byte[12];
            enabledBytes[0] = 0x02;
            approvedKey.SetValue(ValueName, enabledBytes, RegistryValueKind.Binary);
        }
        catch
        {
            // Ignore
        }
    }

    private static void DeleteStartupApprovedEntry()
    {
        try
        {
            using RegistryKey? approvedKey = Registry.CurrentUser.OpenSubKey(StartupApprovedRunPath, writable: true);
            approvedKey?.DeleteValue(ValueName, throwOnMissingValue: false);
        }
        catch
        {
            // Ignore
        }
    }
}
