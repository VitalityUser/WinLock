using System;
using Microsoft.Win32;

namespace WinLock.App.Native;

/// <summary>
/// Manages the current-user Windows sign-in/boot startup registry entry for WinLock,
/// including Windows 10/11 Task Manager StartupApproved state synchronization.
/// </summary>
public sealed class StartupRegistryService
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupApprovedRunPath = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ValueName = "WinLock";

    public bool IsEnabled()
    {
        try
        {
            using RegistryKey? runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            if (runKey?.GetValue(ValueName) is not string existing || string.IsNullOrWhiteSpace(existing))
            {
                return false;
            }

            // If Task Manager disabled the entry via StartupApproved\Run, reflect that accurately.
            using RegistryKey? approvedKey = Registry.CurrentUser.OpenSubKey(StartupApprovedRunPath, writable: false);
            if (approvedKey?.GetValue(ValueName) is byte[] state && state.Length > 0)
            {
                // 0x02 and 0x06 indicate enabled; odd values (0x01, 0x03) indicate disabled.
                return (state[0] & 0x01) == 0;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool SetEnabled(bool enabled)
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

    public void SyncIfEnabled(bool settingEnabled)
    {
        if (!settingEnabled && !IsEnabled())
        {
            return;
        }

        if (settingEnabled)
        {
            SetEnabled(true);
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
            // Best-effort; Run key remains primary startup registration.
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
            // Ignore cleanup failure
        }
    }
}
