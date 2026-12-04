namespace WinLock.Core.Models;

/// <summary>
/// Defines how WinLock secures the workstation when a lock is triggered.
/// </summary>
public enum LockMode
{
    /// <summary>
    /// Immediately delegates locking to Windows (<c>LockWorkStation</c>), using the native Winlogon lock screen.
    /// </summary>
    NativeWindows = 0,

    /// <summary>
    /// Displays WinLock's full-screen multi-monitor overlay unlocked via the configured custom PIN or password.
    /// </summary>
    CustomOverlay = 1,

    /// <summary>
    /// Displays WinLock's full-screen overlay with custom PIN/password unlock, Windows Hello verification,
    /// and one-click or automatic escalation to native Windows Lock.
    /// </summary>
    Hybrid = 2
}
