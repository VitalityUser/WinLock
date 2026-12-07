using System;
using System.Collections.Generic;
using System.Windows.Interop;
using WinLock.Core.Models;

namespace WinLock.App.Native;

public sealed record HotkeyRegistrationStatus(
    bool LockRegistered,
    bool NativeLockRegistered,
    bool BossKeyRegistered,
    string? WarningMessage);

/// <summary>
/// Registers and listens for Win32 global hotkeys (Quick Lock, Native Lock, and Boss-Key Panic)
/// on a hidden message-only HWND.
/// </summary>
public sealed class GlobalHotkeyService : IDisposable
{
    private const int IdLock = 9001;
    private const int IdNativeLock = 9002;
    private const int IdBossKey = 9003;
    private const uint ModNoRepeat = 0x4000;

    private HwndSource? _hwndSource;
    private bool _lockRegistered;
    private bool _nativeLockRegistered;
    private bool _bossKeyRegistered;
    private bool _disposed;

    public event EventHandler? LockHotkeyPressed;
    public event EventHandler? NativeLockHotkeyPressed;
    public event EventHandler? BossKeyHotkeyPressed;

    public void Initialize()
    {
        if (_disposed || _hwndSource is not null)
        {
            return;
        }

        var parameters = new HwndSourceParameters("WinLockHotkeySink")
        {
            Width = 0,
            Height = 0,
            PositionX = 0,
            PositionY = 0,
            WindowStyle = 0,
            ParentWindow = new IntPtr(-3) // HWND_MESSAGE
        };

        _hwndSource = new HwndSource(parameters);
        _hwndSource.AddHook(WndProc);
    }

    public HotkeyRegistrationStatus ApplyBindings(
        HotkeyBinding lockBinding,
        HotkeyBinding nativeLockBinding,
        HotkeyBinding? bossKeyBinding = null)
    {
        ArgumentNullException.ThrowIfNull(lockBinding);
        ArgumentNullException.ThrowIfNull(nativeLockBinding);

        if (_disposed)
        {
            return new HotkeyRegistrationStatus(false, false, false, "Hotkey service is disposed.");
        }

        Initialize();
        if (_hwndSource is null)
        {
            return new HotkeyRegistrationStatus(false, false, false, "Failed to initialize hidden hotkey window.");
        }

        IntPtr hwnd = _hwndSource.Handle;
        UnregisterAll(hwnd);

        var warnings = new List<string>();

        if (lockBinding.IsValid())
        {
            _lockRegistered = NativeMethods.RegisterHotKey(
                hwnd,
                IdLock,
                (uint)lockBinding.Modifiers | ModNoRepeat,
                lockBinding.VirtualKey);
            if (!_lockRegistered)
            {
                warnings.Add($"Quick Lock hotkey ({lockBinding.ToDisplayString()}) is already in use by another app.");
            }
        }
        else
        {
            warnings.Add("Quick Lock hotkey configuration is invalid.");
        }

        if (nativeLockBinding.IsValid())
        {
            _nativeLockRegistered = NativeMethods.RegisterHotKey(
                hwnd,
                IdNativeLock,
                (uint)nativeLockBinding.Modifiers | ModNoRepeat,
                nativeLockBinding.VirtualKey);
            if (!_nativeLockRegistered)
            {
                warnings.Add($"Native Lock hotkey ({nativeLockBinding.ToDisplayString()}) is already in use by another app.");
            }
        }
        else
        {
            warnings.Add("Native Lock hotkey configuration is invalid.");
        }

        HotkeyBinding effectiveBoss = bossKeyBinding ?? HotkeyBinding.DefaultBossKey;
        if (effectiveBoss.IsValid())
        {
            _bossKeyRegistered = NativeMethods.RegisterHotKey(
                hwnd,
                IdBossKey,
                (uint)effectiveBoss.Modifiers | ModNoRepeat,
                effectiveBoss.VirtualKey);
            if (!_bossKeyRegistered)
            {
                warnings.Add($"Boss-Key hotkey ({effectiveBoss.ToDisplayString()}) is already in use by another app.");
            }
        }
        else
        {
            warnings.Add("Boss-Key hotkey configuration is invalid.");
        }

        return new HotkeyRegistrationStatus(
            _lockRegistered,
            _nativeLockRegistered,
            _bossKeyRegistered,
            warnings.Count == 0 ? null : string.Join(" ", warnings));
    }

    private void UnregisterAll(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero)
        {
            return;
        }

        if (_lockRegistered)
        {
            NativeMethods.UnregisterHotKey(hwnd, IdLock);
            _lockRegistered = false;
        }

        if (_nativeLockRegistered)
        {
            NativeMethods.UnregisterHotKey(hwnd, IdNativeLock);
            _nativeLockRegistered = false;
        }

        if (_bossKeyRegistered)
        {
            NativeMethods.UnregisterHotKey(hwnd, IdBossKey);
            _bossKeyRegistered = false;
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == NativeMethods.WM_HOTKEY)
        {
            int id = wParam.ToInt32();
            if (id == IdLock)
            {
                handled = true;
                LockHotkeyPressed?.Invoke(this, EventArgs.Empty);
            }
            else if (id == IdNativeLock)
            {
                handled = true;
                NativeLockHotkeyPressed?.Invoke(this, EventArgs.Empty);
            }
            else if (id == IdBossKey)
            {
                handled = true;
                BossKeyHotkeyPressed?.Invoke(this, EventArgs.Empty);
            }
        }

        return IntPtr.Zero;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_hwndSource is not null)
        {
            UnregisterAll(_hwndSource.Handle);
            _hwndSource.RemoveHook(WndProc);
            _hwndSource.Dispose();
            _hwndSource = null;
        }
    }
}
