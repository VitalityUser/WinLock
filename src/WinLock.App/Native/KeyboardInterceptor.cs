using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace WinLock.App.Native;

/// <summary>
/// Installs a low-level keyboard hook (WH_KEYBOARD_LL) only while WinLock's custom overlay
/// is active, suppressing common shell-escape shortcuts (Win keys, Alt+Tab, Alt+Esc, Ctrl+Esc,
/// Alt+F4, Ctrl+Shift+Esc) while preserving normal credential entry.
/// Note: Ctrl+Alt+Del (SAS) is handled at kernel/Winlogon level and cannot be intercepted by user-mode apps.
/// </summary>
public sealed class KeyboardInterceptor : IDisposable
{
    private IntPtr _hookHandle = IntPtr.Zero;
    private NativeMethods.LowLevelKeyboardProc? _hookProc;
    private bool _disposed;

    public bool IsActive => _hookHandle != IntPtr.Zero;

    public void Start()
    {
        if (_disposed || _hookHandle != IntPtr.Zero)
        {
            return;
        }

        _hookProc = HookCallback;
        using Process currentProcess = Process.GetCurrentProcess();
        using ProcessModule? mainModule = currentProcess.MainModule;
        IntPtr moduleHandle = mainModule is not null
            ? NativeMethods.GetModuleHandle(mainModule.ModuleName)
            : IntPtr.Zero;

        _hookHandle = NativeMethods.SetWindowsHookEx(
            NativeMethods.WH_KEYBOARD_LL,
            _hookProc,
            moduleHandle,
            0);
    }

    public void Stop()
    {
        if (_hookHandle != IntPtr.Zero)
        {
            NativeMethods.UnhookWindowsHookEx(_hookHandle);
            _hookHandle = IntPtr.Zero;
        }

        _hookProc = null;
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0 && (wParam == (IntPtr)NativeMethods.WM_KEYDOWN || wParam == (IntPtr)NativeMethods.WM_SYSKEYDOWN))
        {
            var hookStruct = Marshal.PtrToStructure<NativeMethods.KBDLLHOOKSTRUCT>(lParam);
            int vk = (int)hookStruct.vkCode;

            bool altDown = (hookStruct.flags & NativeMethods.LLKHF_ALTDOWN) != 0 ||
                           (NativeMethods.GetAsyncKeyState(NativeMethods.VK_MENU) & 0x8000) != 0;
            bool ctrlDown = (NativeMethods.GetAsyncKeyState(NativeMethods.VK_CONTROL) & 0x8000) != 0;

            bool block = vk switch
            {
                NativeMethods.VK_LWIN or NativeMethods.VK_RWIN or NativeMethods.VK_APPS => true,
                NativeMethods.VK_TAB when altDown => true,
                NativeMethods.VK_F4 when altDown => true,
                NativeMethods.VK_SPACE when altDown => true,
                NativeMethods.VK_ESCAPE when altDown || ctrlDown => true,
                _ => false
            };

            if (block)
            {
                return (IntPtr)1;
            }
        }

        return NativeMethods.CallNextHookEx(_hookHandle, nCode, wParam, lParam);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
    }
}
