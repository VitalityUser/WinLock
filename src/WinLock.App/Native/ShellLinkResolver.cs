using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

namespace WinLock.App.Native;

/// <summary>
/// Resolves Windows Start Menu .lnk shortcuts to target executables without external COM references.
/// </summary>
internal static class ShellLinkResolver
{
    private const uint SLGP_RAWPATH = 0x4;

    public static (string? TargetPath, string? IconPath) ResolveShortcut(string shortcutPath)
    {
        if (string.IsNullOrWhiteSpace(shortcutPath) || !File.Exists(shortcutPath))
        {
            return (null, null);
        }

        IShellLinkW? link = null;
        try
        {
            link = (IShellLinkW)new ShellLinkCoClass();
            var file = (IPersistFile)link;
            file.Load(shortcutPath, 0);

            var targetBuf = new StringBuilder(1024);
            link.GetPath(targetBuf, targetBuf.Capacity, IntPtr.Zero, SLGP_RAWPATH);
            string target = Environment.ExpandEnvironmentVariables(targetBuf.ToString()).Trim();

            var iconBuf = new StringBuilder(1024);
            link.GetIconLocation(iconBuf, iconBuf.Capacity, out _);
            string icon = Environment.ExpandEnvironmentVariables(iconBuf.ToString()).Trim();

            return (
                string.IsNullOrWhiteSpace(target) ? null : target,
                string.IsNullOrWhiteSpace(icon) ? null : icon);
        }
        catch
        {
            return (null, null);
        }
        finally
        {
            if (link is not null && Marshal.IsComObject(link))
            {
                try { Marshal.FinalReleaseComObject(link); } catch { /* ignore */ }
            }
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLinkCoClass
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }
}
