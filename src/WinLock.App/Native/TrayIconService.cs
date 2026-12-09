using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using WinLock.Core.Models;

namespace WinLock.App.Native;

/// <summary>
/// Manages the system tray icon, quick-lock context menu, and notifications.
/// </summary>
public sealed class TrayIconService : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _trayIcon;
    private readonly ToolStripMenuItem _lockNowItem;
    private readonly ToolStripMenuItem _nativeLockItem;
    private readonly ToolStripMenuItem _customLockItem;
    private readonly ToolStripMenuItem _relockAppsItem;
    private readonly ToolStripMenuItem _profileStandardItem;
    private readonly ToolStripMenuItem _profileGuestItem;
    private readonly ToolStripMenuItem _profileFocusItem;
    private readonly ToolStripMenuItem _openSettingsItem;
    private readonly ToolStripMenuItem _exitItem;
    private bool _disposed;

    public event EventHandler? LockNowRequested;
    public event EventHandler? NativeLockRequested;
    public event EventHandler? CustomLockRequested;
    public event EventHandler? RelockAllRequested;
    public event EventHandler<LockProfilePreset>? ProfileChangeRequested;
    public event EventHandler? OpenSettingsRequested;
    public event EventHandler? ExitRequested;

    public TrayIconService()
    {
        _trayIcon = LoadTrayIcon();

        _lockNowItem = new ToolStripMenuItem("Lock Screen Now") { Font = new Font("Segoe UI", 9F, FontStyle.Bold) };
        _nativeLockItem = new ToolStripMenuItem("Lock with Windows (Native)");
        _customLockItem = new ToolStripMenuItem("Lock with Custom Screen");
        _relockAppsItem = new ToolStripMenuItem("Re-lock All Protected Apps");
        _profileStandardItem = new ToolStripMenuItem("Standard (Custom Rules)") { Checked = true };
        _profileGuestItem = new ToolStripMenuItem("Guest Mode (Lock Browsers, Messaging & Docs)");
        _profileFocusItem = new ToolStripMenuItem("Work Focus (Lock Gaming & Media)");
        var profileMenu = new ToolStripMenuItem("Privacy Profile");
        profileMenu.DropDownItems.Add(_profileStandardItem);
        profileMenu.DropDownItems.Add(_profileGuestItem);
        profileMenu.DropDownItems.Add(_profileFocusItem);

        _openSettingsItem = new ToolStripMenuItem("Open WinLock Dashboard");
        _exitItem = new ToolStripMenuItem("Exit WinLock");

        _lockNowItem.Click += (_, _) => LockNowRequested?.Invoke(this, EventArgs.Empty);
        _nativeLockItem.Click += (_, _) => NativeLockRequested?.Invoke(this, EventArgs.Empty);
        _customLockItem.Click += (_, _) => CustomLockRequested?.Invoke(this, EventArgs.Empty);
        _relockAppsItem.Click += (_, _) => RelockAllRequested?.Invoke(this, EventArgs.Empty);
        _profileStandardItem.Click += (_, _) => ProfileChangeRequested?.Invoke(this, LockProfilePreset.Standard);
        _profileGuestItem.Click += (_, _) => ProfileChangeRequested?.Invoke(this, LockProfilePreset.GuestMode);
        _profileFocusItem.Click += (_, _) => ProfileChangeRequested?.Invoke(this, LockProfilePreset.WorkFocus);
        _openSettingsItem.Click += (_, _) => OpenSettingsRequested?.Invoke(this, EventArgs.Empty);
        _exitItem.Click += (_, _) => ExitRequested?.Invoke(this, EventArgs.Empty);

        var menu = new ContextMenuStrip();
        menu.Items.Add(_lockNowItem);
        menu.Items.Add(_nativeLockItem);
        menu.Items.Add(_customLockItem);
        menu.Items.Add(_relockAppsItem);
        menu.Items.Add(profileMenu);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_openSettingsItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_exitItem);

        _notifyIcon = new NotifyIcon
        {
            Icon = _trayIcon,
            Text = "WinLock — Screen Security",
            ContextMenuStrip = menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => OpenSettingsRequested?.Invoke(this, EventArgs.Empty);
    }

    public void UpdateHotkeys(string lockHotkeyDisplay, string nativeLockHotkeyDisplay)
    {
        if (_disposed)
        {
            return;
        }

        _lockNowItem.Text = $"Lock Screen Now ({lockHotkeyDisplay})";
        _nativeLockItem.Text = $"Lock with Windows (Native) ({nativeLockHotkeyDisplay})";
        _notifyIcon.Text = TruncateTooltip($"WinLock — Quick Lock: {lockHotkeyDisplay}");
    }

    public void UpdateAppGuardSummary(int lockedAppsCount)
    {
        if (_disposed)
        {
            return;
        }

        _relockAppsItem.Text = lockedAppsCount > 0
            ? $"Re-lock All Protected Apps ({lockedAppsCount} locked)"
            : "Re-lock All Protected Apps";
    }

    public void UpdateActiveProfile(LockProfilePreset profile)
    {
        if (_disposed)
        {
            return;
        }

        _profileStandardItem.Checked = profile == LockProfilePreset.Standard;
        _profileGuestItem.Checked = profile == LockProfilePreset.GuestMode;
        _profileFocusItem.Checked = profile == LockProfilePreset.WorkFocus;
    }

    public void ShowNotification(string title, string message, bool isError = false)
    {
        if (_disposed)
        {
            return;
        }

        _notifyIcon.ShowBalloonTip(
            3500,
            title,
            message,
            isError ? ToolTipIcon.Warning : ToolTipIcon.Info);
    }

    private static string TruncateTooltip(string text)
        => text.Length <= 63 ? text : text[..63];

    private static Icon LoadTrayIcon()
    {
        try
        {
            var uri = new Uri("pack://application:,,,/Assets/WinLock.ico", UriKind.Absolute);
            var streamInfo = System.Windows.Application.GetResourceStream(uri);
            if (streamInfo?.Stream is not null)
            {
                using (streamInfo.Stream)
                {
                    return new Icon(streamInfo.Stream, new Size(32, 32));
                }
            }
        }
        catch
        {
            // Fallback to vector-drawn icon
        }

        return CreatePadlockIcon();
    }

    private static Icon CreatePadlockIcon()
    {
        using var bmp = new Bitmap(32, 32);
        using (Graphics g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var bgBrush = new SolidBrush(Color.FromArgb(255, 24, 34, 62));
            using var borderPen = new Pen(Color.FromArgb(255, 96, 165, 250), 2f);
            g.FillEllipse(bgBrush, 2, 2, 28, 28);
            g.DrawEllipse(borderPen, 2, 2, 28, 28);

            using var shacklePen = new Pen(Color.White, 2.2f);
            g.DrawArc(shacklePen, 11, 7, 10, 10, 180, 180);
            g.DrawLine(shacklePen, 11, 12, 11, 15);
            g.DrawLine(shacklePen, 21, 12, 21, 15);

            using var bodyBrush = new SolidBrush(Color.FromArgb(255, 96, 165, 250));
            g.FillRectangle(bodyBrush, 9, 14, 14, 10);

            using var keyholeBrush = new SolidBrush(Color.FromArgb(255, 15, 23, 42));
            g.FillEllipse(keyholeBrush, 14, 17, 4, 4);
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using Icon temp = Icon.FromHandle(hIcon);
            return (Icon)temp.Clone();
        }
        finally
        {
            NativeMethods.DestroyIcon(hIcon);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _notifyIcon.Visible = false;
        _notifyIcon.ContextMenuStrip?.Dispose();
        _notifyIcon.Dispose();
        _trayIcon.Dispose();
    }
}
