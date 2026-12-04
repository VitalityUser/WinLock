using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using WinLock.App.Native;
using WinLock.App.Services;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.App.Views;

public partial class MainWindow : Window
{
    private sealed record KeyOption(uint VirtualKey, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed record AuditRow(
        long Sequence,
        string TimestampLocal,
        string EventType,
        string Mode,
        string Detail,
        string ShortHash);

    private static readonly IReadOnlyList<KeyOption> SupportedKeys = BuildSupportedKeys();

    private readonly LockCoordinator _coordinator;
    private readonly LockScreenManager _lockScreenManager;
    private readonly GlobalHotkeyService _hotkeyService;
    private readonly StartupRegistryService _startupService;
    private readonly TrayIconService _trayService;

    private bool _allowClose;
    private bool _shownMinimizeHint;
    private HotkeyRegistrationStatus? _lastHotkeyStatus;

    public MainWindow(
        LockCoordinator coordinator,
        LockScreenManager lockScreenManager,
        GlobalHotkeyService hotkeyService,
        StartupRegistryService startupService,
        TrayIconService trayService)
    {
        InitializeComponent();

        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _lockScreenManager = lockScreenManager ?? throw new ArgumentNullException(nameof(lockScreenManager));
        _hotkeyService = hotkeyService ?? throw new ArgumentNullException(nameof(hotkeyService));
        _startupService = startupService ?? throw new ArgumentNullException(nameof(startupService));
        _trayService = trayService ?? throw new ArgumentNullException(nameof(trayService));

        LockKeyCombo.ItemsSource = SupportedKeys;
        NativeKeyCombo.ItemsSource = SupportedKeys;

        Loaded += async (_, _) => await RefreshAllAsync();
    }

    public void UpdateHotkeyStatus(HotkeyRegistrationStatus status)
    {
        _lastHotkeyStatus = status;
        RefreshHotkeyStatusLabels();
    }

    public void PrepareForShutdown()
    {
        _allowClose = true;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
            if (!_shownMinimizeHint)
            {
                _shownMinimizeHint = true;
                _trayService.ShowNotification(
                    "WinLock Running in Tray",
                    $"Press {_coordinator.GetSettings().LockHotkey.ToDisplayString()} anytime to lock your workstation.");
            }
            return;
        }

        base.OnClosing(e);
    }

    public async Task RefreshAllAsync()
    {
        AppSettings settings = _coordinator.GetSettings();
        CredentialStatusInfo credInfo = _coordinator.GetCredentialStatus();
        WindowsHelloAvailability helloAvail = await _coordinator.CheckWindowsHelloAvailabilityAsync();
        LockoutStatus lockout = _coordinator.GetLockoutStatus();

        // Overview tab
        OverviewModeText.Text = settings.LockMode.ToString();
        OverviewModeDescText.Text = settings.LockMode switch
        {
            LockMode.NativeWindows => "Locks Windows immediately via kernel-enforced LockWorkStation().",
            LockMode.CustomOverlay => "Full-screen overlay unlocked via Argon2id + DPAPI custom credential.",
            _ => "Full-screen overlay supporting custom PIN/password, Windows Hello, and Native Windows Lock escalation."
        };

        if (credInfo.Tampered)
        {
            OverviewCredText.Text = "Integrity Warning";
            OverviewCredText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165));
            OverviewCredAlgoText.Text = "Stored credential failed DPAPI check. Verify Windows Hello to replace.";
        }
        else if (credInfo.Exists)
        {
            OverviewCredText.Text = $"Configured ({credInfo.Kind})";
            OverviewCredText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(134, 239, 172));
            OverviewCredAlgoText.Text = $"Algorithm: {credInfo.Algorithm} (DPAPI protected)";
        }
        else
        {
            OverviewCredText.Text = "Not Configured";
            OverviewCredText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 224, 71));
            OverviewCredAlgoText.Text = "Optional — configure in Authentication & Security tab.";
        }

        OverviewHelloText.Text = helloAvail switch
        {
            WindowsHelloAvailability.Available => "Available & Ready",
            WindowsHelloAvailability.NotConfigured => "Not Configured in Windows",
            WindowsHelloAvailability.DeviceNotPresent => "Hardware Not Present",
            WindowsHelloAvailability.DisabledByPolicy => "Disabled by Policy",
            _ => "Unavailable"
        };
        OverviewHelloText.Foreground = new SolidColorBrush(
            helloAvail == WindowsHelloAvailability.Available
                ? System.Windows.Media.Color.FromRgb(134, 239, 172)
                : System.Windows.Media.Color.FromRgb(253, 224, 71));

        OverviewHotkeysText.Text = $"{settings.LockHotkey.ToDisplayString()}  |  {settings.NativeLockHotkey.ToDisplayString()}";
        OverviewLockoutText.Text = lockout.IsLockedOut
            ? $"Locked out ({Math.Ceiling(lockout.Remaining.TotalSeconds)}s remaining), {lockout.ConsecutiveFailures} failures."
            : $"Consecutive failed attempts: {lockout.ConsecutiveFailures} (lockout at {settings.MaxFailedAttemptsBeforeLockout}, escalate at {settings.AutoEscalateToWindowsLockAttempts}).";

        // Auth & Security tab
        bool hasCred = credInfo.Exists;
        CurrentSecretLabel.Visibility = hasCred ? Visibility.Visible : Visibility.Collapsed;
        CurrentSecretBox.Visibility = hasCred ? Visibility.Visible : Visibility.Collapsed;
        RemoveCredentialButton.IsEnabled = hasCred;
        CredConfigSubtitle.Text = hasCred
            ? "Update or remove your custom credential. Enter your current PIN/password, or leave current blank to verify with Windows Hello."
            : "Set an optional custom PIN (4-16 digits) or password (8+ chars) for Custom Overlay and Hybrid modes.";

        SelectComboByTag(LockModeCombo, settings.LockMode.ToString());
        MaxAttemptsBox.Text = settings.MaxFailedAttemptsBeforeLockout.ToString();
        AutoEscalateBox.Text = settings.AutoEscalateToWindowsLockAttempts.ToString();
        BaseLockoutBox.Text = settings.BaseLockoutSeconds.ToString();
        MaxLockoutBox.Text = settings.MaxLockoutSeconds.ToString();
        RequireAuthExitCheck.IsChecked = settings.RequireAuthToExit;
        RequireAuthSettingsCheck.IsChecked = settings.RequireAuthForSettings;
        CoverAllMonitorsCheck.IsChecked = settings.CoverAllMonitors;
        StartWithWindowsCheck.IsChecked = _startupService.IsEnabled() || settings.StartWithWindows;
        StartMinimizedCheck.IsChecked = settings.StartMinimizedToTray;

        // Hotkeys tab
        ApplyHotkeyToControls(settings.LockHotkey, LockCtrlCheck, LockAltCheck, LockShiftCheck, LockWinCheck, LockKeyCombo);
        ApplyHotkeyToControls(settings.NativeLockHotkey, NativeCtrlCheck, NativeAltCheck, NativeShiftCheck, NativeWinCheck, NativeKeyCombo);
        RefreshHotkeyStatusLabels();

        // Audit Log tab
        RefreshAuditLog(verifyChain: true);
    }

    private void RefreshHotkeyStatusLabels()
    {
        AppSettings settings = _coordinator.GetSettings();
        if (_lastHotkeyStatus is null)
        {
            LockHotkeyStatusText.Text = $"Configured: {settings.LockHotkey.ToDisplayString()}";
            NativeHotkeyStatusText.Text = $"Configured: {settings.NativeLockHotkey.ToDisplayString()}";
            return;
        }

        LockHotkeyStatusText.Text = _lastHotkeyStatus.LockRegistered
            ? $"Active: {settings.LockHotkey.ToDisplayString()}"
            : $"Conflict: {settings.LockHotkey.ToDisplayString()} could not be registered (already used by another app).";
        LockHotkeyStatusText.Foreground = new SolidColorBrush(
            _lastHotkeyStatus.LockRegistered
                ? System.Windows.Media.Color.FromRgb(134, 239, 172)
                : System.Windows.Media.Color.FromRgb(252, 165, 165));

        NativeHotkeyStatusText.Text = _lastHotkeyStatus.NativeLockRegistered
            ? $"Active: {settings.NativeLockHotkey.ToDisplayString()}"
            : $"Conflict: {settings.NativeLockHotkey.ToDisplayString()} could not be registered (already used by another app).";
        NativeHotkeyStatusText.Foreground = new SolidColorBrush(
            _lastHotkeyStatus.NativeLockRegistered
                ? System.Windows.Media.Color.FromRgb(134, 239, 172)
                : System.Windows.Media.Color.FromRgb(252, 165, 165));
    }

    private async void LockNowButton_Click(object sender, RoutedEventArgs e)
    {
        LockActionResult result = await _lockScreenManager.LockAsync();
        if (!result.NativeLockTriggered && !result.ShowCustomOverlay && result.ErrorMessage is not null)
        {
            SetFooter(result.ErrorMessage, isError: true);
            System.Windows.MessageBox.Show(this, result.ErrorMessage, "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        else
        {
            SetFooter($"Lock activated ({result.EffectiveMode}).");
        }
    }

    private void NativeLockButton_Click(object sender, RoutedEventArgs e)
    {
        bool ok = _coordinator.TriggerNativeWindowsLock("Manual lock from Settings window");
        SetFooter(ok ? "Native Windows Lock triggered." : "Failed to trigger Windows Lock.", isError: !ok);
    }

    private async void CustomLockButton_Click(object sender, RoutedEventArgs e)
    {
        LockActionResult result = await _lockScreenManager.LockAsync(LockMode.CustomOverlay);
        if (!result.ShowCustomOverlay && result.ErrorMessage is not null)
        {
            SetFooter(result.ErrorMessage, isError: true);
            System.Windows.MessageBox.Show(this, result.ErrorMessage, "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void TestHelloButton_Click(object sender, RoutedEventArgs e)
    {
        TestHelloButton.IsEnabled = false;
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            WindowsHelloResult result = await _coordinator.VerifyWindowsHelloAsync(hwnd, "WinLock Windows Hello Verification Test");
            SetFooter($"Windows Hello result: {result}.", isError: result != WindowsHelloResult.Verified);
            await RefreshAllAsync();
        }
        finally
        {
            TestHelloButton.IsEnabled = true;
        }
    }

    private void CredKindCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (CredPolicyHintText is null)
        {
            return;
        }

        CredentialKind kind = GetSelectedCredentialKind();
        CredPolicyHintText.Text = kind == CredentialKind.Pin
            ? "PINs must be 4-16 digits and cannot be sequential (1234) or all identical (0000)."
            : "Passwords must be 8-128 chars with at least 2 character classes (or 14+ char passphrase).";
    }

    private void SaveCredentialButton_Click(object sender, RoutedEventArgs e)
    {
        CredentialKind kind = GetSelectedCredentialKind();
        string current = CurrentSecretBox.Password;
        string next = NewSecretBox.Password;
        string confirm = ConfirmSecretBox.Password;

        if (!string.Equals(next, confirm, StringComparison.Ordinal))
        {
            SetFooter("New secret and confirmation do not match.", isError: true);
            return;
        }

        bool verifiedHello = false;
        if (_coordinator.GetCredentialStatus().Exists && string.IsNullOrEmpty(current))
        {
            var dialog = new VerifyAuthDialog(
                _coordinator,
                "Verify Identity to Update Credential",
                "Verify your current custom credential or Windows Hello before saving changes.")
            {
                Owner = this
            };

            if (dialog.ShowDialog() != true)
            {
                SetFooter("Credential update canceled.", isError: true);
                return;
            }

            verifiedHello = dialog.VerifiedByWindowsHello;
            if (!verifiedHello)
            {
                current = dialog.VerifiedSecret ?? string.Empty;
            }
        }

        CredentialMutationResult result = _coordinator.SetCredential(
            next.AsSpan(),
            kind,
            current.AsSpan(),
            verifiedHello);

        CurrentSecretBox.Clear();
        NewSecretBox.Clear();
        ConfirmSecretBox.Clear();

        if (!result.Succeeded)
        {
            SetFooter(result.ErrorMessage ?? "Failed to update credential.", isError: true);
            System.Windows.MessageBox.Show(this, result.ErrorMessage ?? "Failed to update credential.", "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SetFooter($"Custom {kind} saved and protected with Argon2id + DPAPI.");
        _ = RefreshAllAsync();
    }

    private void RemoveCredentialButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new VerifyAuthDialog(
            _coordinator,
            "Verify Identity to Remove Credential",
            "Confirm your current credential or Windows Hello before clearing your custom PIN/password.")
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true)
        {
            SetFooter("Removal canceled.");
            return;
        }

        CredentialMutationResult result = _coordinator.RemoveCredential(
            (dialog.VerifiedSecret ?? string.Empty).AsSpan(),
            dialog.VerifiedByWindowsHello);

        if (!result.Succeeded)
        {
            SetFooter(result.ErrorMessage ?? "Could not remove custom credential.", isError: true);
            return;
        }

        CurrentSecretBox.Clear();
        NewSecretBox.Clear();
        ConfirmSecretBox.Clear();
        SetFooter("Custom credential removed.");
        _ = RefreshAllAsync();
    }

    private void SaveSettingsButton_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(MaxAttemptsBox.Text, out int maxAttempts) ||
            !int.TryParse(AutoEscalateBox.Text, out int autoEscalate) ||
            !int.TryParse(BaseLockoutBox.Text, out int baseLockout) ||
            !int.TryParse(MaxLockoutBox.Text, out int maxLockout))
        {
            SetFooter("Lockout thresholds and durations must be valid integers.", isError: true);
            return;
        }

        LockMode selectedMode = Enum.TryParse<LockMode>(GetSelectedTag(LockModeCombo), out var parsedMode)
            ? parsedMode
            : LockMode.Hybrid;

        AppSettings current = _coordinator.GetSettings();
        bool startWithWindows = StartWithWindowsCheck.IsChecked == true;

        AppSettings updated = current with
        {
            LockMode = selectedMode,
            MaxFailedAttemptsBeforeLockout = maxAttempts,
            AutoEscalateToWindowsLockAttempts = autoEscalate,
            BaseLockoutSeconds = baseLockout,
            MaxLockoutSeconds = maxLockout,
            RequireAuthToExit = RequireAuthExitCheck.IsChecked == true,
            RequireAuthForSettings = RequireAuthSettingsCheck.IsChecked == true,
            CoverAllMonitors = CoverAllMonitorsCheck.IsChecked == true,
            StartWithWindows = startWithWindows,
            StartMinimizedToTray = StartMinimizedCheck.IsChecked == true
        };

        SettingsValidationResult validation = _coordinator.UpdateSettings(updated);
        if (!validation.IsValid)
        {
            string msg = string.Join(" ", validation.Errors);
            SetFooter(msg, isError: true);
            System.Windows.MessageBox.Show(this, msg, "Invalid Settings", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        bool regOk = _startupService.SetEnabled(startWithWindows);
        SetFooter(regOk
            ? "Security settings saved."
            : "Security settings saved (failed to update Windows Startup registry entry).");
        _ = RefreshAllAsync();
    }

    private void SaveHotkeysButton_Click(object sender, RoutedEventArgs e)
    {
        HotkeyBinding lockBinding = BuildHotkeyFromControls(LockCtrlCheck, LockAltCheck, LockShiftCheck, LockWinCheck, LockKeyCombo);
        HotkeyBinding nativeBinding = BuildHotkeyFromControls(NativeCtrlCheck, NativeAltCheck, NativeShiftCheck, NativeWinCheck, NativeKeyCombo);

        AppSettings updated = _coordinator.GetSettings() with
        {
            LockHotkey = lockBinding,
            NativeLockHotkey = nativeBinding
        };

        SettingsValidationResult validation = _coordinator.UpdateSettings(updated);
        if (!validation.IsValid)
        {
            string msg = string.Join(" ", validation.Errors);
            SetFooter(msg, isError: true);
            System.Windows.MessageBox.Show(this, msg, "Invalid Hotkeys", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        HotkeyRegistrationStatus regStatus = _hotkeyService.ApplyBindings(validation.Normalized.LockHotkey, validation.Normalized.NativeLockHotkey);
        _lastHotkeyStatus = regStatus;
        _trayService.UpdateHotkeys(
            validation.Normalized.LockHotkey.ToDisplayString(),
            validation.Normalized.NativeLockHotkey.ToDisplayString());

        RefreshHotkeyStatusLabels();
        SetFooter(regStatus.WarningMessage ?? "Global hotkeys updated and active.", isError: regStatus.WarningMessage is not null);
        _ = RefreshAllAsync();
    }

    private void ResetHotkeysButton_Click(object sender, RoutedEventArgs e)
    {
        ApplyHotkeyToControls(HotkeyBinding.DefaultLock, LockCtrlCheck, LockAltCheck, LockShiftCheck, LockWinCheck, LockKeyCombo);
        ApplyHotkeyToControls(HotkeyBinding.DefaultNativeLock, NativeCtrlCheck, NativeAltCheck, NativeShiftCheck, NativeWinCheck, NativeKeyCombo);
        SaveHotkeysButton_Click(sender, e);
    }

    private void VerifyAuditButton_Click(object sender, RoutedEventArgs e)
    {
        RefreshAuditLog(verifyChain: true);
    }

    private void RefreshAuditButton_Click(object sender, RoutedEventArgs e)
    {
        RefreshAuditLog(verifyChain: true);
    }

    private void RefreshAuditLog(bool verifyChain)
    {
        IReadOnlyList<AuditEntry> entries = _coordinator.ReadRecentAuditEntries(200);
        AuditGrid.ItemsSource = entries.Select(e => new AuditRow(
            e.Sequence,
            e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
            e.EventType.ToString(),
            e.Mode,
            e.Detail,
            e.EntryHash.Length >= 12 ? e.EntryHash[..12] + "..." : e.EntryHash)).ToList();

        if (verifyChain)
        {
            AuditVerificationResult verification = _coordinator.VerifyAuditChain();
            if (verification.IsValid)
            {
                AuditStatusText.Text = $"Hash Chain Verified ({verification.TotalEntries} entries intact)";
                AuditStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(134, 239, 172));
            }
            else
            {
                AuditStatusText.Text = $"Tampering Detected at #{verification.FirstBrokenSequence}: {verification.ErrorMessage}";
                AuditStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(252, 165, 165));
            }
        }
    }

    private CredentialKind GetSelectedCredentialKind()
    {
        string? tag = GetSelectedTag(CredKindCombo);
        return string.Equals(tag, "Password", StringComparison.Ordinal)
            ? CredentialKind.Password
            : CredentialKind.Pin;
    }

    private static string? GetSelectedTag(System.Windows.Controls.ComboBox combo)
        => (combo.SelectedItem as ComboBoxItem)?.Tag?.ToString();

    private static void SelectComboByTag(System.Windows.Controls.ComboBox combo, string tag)
    {
        foreach (object item in combo.Items)
        {
            if (item is ComboBoxItem cbi && string.Equals(cbi.Tag?.ToString(), tag, StringComparison.Ordinal))
            {
                combo.SelectedItem = cbi;
                return;
            }
        }
    }

    private static void ApplyHotkeyToControls(
        HotkeyBinding binding,
        System.Windows.Controls.CheckBox ctrl,
        System.Windows.Controls.CheckBox alt,
        System.Windows.Controls.CheckBox shift,
        System.Windows.Controls.CheckBox win,
        System.Windows.Controls.ComboBox keyCombo)
    {
        ctrl.IsChecked = binding.Modifiers.HasFlag(HotkeyModifiers.Control);
        alt.IsChecked = binding.Modifiers.HasFlag(HotkeyModifiers.Alt);
        shift.IsChecked = binding.Modifiers.HasFlag(HotkeyModifiers.Shift);
        win.IsChecked = binding.Modifiers.HasFlag(HotkeyModifiers.Win);

        KeyOption? match = SupportedKeys.FirstOrDefault(k => k.VirtualKey == binding.VirtualKey);
        keyCombo.SelectedItem = match ?? SupportedKeys.First(k => k.VirtualKey == 0x4C);
    }

    private static HotkeyBinding BuildHotkeyFromControls(
        System.Windows.Controls.CheckBox ctrl,
        System.Windows.Controls.CheckBox alt,
        System.Windows.Controls.CheckBox shift,
        System.Windows.Controls.CheckBox win,
        System.Windows.Controls.ComboBox keyCombo)
    {
        HotkeyModifiers mods = HotkeyModifiers.None;
        if (ctrl.IsChecked == true) mods |= HotkeyModifiers.Control;
        if (alt.IsChecked == true) mods |= HotkeyModifiers.Alt;
        if (shift.IsChecked == true) mods |= HotkeyModifiers.Shift;
        if (win.IsChecked == true) mods |= HotkeyModifiers.Win;

        KeyOption selected = keyCombo.SelectedItem as KeyOption ?? new KeyOption(0x4C, "L");
        return new HotkeyBinding
        {
            Modifiers = mods,
            VirtualKey = selected.VirtualKey,
            KeyName = selected.Label
        };
    }

    private void SetFooter(string message, bool isError = false)
    {
        FooterStatusText.Text = message;
        FooterStatusText.Foreground = new SolidColorBrush(
            isError ? System.Windows.Media.Color.FromRgb(252, 165, 165) : System.Windows.Media.Color.FromRgb(203, 213, 225));
    }

    private static IReadOnlyList<KeyOption> BuildSupportedKeys()
    {
        var list = new List<KeyOption>();
        for (char c = 'A'; c <= 'Z'; c++)
        {
            list.Add(new KeyOption(c, c.ToString()));
        }

        for (char c = '0'; c <= '9'; c++)
        {
            list.Add(new KeyOption(c, c.ToString()));
        }

        for (int f = 1; f <= 12; f++)
        {
            list.Add(new KeyOption((uint)(0x70 + f - 1), $"F{f}"));
        }

        list.Add(new KeyOption(0x13, "Pause"));
        list.Add(new KeyOption(0x91, "ScrollLock"));
        return list;
    }
}
