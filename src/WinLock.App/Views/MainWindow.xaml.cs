using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using WinLock.App.Native;
using WinLock.App.Services;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.App.Views;

public partial class MainWindow : Window
{
    private enum DashboardPage
    {
        Dashboard = 0,
        Apps = 1,
        Security = 2,
        Audit = 3,
        Hotkeys = 4,
        Vault = 5
    }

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

    private sealed record AppRowViewModel(
        InstalledAppInfo Info,
        ImageSource? Icon,
        bool IsLocked,
        bool IsRunning,
        bool IsTemporarilyUnlocked,
        AppGuardAction GuardAction,
        string CategoryLabel,
        string Subtitle,
        string GuardActionLabel,
        string Monogram,
        bool HasSchedule,
        string ScheduleLabel)
    {
        public string DisplayName => Info.DisplayName;
        public bool HasNoIcon => Icon is null;
    }

    private sealed record VaultRowViewModel(
        VaultItemRecord Record,
        string KindGlyph,
        string OriginalName,
        string Subtitle);

    private sealed record IntruderAlertViewModel(
        IntruderAlertRecord Record,
        string Title,
        string Subtitle,
        bool HasPhoto);

    private sealed record DayActivityBar(
        string DayLabel,
        double UnlockHeight,
        double BlockHeight,
        double LockHeight);

    private sealed record RecentEventItem(
        System.Windows.Media.Brush BadgeBg,
        string BadgeGlyph,
        string Title,
        string Subtitle,
        string TimeLabel);

    private sealed record CategoryBarItem(
        string CategoryName,
        string CountLabel,
        double BarWidth);

    private static readonly IReadOnlyList<KeyOption> SupportedKeys = BuildSupportedKeys();

    private readonly LockCoordinator _coordinator;
    private readonly LockScreenManager _lockScreenManager;
    private readonly GlobalHotkeyService _hotkeyService;
    private readonly StartupRegistryService _startupService;
    private readonly TrayIconService _trayService;
    private readonly InstalledAppDiscoveryService _discoveryService;
    private readonly AppGuardService _appGuardService;
    private readonly FileVaultService _fileVaultService;

    private IReadOnlyList<DiscoveredAppSnapshot> _discoveredApps = Array.Empty<DiscoveredAppSnapshot>();
    private readonly GitHubUpdateChecker _updateChecker = new();
    private VaultPreviewSession? _activeVaultPreview;
    private bool _allowClose;
    private bool _shownMinimizeHint;
    private bool _isScanningApps;
    private HotkeyRegistrationStatus? _lastHotkeyStatus;

    public MainWindow(
        LockCoordinator coordinator,
        LockScreenManager lockScreenManager,
        GlobalHotkeyService hotkeyService,
        StartupRegistryService startupService,
        TrayIconService trayService,
        InstalledAppDiscoveryService discoveryService,
        AppGuardService appGuardService,
        FileVaultService fileVaultService)
    {
        InitializeComponent();

        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _lockScreenManager = lockScreenManager ?? throw new ArgumentNullException(nameof(lockScreenManager));
        _hotkeyService = hotkeyService ?? throw new ArgumentNullException(nameof(hotkeyService));
        _startupService = startupService ?? throw new ArgumentNullException(nameof(startupService));
        _trayService = trayService ?? throw new ArgumentNullException(nameof(trayService));
        _discoveryService = discoveryService ?? throw new ArgumentNullException(nameof(discoveryService));
        _appGuardService = appGuardService ?? throw new ArgumentNullException(nameof(appGuardService));
        _fileVaultService = fileVaultService ?? throw new ArgumentNullException(nameof(fileVaultService));

        LockKeyCombo.ItemsSource = SupportedKeys;
        NativeKeyCombo.ItemsSource = SupportedKeys;
        BossKeyCombo.ItemsSource = SupportedKeys;

        _appGuardService.GuardActivityChanged += (_, _) =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                RefreshDashboardMetricsAndLists();
                RefreshVaultAndIntruders();
                RefreshAuditLog(verifyChain: true);
            }));
        };

        Loaded += async (_, _) =>
        {
            await RefreshAllAsync();
            await ScanInstalledAppsAsync();
        };
    }

    public void UpdateHotkeyStatus(HotkeyRegistrationStatus status)
    {
        _lastHotkeyStatus = status;
        RefreshHotkeyStatusLabels();
    }

    public void PrepareForShutdown()
    {
        _allowClose = true;
        CloseAndClearVaultPreview();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        CloseAndClearVaultPreview();
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
            if (!_shownMinimizeHint)
            {
                _shownMinimizeHint = true;
                _trayService.ShowNotification(
                    "WinLock Privacy Guard Active",
                    $"WinLock stays running in the system tray. Press {_coordinator.GetSettings().LockHotkey.ToDisplayString()} to lock screen.");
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

        // Profile card
        string user = Environment.UserName;
        ProfileUsernameText.Text = string.IsNullOrWhiteSpace(user) ? "Windows User" : user;
        ProfileInitialsText.Text = BuildInitials(ProfileUsernameText.Text);

        string credSummary = credInfo.Tampered
            ? "Credential Warning"
            : (credInfo.Exists ? $"{credInfo.Kind} Active" : "No Custom PIN");
        string helloSummary = helloAvail == WindowsHelloAvailability.Available ? "Windows Hello Ready" : "Hello Unavailable";
        ProfileAuthSummaryText.Text = $"{credSummary} · {helloSummary}";

        SecurityHelloStatusText.Text = helloAvail switch
        {
            WindowsHelloAvailability.Available => "Windows Hello: Available & Ready",
            WindowsHelloAvailability.NotConfigured => "Windows Hello: Not Configured in Windows",
            WindowsHelloAvailability.DeviceNotPresent => "Windows Hello: Hardware Not Present",
            WindowsHelloAvailability.DisabledByPolicy => "Windows Hello: Disabled by Policy",
            _ => "Windows Hello: Unavailable"
        };

        // Guard engine card
        StatGuardStatusText.Text = settings.AppGuardEnabled ? "Active" : "Paused";
        GuardPulseDot.Fill = new SolidColorBrush(
            settings.AppGuardEnabled
                ? System.Windows.Media.Color.FromRgb(34, 197, 94)
                : System.Windows.Media.Color.FromRgb(245, 158, 11));
        DashboardToggleGuardBtn.Content = settings.AppGuardEnabled ? "Pause" : "Resume";
        StatGuardModeSubText.Text = $"{settings.LockMode} · Argon2id + DPAPI";

        // Auth & guard settings controls
        bool hasCred = credInfo.Exists;
        CurrentSecretLabel.Visibility = hasCred ? Visibility.Visible : Visibility.Collapsed;
        CurrentSecretBox.Visibility = hasCred ? Visibility.Visible : Visibility.Collapsed;
        RemoveCredentialButton.IsEnabled = hasCred;
        CredConfigSubtitle.Text = hasCred
            ? "Update or remove your custom credential. Enter current PIN/password or leave blank to verify via Windows Hello."
            : "Set a custom PIN (4-16 digits) or password (8+ chars) to unlock protected apps and screen locks.";

        AppGuardEnabledCheck.IsChecked = settings.AppGuardEnabled;
        RequireAuthAppChangesCheck.IsChecked = settings.RequireAuthForAppChanges;
        RelockOnScreenLockCheck.IsChecked = settings.RelockAppsOnScreenLock;
        ProtectAdminToolsCheck.IsChecked = settings.ProtectSystemAdminTools;
        ProtectCommandShellsCheck.IsChecked = settings.ProtectCommandShells;
        CloakLockedWindowsCheck.IsChecked = settings.CloakLockedWindows;
        EnableWatchdogCheck.IsChecked = settings.EnableWatchdogTask;
        IdleLockScreenCheck.IsChecked = settings.IdleLockScreen;
        UpdateProfileButtonsVisual(settings.ActiveProfile);
        _trayService.UpdateActiveProfile(settings.ActiveProfile);
        CaptureIntruderAlertsCheck.IsChecked = settings.CaptureIntruderAlerts;
        CaptureIntruderPhotoCheck.IsChecked = settings.CaptureIntruderPhoto;
        RequireAuthExitCheck.IsChecked = settings.RequireAuthToExit;
        RequireAuthSettingsCheck.IsChecked = settings.RequireAuthForSettings;
        CoverAllMonitorsCheck.IsChecked = settings.CoverAllMonitors;
        bool autoStartEnabled = _startupService.IsEnabled();
        StartWithWindowsCheck.IsChecked = autoStartEnabled;
        AutoStartBootToggleBtn.Tag = autoStartEnabled ? "True" : "False";
        UseTaskSchedulerCheck.IsChecked = settings.UseTaskSchedulerStartup;
        StartMinimizedCheck.IsChecked = settings.StartMinimizedToTray;

        SelectComboByTag(LockModeCombo, settings.LockMode.ToString());
        AppUnlockMinutesBox.Text = settings.DefaultAppUnlockMinutes.ToString();
        IdleRelockBox.Text = settings.IdleRelockMinutes.ToString();
        IntruderThresholdBox.Text = settings.IntruderAlertThreshold.ToString();
        MaxAttemptsBox.Text = settings.MaxFailedAttemptsBeforeLockout.ToString();
        AutoEscalateBox.Text = settings.AutoEscalateToWindowsLockAttempts.ToString();
        BaseLockoutBox.Text = settings.BaseLockoutSeconds.ToString();
        MaxLockoutBox.Text = settings.MaxLockoutSeconds.ToString();

        RecoveryKeyStatusText.Text = _coordinator.HasRecoveryKey()
            ? "Status: Active (Argon2id + DPAPI protected)"
            : "Status: Not generated yet (recommended backup)";
        RecoveryKeyStatusText.Foreground = new SolidColorBrush(
            _coordinator.HasRecoveryKey()
                ? System.Windows.Media.Color.FromRgb(134, 239, 172)
                : System.Windows.Media.Color.FromRgb(253, 224, 71));

        // Hotkeys
        ApplyHotkeyToControls(settings.LockHotkey, LockCtrlCheck, LockAltCheck, LockShiftCheck, LockWinCheck, LockKeyCombo);
        ApplyHotkeyToControls(settings.NativeLockHotkey, NativeCtrlCheck, NativeAltCheck, NativeShiftCheck, NativeWinCheck, NativeKeyCombo);
        ApplyHotkeyToControls(settings.BossKeyHotkey, BossCtrlCheck, BossAltCheck, BossShiftCheck, BossWinCheck, BossKeyCombo);
        RefreshHotkeyStatusLabels();

        RefreshDashboardMetricsAndLists();
        RefreshVaultAndIntruders();
        RefreshAuditLog(verifyChain: true);
    }

    private async Task ScanInstalledAppsAsync()
    {
        if (_isScanningApps)
        {
            return;
        }

        _isScanningApps = true;
        DashboardEmptyAppsText.Text = "Scanning installed Windows applications...";
        DashboardEmptyAppsText.Visibility = _discoveredApps.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        try
        {
            var rules = _coordinator.GetAppLockRules().Rules;
            _discoveredApps = await _discoveryService.DiscoverAsync(rules);
            RefreshDashboardMetricsAndLists();
            SetFooter($"Discovered {_discoveredApps.Count} installed & active applications.");
        }
        catch (Exception ex)
        {
            SetFooter($"App scan warning: {ex.Message}", isError: true);
        }
        finally
        {
            _isScanningApps = false;
        }
    }

    private void RefreshDashboardMetricsAndLists()
    {
        AppLockRuleSnapshot snapshot = _coordinator.GetAppLockRules();
        IReadOnlyList<LockedAppRule> rules = snapshot.Rules;
        var rulesById = rules.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var lockedRules = rules.Where(r => r.IsLocked).ToList();
        var unlockedSessionIds = new HashSet<string>(_coordinator.GetTemporarilyUnlockedAppIds(), StringComparer.OrdinalIgnoreCase);

        _trayService.UpdateAppGuardSummary(lockedRules.Count);

        long totalBlocks = rules.Sum(r => r.BlockedCount);
        int runningLockedCount = _discoveredApps.Count(a =>
            rulesById.TryGetValue(a.Info.Id, out var r) && r.IsLocked && a.IsRunning);

        StatLockedCountText.Text = lockedRules.Count.ToString();
        StatInstalledTotalText.Text = $"of {_discoveredApps.Count} installed apps";
        StatBlockedCountText.Text = totalBlocks.ToString();
        StatRunningLockedText.Text = $"{runningLockedCount} locked app(s) running now";
        SidebarActiveSessionsText.Text = unlockedSessionIds.Count.ToString();

        // Filter installed apps
        string query = (SearchBox?.Text ?? string.Empty).Trim();
        string filterTag = GetSelectedTag(HeaderFilterCombo) ?? "All";

        var viewModels = new List<AppRowViewModel>(_discoveredApps.Count);
        foreach (DiscoveredAppSnapshot snap in _discoveredApps)
        {
            rulesById.TryGetValue(snap.Info.Id, out LockedAppRule? rule);
            bool isLocked = rule?.IsLocked ?? false;
            AppGuardAction action = rule?.GuardAction ?? GetSelectedDefaultGuardAction();
            bool isTempUnlocked = isLocked && unlockedSessionIds.Contains(snap.Info.Id);

            if (!MatchesFilter(snap, isLocked, filterTag, query))
            {
                continue;
            }

            string subtitle = !string.IsNullOrWhiteSpace(snap.Info.Publisher)
                ? $"{snap.Info.ExecutableName} · {snap.Info.Publisher}"
                : snap.Info.ExecutablePath;
            if (!string.IsNullOrWhiteSpace(rule?.WindowTitleKeywords))
            {
                subtitle = string.IsNullOrEmpty(snap.Info.ExecutableName)
                    ? $"Title Keywords: {rule.WindowTitleKeywords}"
                    : $"{snap.Info.ExecutableName} · Keywords: {rule.WindowTitleKeywords}";
            }

            string monogram = string.IsNullOrWhiteSpace(snap.Info.DisplayName)
                ? "A"
                : snap.Info.DisplayName.Trim()[0].ToString().ToUpperInvariant();

            bool hasSchedule = isLocked && rule is not null && rule.ScheduleEnabled;
            string schedLabel = hasSchedule ? AppScheduleEvaluator.FormatScheduleSummary(rule!) : string.Empty;
            if (isLocked && !string.IsNullOrWhiteSpace(rule?.WindowTitleKeywords))
            {
                schedLabel = string.IsNullOrEmpty(schedLabel) ? "Title Filter" : $"{schedLabel} · Title Filter";
                hasSchedule = true;
            }

            viewModels.Add(new AppRowViewModel(
                snap.Info,
                snap.Icon,
                isLocked,
                snap.IsRunning,
                isTempUnlocked,
                action,
                snap.Info.Category.ToString(),
                subtitle,
                action == AppGuardAction.TerminateAndPrompt ? "Strict Block" : "Minimize Shield",
                monogram,
                hasSchedule,
                schedLabel));
        }

        // Order locked & running apps to top when viewing All
        var ordered = viewModels
            .OrderByDescending(v => v.IsLocked)
            .ThenByDescending(v => v.IsRunning)
            .ThenBy(v => v.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        DashboardAppsList.ItemsSource = ordered;
        FullAppsList.ItemsSource = ordered;

        DashboardAppCountBadge.Text = $"Showing {ordered.Count} of {_discoveredApps.Count}";
        AppsManagerSubtitle.Text = $"{lockedRules.Count} locked · {_discoveredApps.Count} discovered Windows apps";

        if (ordered.Count == 0 && !_isScanningApps)
        {
            DashboardEmptyAppsText.Text = string.IsNullOrWhiteSpace(query)
                ? "No applications match the selected filter."
                : $"No installed applications match \"{query}\".";
            DashboardEmptyAppsText.Visibility = Visibility.Visible;
        }
        else if (ordered.Count > 0)
        {
            DashboardEmptyAppsText.Visibility = Visibility.Collapsed;
        }

        RefreshCategoryBars(lockedRules);
        RefreshActivityChartsAndRecentEvents();
    }

    private static bool MatchesFilter(DiscoveredAppSnapshot snap, bool isLocked, string filterTag, string query)
    {
        if (!string.IsNullOrWhiteSpace(query))
        {
            bool matchesQuery =
                snap.Info.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                snap.Info.ExecutableName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                snap.Info.Publisher.Contains(query, StringComparison.OrdinalIgnoreCase);

            if (!matchesQuery)
            {
                return false;
            }
        }

        return filterTag switch
        {
            "Locked" => isLocked,
            "Running" => snap.IsRunning,
            "Browser" => snap.Info.Category == AppCategory.Browser,
            "Messaging" => snap.Info.Category == AppCategory.Messaging,
            _ => true
        };
    }

    private void RefreshCategoryBars(IReadOnlyList<LockedAppRule> lockedRules)
    {
        int totalLocked = Math.Max(1, lockedRules.Count);
        int browsers = lockedRules.Count(r => r.Category == AppCategory.Browser);
        int messaging = lockedRules.Count(r => r.Category == AppCategory.Messaging);
        int dev = lockedRules.Count(r => r.Category == AppCategory.Developer);
        int mediaProd = lockedRules.Count(r => r.Category is AppCategory.Media or AppCategory.Productivity or AppCategory.Gaming or AppCategory.Other);

        const double maxBarWidth = 235.0;
        var items = new[]
        {
            BuildCategoryBar("Browsers", browsers, totalLocked, lockedRules.Count, maxBarWidth),
            BuildCategoryBar("Messaging", messaging, totalLocked, lockedRules.Count, maxBarWidth),
            BuildCategoryBar("Developer", dev, totalLocked, lockedRules.Count, maxBarWidth),
            BuildCategoryBar("Media & Other", mediaProd, totalLocked, lockedRules.Count, maxBarWidth)
        };

        CategoryBarsList.ItemsSource = items;
    }

    private static CategoryBarItem BuildCategoryBar(string label, int count, int denom, int realTotal, double maxWidth)
    {
        int pct = realTotal == 0 ? 0 : (int)Math.Round(count * 100.0 / denom);
        double width = realTotal == 0 ? 8.0 : Math.Max(10.0, maxWidth * count / denom);
        return new CategoryBarItem(label, $"{count} ({pct}%)", width);
    }

    private void RefreshActivityChartsAndRecentEvents()
    {
        IReadOnlyList<AuditEntry> entries = _coordinator.ReadRecentAuditEntries(200);

        // Update badge count on rail & bell dot
        int alertCount = entries.Count(e => e.EventType is AuditEventType.AppLaunchBlocked or AuditEventType.UnlockFailed or AuditEventType.AppAccessUnlockFailed or AuditEventType.TamperDetected);
        AuditBadgeText.Text = alertCount > 99 ? "99+" : alertCount.ToString();
        AuditBadgeBorder.Visibility = alertCount > 0 ? Visibility.Visible : Visibility.Collapsed;
        BellDot.Visibility = alertCount > 0 ? Visibility.Visible : Visibility.Collapsed;

        // 7-day stacked bar chart
        DateTime todayLocal = DateTime.Now.Date;
        var days = Enumerable.Range(0, 7).Select(i => todayLocal.AddDays(-6 + i)).ToArray();

        var dayTotals = days.Select(day =>
        {
            var dayEntries = entries.Where(e => e.TimestampUtc.ToLocalTime().Date == day).ToArray();
            int unlocks = dayEntries.Count(e => e.EventType is AuditEventType.AppAccessUnlocked or AuditEventType.UnlockSucceeded);
            int blocks = dayEntries.Count(e => e.EventType is AuditEventType.AppLaunchBlocked or AuditEventType.AppAccessUnlockFailed or AuditEventType.UnlockFailed);
            int locks = dayEntries.Count(e => e.EventType is AuditEventType.LockInitiated or AuditEventType.NativeLockTriggered or AuditEventType.AppLockRuleAdded or AuditEventType.AllAppsRelocked);
            return (day, unlocks, blocks, locks, total: unlocks + blocks + locks);
        }).ToArray();

        int maxDay = Math.Max(1, dayTotals.Max(d => d.total));
        const double maxTotalPx = 88.0;

        ActivityChartItems.ItemsSource = dayTotals.Select(d =>
        {
            double scale = d.total == 0 ? 0 : maxTotalPx / maxDay;
            return new DayActivityBar(
                d.day.ToString("ddd")[..1],
                d.unlocks > 0 ? Math.Max(8, d.unlocks * scale) : 0,
                d.blocks > 0 ? Math.Max(8, d.blocks * scale) : 0,
                d.locks > 0 ? Math.Max(8, d.locks * scale) : 0);
        }).ToArray();

        // Recent 4 events feed
        var recentFeed = entries.Take(4).Select(e =>
        {
            (string colorHex, string glyph) = e.EventType switch
            {
                AuditEventType.AppLaunchBlocked => ("#EA580C", "!"),
                AuditEventType.AppAccessUnlockFailed or AuditEventType.UnlockFailed or AuditEventType.TamperDetected => ("#DC2626", "✕"),
                AuditEventType.AppAccessUnlocked or AuditEventType.UnlockSucceeded => ("#16A34A", "✓"),
                AuditEventType.AppLockRuleAdded => ("#0A84FF", "🔒"),
                _ => ("#334155", "•")
            };

            var converter = new BrushConverter();
            var brush = (System.Windows.Media.Brush)converter.ConvertFromString(colorHex)!;

            return new RecentEventItem(
                brush,
                glyph,
                FormatEventTitle(e.EventType),
                e.Detail,
                e.TimestampUtc.ToLocalTime().ToString("HH:mm"));
        }).ToArray();

        RecentEventsList.ItemsSource = recentFeed;
    }

    private static string FormatEventTitle(AuditEventType type) => type switch
    {
        AuditEventType.AppLockRuleAdded => "App Locked",
        AuditEventType.AppLockRuleRemoved => "App Lock Removed",
        AuditEventType.AppLaunchBlocked => "App Blocked",
        AuditEventType.AppAccessUnlocked => "App Unlocked",
        AuditEventType.AppAccessUnlockFailed => "App Auth Failed",
        AuditEventType.AllAppsRelocked => "All Apps Re-locked",
        AuditEventType.LockInitiated => "Screen Locked",
        AuditEventType.NativeLockTriggered => "Native OS Lock",
        AuditEventType.UnlockSucceeded => "Screen Unlocked",
        AuditEventType.UnlockFailed => "Screen Auth Failed",
        _ => type.ToString()
    };

    private async Task<bool> EnsureAuthConfiguredAsync()
    {
        if (_coordinator.HasValidCustomCredential())
        {
            return true;
        }

        if (await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available)
        {
            return true;
        }

        System.Windows.MessageBox.Show(
            this,
            "Set a Custom PIN or Password (or enable Windows Hello) before locking apps so you can always unlock them securely.",
            "Authentication Setup Required",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
        NavigateTo(DashboardPage.Security);
        NewSecretBox.Focus();
        return false;
    }

    private async Task<bool> VerifyMasterAuthIfRequiredAsync(string actionTitle, string subtitle)
    {
        if (!_coordinator.GetSettings().RequireAuthForAppChanges)
        {
            return true;
        }

        bool hasAuth = _coordinator.HasValidCustomCredential() ||
                       await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;
        if (!hasAuth)
        {
            return true;
        }

        var dialog = new VerifyAuthDialog(_coordinator, actionTitle, subtitle)
        {
            Owner = this
        };
        return dialog.ShowDialog() == true;
    }

    private async void ToggleAppLockButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not AppRowViewModel row)
        {
            return;
        }

        if (!row.IsLocked)
        {
            if (!await EnsureAuthConfiguredAsync())
            {
                return;
            }

            AppGuardAction guardAction = GetSelectedDefaultGuardAction();
            AppLockMutationResult result = _coordinator.SetAppLockRule(
                row.Info,
                isLocked: true,
                guardAction: guardAction,
                relockOnExit: true,
                unlockGraceMinutes: _coordinator.GetSettings().DefaultAppUnlockMinutes);

            if (!result.Succeeded)
            {
                SetFooter(result.ErrorMessage ?? "Could not lock application.", isError: true);
                System.Windows.MessageBox.Show(this, result.ErrorMessage ?? "Could not lock application.", "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            SetFooter($"Locked {row.DisplayName} ({guardAction}).");
            RefreshDashboardMetricsAndLists();
            RefreshAuditLog(verifyChain: true);
            _appGuardService.EnforceNow();
        }
        else
        {
            if (!await VerifyMasterAuthIfRequiredAsync(
                $"Unlock {row.DisplayName}",
                "Verify your identity before disabling privacy protection for this app."))
            {
                SetFooter("App unlock canceled.");
                return;
            }

            AppLockMutationResult result = _coordinator.SetAppLockRule(row.Info, isLocked: false);
            if (!result.Succeeded)
            {
                SetFooter(result.ErrorMessage ?? "Could not remove app lock.", isError: true);
                return;
            }

            SetFooter($"Removed privacy lock from {row.DisplayName}.");
            RefreshDashboardMetricsAndLists();
            RefreshAuditLog(verifyChain: true);
        }
    }

    private async void CycleGuardActionButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not AppRowViewModel row || !row.IsLocked)
        {
            return;
        }

        if (!await VerifyMasterAuthIfRequiredAsync(
            $"Modify {row.DisplayName} Guard Mode",
            "Verify your identity before changing privacy enforcement mode."))
        {
            return;
        }

        AppGuardAction next = row.GuardAction == AppGuardAction.MinimizeAndPrompt
            ? AppGuardAction.TerminateAndPrompt
            : AppGuardAction.MinimizeAndPrompt;

        LockedAppRule? existing = _coordinator.GetAppLockRules().Rules
            .FirstOrDefault(r => string.Equals(r.Id, row.Info.Id, StringComparison.OrdinalIgnoreCase));

        _coordinator.SetAppLockRule(
            row.Info,
            isLocked: true,
            guardAction: next,
            relockOnExit: existing?.RelockOnExit ?? true,
            unlockGraceMinutes: existing?.UnlockGraceMinutes,
            scheduleEnabled: existing?.ScheduleEnabled,
            scheduleStartTime: existing?.ScheduleStartTime,
            scheduleEndTime: existing?.ScheduleEndTime,
            scheduleDaysMask: existing?.ScheduleDaysMask,
            windowTitleKeywords: existing?.WindowTitleKeywords);
        SetFooter($"{row.DisplayName} guard mode set to {next}.");
        RefreshDashboardMetricsAndLists();
    }

    private async void EditAppRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not AppRowViewModel row)
        {
            return;
        }

        if (!await EnsureAuthConfiguredAsync())
        {
            return;
        }

        if (row.IsLocked && !await VerifyMasterAuthIfRequiredAsync(
            $"Edit {row.DisplayName} Rules",
            "Verify your identity before changing unlock grace period or scheduled lock hours."))
        {
            return;
        }

        LockedAppRule? existing = _coordinator.GetAppLockRules().Rules
            .FirstOrDefault(r => string.Equals(r.Id, row.Info.Id, StringComparison.OrdinalIgnoreCase));

        var editor = new AppRuleEditorWindow(row.Info, existing, row.Icon)
        {
            Owner = this
        };
        if (editor.ShowDialog() != true)
        {
            return;
        }

        AppLockMutationResult result = _coordinator.SetAppLockRule(
            row.Info,
            isLocked: true,
            guardAction: editor.SelectedGuardAction,
            relockOnExit: editor.RelockOnExit,
            unlockGraceMinutes: editor.UnlockGraceMinutes,
            scheduleEnabled: editor.ScheduleEnabled,
            scheduleStartTime: editor.ScheduleStartTime,
            scheduleEndTime: editor.ScheduleEndTime,
            scheduleDaysMask: editor.ScheduleDaysMask,
            windowTitleKeywords: editor.WindowTitleKeywords);

        if (!result.Succeeded)
        {
            SetFooter(result.ErrorMessage ?? "Could not save app rule.", isError: true);
            return;
        }

        SetFooter($"Updated privacy rule for {row.DisplayName}.");
        RefreshDashboardMetricsAndLists();
        RefreshAuditLog(verifyChain: true);
        _appGuardService.EnforceNow();
    }

    private void RelockSingleAppButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not AppRowViewModel row)
        {
            return;
        }

        _coordinator.RelockApp(row.Info.Id);
        SetFooter($"Re-locked {row.DisplayName}.");
        RefreshDashboardMetricsAndLists();
        _appGuardService.EnforceNow();
    }

    private async void AddAppButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await EnsureAuthConfiguredAsync())
        {
            return;
        }

        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Windows Application (.exe) to Lock",
            Filter = "Windows Applications (*.exe)|*.exe",
            CheckFileExists = true
        };

        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        string exePath = dlg.FileName;
        string exeName = AppPathNormalizer.ExtractExecutableName(exePath);
        string displayName = Path.GetFileNameWithoutExtension(exePath);
        try
        {
            var ver = FileVersionInfo.GetVersionInfo(exePath);
            if (!string.IsNullOrWhiteSpace(ver.ProductName))
            {
                displayName = ver.ProductName.Trim();
            }
        }
        catch
        {
            // Fallback to filename
        }

        var appInfo = new InstalledAppInfo
        {
            Id = AppPathNormalizer.BuildCanonicalId(exePath, exeName, displayName),
            DisplayName = displayName,
            ExecutablePath = exePath,
            ExecutableName = exeName,
            Publisher = "Custom Executable",
            Category = AppCategoryClassifier.Classify(displayName, exeName),
            IconSourcePath = exePath,
            Source = "Custom"
        };

        AppLockMutationResult result = _coordinator.SetAppLockRule(
            appInfo,
            isLocked: true,
            guardAction: GetSelectedDefaultGuardAction(),
            relockOnExit: true,
            unlockGraceMinutes: _coordinator.GetSettings().DefaultAppUnlockMinutes);

        if (!result.Succeeded)
        {
            SetFooter(result.ErrorMessage ?? "Could not lock selected executable.", isError: true);
            System.Windows.MessageBox.Show(this, result.ErrorMessage ?? "Could not lock selected executable.", "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SetFooter($"Added and locked {displayName} ({exeName}).");
        await ScanInstalledAppsAsync();
        RefreshAuditLog(verifyChain: true);
        _appGuardService.EnforceNow();
    }

    private async void AddTitleRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await EnsureAuthConfiguredAsync())
        {
            return;
        }

        (bool confirmed, string name, string keywords) = ShowTwoFieldGlassModal(
            "Lock Website or Window Title",
            "Lock specific browser tabs or windows containing keywords (works without any browser extension).",
            "Rule Display Name (e.g. WhatsApp Web):",
            "WhatsApp Web",
            "Title / Website Keywords (comma-separated):",
            "WhatsApp, web.whatsapp.com",
            "Lock Keywords");

        if (!confirmed)
        {
            return;
        }

        AppLockMutationResult result = _coordinator.SetTitleKeywordRule(
            name,
            keywords,
            GetSelectedDefaultGuardAction(),
            _coordinator.GetSettings().DefaultAppUnlockMinutes);

        if (!result.Succeeded)
        {
            SetFooter(result.ErrorMessage ?? "Could not add title rule.", isError: true);
            System.Windows.MessageBox.Show(this, result.ErrorMessage ?? "Could not add title rule.", "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        SetFooter($"Locked keyword rule '{result.Rule!.DisplayName}' ({result.Rule.WindowTitleKeywords}).");
        await ScanInstalledAppsAsync();
        RefreshAuditLog(verifyChain: true);
        _appGuardService.EnforceNow();
    }

    private async void ProfilePresetButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn ||
            !Enum.TryParse<LockProfilePreset>(btn.Tag?.ToString(), out LockProfilePreset target))
        {
            return;
        }

        AppSettings current = _coordinator.GetSettings();
        if (current.ActiveProfile == target)
        {
            return;
        }

        if (target != LockProfilePreset.Standard && !await EnsureAuthConfiguredAsync())
        {
            return;
        }

        if (target == LockProfilePreset.Standard && !await VerifyMasterAuthIfRequiredAsync(
            "Switch to Standard Profile",
            "Verify your identity before returning to Standard mode and disabling profile auto-locks."))
        {
            return;
        }

        _coordinator.SetActiveProfile(target);
        UpdateProfileButtonsVisual(target);
        _trayService.UpdateActiveProfile(target);
        SetFooter($"Privacy profile switched to {target}.");
        RefreshDashboardMetricsAndLists();
        RefreshAuditLog(verifyChain: true);
        _appGuardService.EnforceNow();
    }

    private void UpdateProfileButtonsVisual(LockProfilePreset active)
    {
        ApplyProfileButtonStyle(ProfileStandardBtn, active == LockProfilePreset.Standard);
        ApplyProfileButtonStyle(ProfileGuestBtn, active == LockProfilePreset.GuestMode);
        ApplyProfileButtonStyle(ProfileFocusBtn, active == LockProfilePreset.WorkFocus);
    }

    private static void ApplyProfileButtonStyle(System.Windows.Controls.Button btn, bool isActive)
    {
        if (btn is null) return;
        btn.Background = new SolidColorBrush(isActive
            ? System.Windows.Media.Color.FromArgb(255, 10, 132, 255)
            : System.Windows.Media.Color.FromArgb(36, 255, 255, 255));
        btn.BorderBrush = new SolidColorBrush(isActive
            ? System.Windows.Media.Color.FromArgb(140, 255, 255, 255)
            : System.Windows.Media.Color.FromArgb(54, 255, 255, 255));
    }

    private void RelockAllButton_Click(object sender, RoutedEventArgs e)
    {
        int count = _coordinator.RelockAllApps("Dashboard Re-lock All");
        SetFooter(count > 0
            ? $"Re-locked {count} active app session(s)."
            : "All protected apps are already locked.");
        RefreshDashboardMetricsAndLists();
        RefreshAuditLog(verifyChain: true);
        _appGuardService.EnforceNow();
    }

    private async void RefreshAppsButton_Click(object sender, RoutedEventArgs e)
    {
        await ScanInstalledAppsAsync();
    }

    private async void ToggleGuardEngineButton_Click(object sender, RoutedEventArgs e)
    {
        AppSettings current = _coordinator.GetSettings();
        if (current.AppGuardEnabled && !await VerifyMasterAuthIfRequiredAsync(
            "Pause App Privacy Guard",
            "Verify your identity before pausing background app protection."))
        {
            return;
        }

        AppSettings updated = current with { AppGuardEnabled = !current.AppGuardEnabled };
        _coordinator.UpdateSettings(updated);
        SetFooter(updated.AppGuardEnabled ? "App Privacy Guard resumed." : "App Privacy Guard paused.");
        await RefreshAllAsync();
    }

    private async void AutoStartBootToggleBtn_Click(object sender, RoutedEventArgs e)
    {
        bool currentlyEnabled = _startupService.IsEnabled();
        if (currentlyEnabled && !await VerifyMasterAuthIfRequiredAsync(
            "Disable Auto-Start on Boot",
            "Verify your identity before disabling WinLock automatic startup on Windows boot."))
        {
            return;
        }

        bool nextEnabled = !currentlyEnabled;
        bool useTaskScheduler = _coordinator.GetSettings().UseTaskSchedulerStartup;
        if (!_startupService.SetEnabled(nextEnabled, useTaskScheduler))
        {
            SetFooter("Failed to update Windows startup entry.", isError: true);
            return;
        }

        AppSettings updated = _coordinator.GetSettings() with { StartWithWindows = nextEnabled };
        _coordinator.UpdateSettings(updated);
        SetFooter(nextEnabled
            ? "Auto-start enabled: WinLock will launch guarded in tray at Windows boot/sign-in."
            : "Auto-start on Windows boot disabled.");
        await RefreshAllAsync();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
        RefreshDashboardMetricsAndLists();
    }

    private void HeaderFilterCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded)
        {
            return;
        }

        RefreshDashboardMetricsAndLists();
    }

    private AppGuardAction GetSelectedDefaultGuardAction()
    {
        string? tag = GetSelectedTag(DefaultGuardActionCombo);
        return string.Equals(tag, "TerminateAndPrompt", StringComparison.Ordinal)
            ? AppGuardAction.TerminateAndPrompt
            : AppGuardAction.MinimizeAndPrompt;
    }

    // Left Navigation Rail handlers
    private void NavDashboardBtn_Click(object sender, RoutedEventArgs e) => NavigateTo(DashboardPage.Dashboard);
    private void NavAppsBtn_Click(object sender, RoutedEventArgs e) => NavigateTo(DashboardPage.Apps);
    private void NavSecurityBtn_Click(object sender, RoutedEventArgs e) => NavigateTo(DashboardPage.Security);
    private void NavAuditBtn_Click(object sender, RoutedEventArgs e) => NavigateTo(DashboardPage.Audit);
    private void NavVaultBtn_Click(object sender, RoutedEventArgs e) => NavigateTo(DashboardPage.Vault);
    private void NavHotkeysBtn_Click(object sender, RoutedEventArgs e) => NavigateTo(DashboardPage.Hotkeys);

    private void NavigateTo(DashboardPage page)
    {
        DashboardView.Visibility = page == DashboardPage.Dashboard ? Visibility.Visible : Visibility.Collapsed;
        AppsView.Visibility = page == DashboardPage.Apps ? Visibility.Visible : Visibility.Collapsed;
        SecurityView.Visibility = page == DashboardPage.Security ? Visibility.Visible : Visibility.Collapsed;
        AuditView.Visibility = page == DashboardPage.Audit ? Visibility.Visible : Visibility.Collapsed;
        VaultView.Visibility = page == DashboardPage.Vault ? Visibility.Visible : Visibility.Collapsed;
        HotkeysView.Visibility = page == DashboardPage.Hotkeys ? Visibility.Visible : Visibility.Collapsed;

        NavDashboardBtn.Tag = page == DashboardPage.Dashboard ? "Active" : "Inactive";
        NavAppsBtn.Tag = page == DashboardPage.Apps ? "Active" : "Inactive";
        NavSecurityBtn.Tag = page == DashboardPage.Security ? "Active" : "Inactive";
        NavAuditBtn.Tag = page == DashboardPage.Audit ? "Active" : "Inactive";
        NavVaultBtn.Tag = page == DashboardPage.Vault ? "Active" : "Inactive";
        NavHotkeysBtn.Tag = page == DashboardPage.Hotkeys ? "Active" : "Inactive";

        if (page == DashboardPage.Audit)
        {
            RefreshAuditLog(verifyChain: true);
        }
        else if (page == DashboardPage.Vault)
        {
            RefreshVaultAndIntruders();
        }
    }

    // Window chrome handlers
    private void Header_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            MaximizeWindow_Click(sender, e);
            return;
        }

        if (e.LeftButton == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }

    private void MinimizeWindow_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaximizeWindow_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void HideToTray_Click(object sender, RoutedEventArgs e) => Close();

    private void OpenDeveloperGitHub_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo("https://github.com/VitalityUser")
            {
                UseShellExecute = true
            });
        }
        catch
        {
            SetFooter("Could not open browser for https://github.com/VitalityUser.", isError: true);
        }
    }

    // Screen lock & security handlers
    private void RefreshHotkeyStatusLabels()
    {
        AppSettings settings = _coordinator.GetSettings();
        if (_lastHotkeyStatus is null)
        {
            LockHotkeyStatusText.Text = $"Configured: {settings.LockHotkey.ToDisplayString()}";
            NativeHotkeyStatusText.Text = $"Configured: {settings.NativeLockHotkey.ToDisplayString()}";
            BossHotkeyStatusText.Text = $"Configured: {settings.BossKeyHotkey.ToDisplayString()}";
            return;
        }

        LockHotkeyStatusText.Text = _lastHotkeyStatus.LockRegistered
            ? $"Active: {settings.LockHotkey.ToDisplayString()}"
            : $"Conflict: {settings.LockHotkey.ToDisplayString()} could not be registered.";
        LockHotkeyStatusText.Foreground = new SolidColorBrush(
            _lastHotkeyStatus.LockRegistered
                ? System.Windows.Media.Color.FromRgb(134, 239, 172)
                : System.Windows.Media.Color.FromRgb(252, 165, 165));

        NativeHotkeyStatusText.Text = _lastHotkeyStatus.NativeLockRegistered
            ? $"Active: {settings.NativeLockHotkey.ToDisplayString()}"
            : $"Conflict: {settings.NativeLockHotkey.ToDisplayString()} could not be registered.";
        NativeHotkeyStatusText.Foreground = new SolidColorBrush(
            _lastHotkeyStatus.NativeLockRegistered
                ? System.Windows.Media.Color.FromRgb(134, 239, 172)
                : System.Windows.Media.Color.FromRgb(252, 165, 165));

        BossHotkeyStatusText.Text = _lastHotkeyStatus.BossKeyRegistered
            ? $"Active: {settings.BossKeyHotkey.ToDisplayString()}"
            : $"Conflict: {settings.BossKeyHotkey.ToDisplayString()} could not be registered.";
        BossHotkeyStatusText.Foreground = new SolidColorBrush(
            _lastHotkeyStatus.BossKeyRegistered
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
            RefreshDashboardMetricsAndLists();
        }
    }

    private void NativeLockButton_Click(object sender, RoutedEventArgs e)
    {
        bool ok = _coordinator.TriggerNativeWindowsLock("Manual lock from Dashboard");
        if (ok && _coordinator.GetSettings().RelockAppsOnScreenLock)
        {
            _coordinator.RelockAllApps("Screen locked");
        }

        SetFooter(ok ? "Native Windows Lock triggered." : "Failed to trigger Windows Lock.", isError: !ok);
        RefreshDashboardMetricsAndLists();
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

    private async void SaveSettingsButton_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(AppUnlockMinutesBox.Text, out int unlockMinutes) ||
            !int.TryParse(IdleRelockBox.Text, out int idleMinutes) ||
            !int.TryParse(IntruderThresholdBox.Text, out int intruderThreshold) ||
            !int.TryParse(MaxAttemptsBox.Text, out int maxAttempts) ||
            !int.TryParse(AutoEscalateBox.Text, out int autoEscalate) ||
            !int.TryParse(BaseLockoutBox.Text, out int baseLockout) ||
            !int.TryParse(MaxLockoutBox.Text, out int maxLockout))
        {
            SetFooter("Numeric thresholds, idle minutes, and grace minutes must be valid integers.", isError: true);
            return;
        }

        LockMode selectedMode = Enum.TryParse<LockMode>(GetSelectedTag(LockModeCombo), out var parsedMode)
            ? parsedMode
            : LockMode.Hybrid;

        AppSettings current = _coordinator.GetSettings();
        bool startWithWindows = StartWithWindowsCheck.IsChecked == true;
        bool useTaskScheduler = UseTaskSchedulerCheck.IsChecked == true;
        bool protectAdminTools = ProtectAdminToolsCheck.IsChecked == true;
        bool protectCommandShells = ProtectCommandShellsCheck.IsChecked == true;
        bool cloakLockedWindows = CloakLockedWindowsCheck.IsChecked == true;
        bool enableWatchdog = EnableWatchdogCheck.IsChecked == true;

        if (current.StartWithWindows && !startWithWindows && !await VerifyMasterAuthIfRequiredAsync(
            "Disable Auto-Start on Boot",
            "Verify your identity before disabling WinLock automatic startup on Windows boot."))
        {
            StartWithWindowsCheck.IsChecked = true;
            return;
        }

        if ((current.ProtectSystemAdminTools && !protectAdminTools) ||
            (current.ProtectCommandShells && !protectCommandShells))
        {
            if (!await VerifyMasterAuthIfRequiredAsync(
                "Disable Anti-Tamper Protection",
                "Verify your identity before removing protection from system admin tools or shells."))
            {
                ProtectAdminToolsCheck.IsChecked = current.ProtectSystemAdminTools;
                ProtectCommandShellsCheck.IsChecked = current.ProtectCommandShells;
                return;
            }
        }

        if (current.EnableWatchdogTask && !enableWatchdog && !await VerifyMasterAuthIfRequiredAsync(
            "Disable WinLock Watchdog",
            "Verify your identity before disabling watchdog auto-restart protection."))
        {
            EnableWatchdogCheck.IsChecked = true;
            return;
        }

        AppSettings updated = current with
        {
            LockMode = selectedMode,
            AppGuardEnabled = AppGuardEnabledCheck.IsChecked == true,
            RequireAuthForAppChanges = RequireAuthAppChangesCheck.IsChecked == true,
            RelockAppsOnScreenLock = RelockOnScreenLockCheck.IsChecked == true,
            ProtectSystemAdminTools = protectAdminTools,
            ProtectCommandShells = protectCommandShells,
            CloakLockedWindows = cloakLockedWindows,
            EnableWatchdogTask = enableWatchdog,
            IdleRelockMinutes = idleMinutes,
            IdleLockScreen = IdleLockScreenCheck.IsChecked == true,
            CaptureIntruderAlerts = CaptureIntruderAlertsCheck.IsChecked == true,
            CaptureIntruderPhoto = CaptureIntruderPhotoCheck.IsChecked == true,
            IntruderAlertThreshold = intruderThreshold,
            DefaultAppUnlockMinutes = unlockMinutes,
            MaxFailedAttemptsBeforeLockout = maxAttempts,
            AutoEscalateToWindowsLockAttempts = autoEscalate,
            BaseLockoutSeconds = baseLockout,
            MaxLockoutSeconds = maxLockout,
            RequireAuthToExit = RequireAuthExitCheck.IsChecked == true,
            RequireAuthForSettings = RequireAuthSettingsCheck.IsChecked == true,
            CoverAllMonitors = CoverAllMonitorsCheck.IsChecked == true,
            StartWithWindows = startWithWindows,
            UseTaskSchedulerStartup = useTaskScheduler,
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

        if (current.ProtectSystemAdminTools != protectAdminTools || current.ProtectCommandShells != protectCommandShells)
        {
            _coordinator.LogLifecycleEvent(
                AuditEventType.AdminToolsGuardToggled,
                "AntiTamper",
                $"ProtectAdminTools={protectAdminTools}, ProtectCommandShells={protectCommandShells}.");
        }

        if (current.EnableWatchdogTask != enableWatchdog)
        {
            _startupService.SetWatchdogEnabled(enableWatchdog);
            _coordinator.LogLifecycleEvent(
                AuditEventType.WatchdogToggled,
                "AntiTamper",
                $"EnableWatchdogTask set to {enableWatchdog}.");
        }

        bool regOk = _startupService.SetEnabled(startWithWindows, useTaskScheduler);
        SetFooter(regOk
            ? "Security & App Privacy Guard settings saved."
            : "Settings saved (failed to update Windows startup registration).");
        _ = RefreshAllAsync();
    }

    private async void CheckUpdatesButton_Click(object sender, RoutedEventArgs e)
    {
        CheckUpdatesButton.IsEnabled = false;
        UpdateStatusText.Visibility = Visibility.Visible;
        UpdateStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(147, 197, 253));
        UpdateStatusText.Text = "Checking GitHub Releases for latest WinLock version...";

        try
        {
            UpdateCheckResult res = await _updateChecker.CheckForUpdateAsync("2.0.0");
            if (!res.Succeeded)
            {
                UpdateStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(253, 224, 71));
                UpdateStatusText.Text = res.ErrorMessage ?? "Could not check for updates.";
                return;
            }

            if (res.UpdateAvailable)
            {
                UpdateStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(134, 239, 172));
                UpdateStatusText.Text = $"New release v{res.LatestVersion} is available (SHA256SUMS {(res.Sha256AssetUrl is not null ? "included" : "on release page")}).";
                if (System.Windows.MessageBox.Show(
                    this,
                    $"WinLock v{res.LatestVersion} is available! Open the GitHub Release page to download and verify SHA256SUMS.txt?",
                    "WinLock Update Available",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Information) == MessageBoxResult.Yes &&
                    !string.IsNullOrWhiteSpace(res.ReleaseUrl))
                {
                    Process.Start(new ProcessStartInfo(res.ReleaseUrl) { UseShellExecute = true });
                }
            }
            else
            {
                UpdateStatusText.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(134, 239, 172));
                UpdateStatusText.Text = $"You are up to date (current v{res.CurrentVersion}, latest GitHub release v{res.LatestVersion}).";
            }
        }
        finally
        {
            CheckUpdatesButton.IsEnabled = true;
        }
    }

    private void SaveHotkeysButton_Click(object sender, RoutedEventArgs e)
    {
        HotkeyBinding lockBinding = BuildHotkeyFromControls(LockCtrlCheck, LockAltCheck, LockShiftCheck, LockWinCheck, LockKeyCombo);
        HotkeyBinding nativeBinding = BuildHotkeyFromControls(NativeCtrlCheck, NativeAltCheck, NativeShiftCheck, NativeWinCheck, NativeKeyCombo);
        HotkeyBinding bossBinding = BuildHotkeyFromControls(BossCtrlCheck, BossAltCheck, BossShiftCheck, BossWinCheck, BossKeyCombo);

        AppSettings updated = _coordinator.GetSettings() with
        {
            LockHotkey = lockBinding,
            NativeLockHotkey = nativeBinding,
            BossKeyHotkey = bossBinding
        };

        SettingsValidationResult validation = _coordinator.UpdateSettings(updated);
        if (!validation.IsValid)
        {
            string msg = string.Join(" ", validation.Errors);
            SetFooter(msg, isError: true);
            System.Windows.MessageBox.Show(this, msg, "Invalid Hotkeys", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        HotkeyRegistrationStatus regStatus = _hotkeyService.ApplyBindings(
            validation.Normalized.LockHotkey,
            validation.Normalized.NativeLockHotkey,
            validation.Normalized.BossKeyHotkey);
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
        ApplyHotkeyToControls(HotkeyBinding.DefaultBossKey, BossCtrlCheck, BossAltCheck, BossShiftCheck, BossWinCheck, BossKeyCombo);
        SaveHotkeysButton_Click(sender, e);
    }

    // Portable Recovery Key handlers
    private async void GenerateRecoveryKeyButton_Click(object sender, RoutedEventArgs e)
    {
        bool hasCred = _coordinator.HasValidCustomCredential();
        bool verifiedHello = false;
        string currentSecret = string.Empty;

        if (hasCred)
        {
            var dialog = new VerifyAuthDialog(
                _coordinator,
                "Verify Identity to Generate Recovery Key",
                "Verify your current PIN/password or Windows Hello before generating a new portable recovery key.")
            {
                Owner = this
            };

            if (dialog.ShowDialog() != true)
            {
                return;
            }

            verifiedHello = dialog.VerifiedByWindowsHello || dialog.VerifiedByRecoveryKey;
            currentSecret = dialog.VerifiedSecret ?? string.Empty;
        }

        RecoveryKeyGenerationResult res = _coordinator.GenerateRecoveryKey(currentSecret.AsSpan(), verifiedHello);
        if (!res.Succeeded || string.IsNullOrWhiteSpace(res.FormattedRecoveryKey))
        {
            SetFooter(res.ErrorMessage ?? "Could not generate recovery key.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Could not generate recovery key.", "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        GeneratedRecoveryKeyBox.Text = res.FormattedRecoveryKey;
        GeneratedRecoveryKeyBorder.Visibility = Visibility.Visible;
        SetFooter("Portable recovery key generated. Save it in a safe offline place.");
        await RefreshAllAsync();
    }

    private void CopyRecoveryKeyButton_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(GeneratedRecoveryKeyBox.Text))
        {
            System.Windows.Clipboard.SetText(GeneratedRecoveryKeyBox.Text);
            SetFooter("Recovery key copied to clipboard.");
        }
    }

    private void ToggleResetWithRecoveryButton_Click(object sender, RoutedEventArgs e)
    {
        ResetWithRecoveryPanel.Visibility = ResetWithRecoveryPanel.Visibility == Visibility.Visible
            ? Visibility.Collapsed
            : Visibility.Visible;
    }

    private async void ApplyRecoveryResetButton_Click(object sender, RoutedEventArgs e)
    {
        string key = RecoveryResetKeyInput.Text.Trim();
        string nextSecret = RecoveryResetNewSecretBox.Password;
        CredentialKind kind = string.Equals(GetSelectedTag(RecoveryResetKindCombo), "Password", StringComparison.Ordinal)
            ? CredentialKind.Password
            : CredentialKind.Pin;

        CredentialMutationResult res = _coordinator.ResetCredentialWithRecoveryKey(key.AsSpan(), nextSecret.AsSpan(), kind);
        RecoveryResetNewSecretBox.Clear();

        if (!res.Succeeded)
        {
            SetFooter(res.ErrorMessage ?? "Could not reset credential with recovery key.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Could not reset credential.", "WinLock", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        RecoveryResetKeyInput.Clear();
        ResetWithRecoveryPanel.Visibility = Visibility.Collapsed;
        SetFooter($"Credential reset to new {kind} using portable recovery key.");
        await RefreshAllAsync();
    }

    // Encrypted File/Folder Vault & Intruder Alerts handlers
    private void RefreshVaultAndIntruders()
    {
        var vaultItems = _fileVaultService.ListItems();
        VaultItemsList.ItemsSource = vaultItems.Select(v => new VaultRowViewModel(
            v,
            v.IsFolder ? "DIR" : "FILE",
            v.OriginalName,
            $"{FormatBytes(v.OriginalSizeBytes)} · {v.LockedUtc.ToLocalTime():yyyy-MM-dd HH:mm} · {v.OriginalPath}")).ToArray();
        VaultEmptyText.Visibility = vaultItems.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        var alerts = _coordinator.GetIntruderAlerts();
        IntruderAlertsList.ItemsSource = alerts.Select(a => new IntruderAlertViewModel(
            a,
            $"{a.Target} — {a.FailureCount} failed attempt(s)",
            $"{a.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} · {a.Method}" + (a.HasPhoto ? " · Snapshot captured" : " · Metadata only"),
            a.HasPhoto)).ToArray();

        IntruderSummaryText.Text = $"{alerts.Count} alert(s) recorded";
        IntruderEmptyText.Visibility = alerts.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        IntruderBadgeText.Text = alerts.Count > 99 ? "99+" : alerts.Count.ToString();
        IntruderBadgeBorder.Visibility = alerts.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void VaultLockFileButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await EnsureAuthConfiguredAsync())
        {
            return;
        }

        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select File to Encrypt into WinLock Vault",
            Filter = "All Files (*.*)|*.*",
            CheckFileExists = true
        };

        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        VaultOperationResult res = _fileVaultService.LockPath(dlg.FileName, removeOriginal: true);
        if (!res.Succeeded)
        {
            SetFooter(res.ErrorMessage ?? "Failed to lock file.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Failed to lock file.", "WinLock Vault", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _coordinator.LogLifecycleEvent(AuditEventType.VaultItemLocked, "FileVault", $"Encrypted file into vault: {res.Item!.OriginalName}");
        if (res.OriginalStillExists && !string.IsNullOrWhiteSpace(res.WarningMessage))
        {
            SetFooter(res.WarningMessage, isError: true);
            System.Windows.MessageBox.Show(this, res.WarningMessage, "WinLock Vault Warning", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        else
        {
            SetFooter($"Locked {res.Item.OriginalName} into AES-256 Privacy Vault.");
        }
        RefreshVaultAndIntruders();
        RefreshAuditLog(verifyChain: true);
    }

    private async void VaultLockFolderButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await EnsureAuthConfiguredAsync())
        {
            return;
        }

        using var dlg = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select Folder to Encrypt into WinLock Privacy Vault",
            UseDescriptionForTitle = true
        };

        if (dlg.ShowDialog() != System.Windows.Forms.DialogResult.OK || string.IsNullOrWhiteSpace(dlg.SelectedPath))
        {
            return;
        }

        VaultOperationResult res = _fileVaultService.LockPath(dlg.SelectedPath, removeOriginal: true);
        if (!res.Succeeded)
        {
            SetFooter(res.ErrorMessage ?? "Failed to lock folder.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Failed to lock folder.", "WinLock Vault", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _coordinator.LogLifecycleEvent(AuditEventType.VaultItemLocked, "FileVault", $"Encrypted folder into vault: {res.Item!.OriginalName}");
        if (res.OriginalStillExists && !string.IsNullOrWhiteSpace(res.WarningMessage))
        {
            SetFooter(res.WarningMessage, isError: true);
            System.Windows.MessageBox.Show(this, res.WarningMessage, "WinLock Vault Warning", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        else
        {
            SetFooter($"Locked folder {res.Item.OriginalName} into AES-256 Privacy Vault.");
        }
        RefreshVaultAndIntruders();
        RefreshAuditLog(verifyChain: true);
    }

    private async void VaultBackupKeyButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await VerifyMasterAuthIfRequiredAsync(
            "Backup Vault Master Key",
            "Verify your identity before exporting an encrypted portable copy of your vault master key."))
        {
            return;
        }

        (bool confirmed, string pass1, string pass2) = ShowTwoFieldGlassModal(
            "Export Portable Vault Master Key",
            "Protect your AES-256 vault key with a strong passphrase or your 24-character Recovery Key so you can restore files after reinstalling Windows.",
            "Backup Passphrase / Recovery Key (min 6 chars):",
            "",
            "Confirm Passphrase:",
            "",
            "Export Key",
            maskSecondAsPassword: true);

        if (!confirmed)
        {
            return;
        }

        if (!string.Equals(pass1, pass2, StringComparison.Ordinal))
        {
            SetFooter("Vault backup passphrases do not match.", isError: true);
            System.Windows.MessageBox.Show(this, "Passphrases do not match.", "Vault Backup", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        VaultKeyBackupResult res = _fileVaultService.ExportMasterKeyBackup(pass1.AsSpan());
        if (!res.Succeeded || string.IsNullOrWhiteSpace(res.BackupPayload))
        {
            SetFooter(res.ErrorMessage ?? "Failed to export vault key.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Failed to export vault key.", "Vault Backup", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _coordinator.LogLifecycleEvent(AuditEventType.VaultKeyBackedUp, "FileVault", "Exported PBKDF2 + AES-256 portable vault key backup.");
        System.Windows.Clipboard.SetText(res.BackupPayload);
        SetFooter("Vault backup key exported and copied to clipboard.");
        System.Windows.MessageBox.Show(
            this,
            "Your encrypted portable Vault Master Key (WLVK1) has been copied to your clipboard. Paste it into a password manager or offline note alongside the passphrase:\n\n" + res.BackupPayload,
            "Vault Master Key Backup",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
        RefreshAuditLog(verifyChain: true);
    }

    private async void VaultRestoreKeyButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await EnsureAuthConfiguredAsync())
        {
            return;
        }

        (bool confirmed, string payload, string passphrase) = ShowTwoFieldGlassModal(
            "Restore Portable Vault Master Key",
            "Paste your exported WLVK1 vault key backup string and enter the passphrase used to protect it.",
            "Exported WLVK1 Backup String:",
            "",
            "Backup Passphrase / Recovery Key:",
            "",
            "Restore Key",
            maskSecondAsPassword: true);

        if (!confirmed)
        {
            return;
        }

        VaultKeyBackupResult res = _fileVaultService.ImportMasterKeyBackup(payload, passphrase.AsSpan());
        if (!res.Succeeded)
        {
            SetFooter(res.ErrorMessage ?? "Could not restore vault key.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Could not restore vault key.", "Vault Restore", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _coordinator.LogLifecycleEvent(AuditEventType.VaultKeyRestored, "FileVault", "Restored vault master key from portable WLVK1 backup.");
        SetFooter("Vault master key restored under CurrentUser DPAPI.");
        RefreshVaultAndIntruders();
        RefreshAuditLog(verifyChain: true);
    }

    private async void VaultViewItemButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not VaultRowViewModel row)
        {
            return;
        }

        if (!await VerifyMasterAuthIfRequiredAsync(
            $"Safe Preview: {row.OriginalName}",
            "Verify your identity to safely preview this vaulted file."))
        {
            return;
        }

        CloseAndClearVaultPreview();

        VaultPreviewSession session = _fileVaultService.OpenSafePreview(row.Record.Id);
        if (!session.Succeeded)
        {
            SetFooter(session.ErrorMessage ?? "Unable to preview vault item.", isError: true);
            System.Windows.MessageBox.Show(this, session.ErrorMessage ?? "Unable to preview item.", "Safe Preview", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _activeVaultPreview = session;
        _coordinator.LogLifecycleEvent(AuditEventType.VaultItemPreviewed, "FileVault", $"Opened safe preview: {session.OriginalName}");

        VaultPreviewTitleText.Text = $"Safe Preview: {session.OriginalName}";
        VaultPreviewImage.Visibility = Visibility.Collapsed;
        VaultPreviewTextBox.Visibility = Visibility.Collapsed;
        VaultPreviewPathHintText.Visibility = Visibility.Collapsed;
        VaultOpenExternalPreviewBtn.Visibility = Visibility.Collapsed;

        if (session.IsInlineImage && session.InMemoryBytes is not null)
        {
            using var ms = new MemoryStream(session.InMemoryBytes);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.StreamSource = ms;
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.EndInit();
            bmp.Freeze();
            VaultPreviewImage.Source = bmp;
            VaultPreviewImage.Visibility = Visibility.Visible;
            SetFooter($"Viewing {session.OriginalName} strictly in memory (zero plaintext on disk).");
        }
        else if (session.IsInlineText && session.InMemoryBytes is not null)
        {
            VaultPreviewTextBox.Text = System.Text.Encoding.UTF8.GetString(session.InMemoryBytes);
            VaultPreviewTextBox.Visibility = Visibility.Visible;
            SetFooter($"Viewing {session.OriginalName} strictly in memory (zero plaintext on disk).");
        }
        else if (!string.IsNullOrWhiteSpace(session.TempFilePath))
        {
            VaultOpenExternalPreviewBtn.Visibility = Visibility.Visible;
            VaultPreviewPathHintText.Text = $"Temporary decrypted copy staged safely inside WinLock protected folder. Click 'Open App' to view, then click 'Close & Wipe' when done to overwrite with zeros.";
            VaultPreviewPathHintText.Visibility = Visibility.Visible;
            SetFooter($"Safe temporary preview staged for {session.OriginalName}. Close & Wipe when finished.");
        }

        VaultPreviewBorder.Visibility = Visibility.Visible;
        RefreshAuditLog(verifyChain: true);
    }

    private void VaultOpenExternalPreviewBtn_Click(object sender, RoutedEventArgs e)
    {
        if (_activeVaultPreview is null || string.IsNullOrWhiteSpace(_activeVaultPreview.TempFilePath))
        {
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(_activeVaultPreview.TempFilePath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            SetFooter($"Could not open external viewer: {ex.Message}", isError: true);
        }
    }

    private void VaultClosePreviewButton_Click(object sender, RoutedEventArgs e)
    {
        CloseAndClearVaultPreview();
        SetFooter("Safe preview closed and temporary data zero-wiped.");
    }

    private void CloseAndClearVaultPreview()
    {
        if (_activeVaultPreview is not null)
        {
            _fileVaultService.CloseSafePreview(_activeVaultPreview.SessionId);
            _activeVaultPreview = null;
        }

        if (VaultPreviewImage is not null) VaultPreviewImage.Source = null;
        if (VaultPreviewTextBox is not null) VaultPreviewTextBox.Text = string.Empty;
        if (VaultPreviewBorder is not null) VaultPreviewBorder.Visibility = Visibility.Collapsed;
    }

    private (bool Confirmed, string Field1, string Field2) ShowTwoFieldGlassModal(
        string title,
        string description,
        string label1,
        string default1,
        string label2,
        string default2,
        string confirmLabel,
        bool maskSecondAsPassword = false)
    {
        var modal = new Window
        {
            Title = title,
            Width = 460,
            SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            WindowStyle = WindowStyle.None,
            AllowsTransparency = true,
            Background = System.Windows.Media.Brushes.Transparent,
            ResizeMode = ResizeMode.NoResize,
            Owner = this
        };

        var rootBorder = new Border
        {
            Margin = new Thickness(12),
            CornerRadius = new CornerRadius(22),
            Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(242, 34, 36, 42)),
            BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(72, 255, 255, 255)),
            BorderThickness = new Thickness(1.2),
            Padding = new Thickness(22)
        };

        var stack = new StackPanel();
        stack.Children.Add(new TextBlock { Text = title, FontSize = 16, FontWeight = FontWeights.SemiBold, Foreground = System.Windows.Media.Brushes.White, Margin = new Thickness(0, 0, 0, 6) });
        stack.Children.Add(new TextBlock { Text = description, FontSize = 11.5, Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(156, 163, 175)), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 14) });

        stack.Children.Add(new TextBlock { Text = label1, FontSize = 12, Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(226, 232, 240)), Margin = new Thickness(0, 0, 0, 4) });
        var tb1 = new System.Windows.Controls.TextBox
        {
            Text = default1,
            Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(36, 255, 255, 255)),
            Foreground = System.Windows.Media.Brushes.White,
            CaretBrush = System.Windows.Media.Brushes.White,
            BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(64, 255, 255, 255)),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(8, 6, 8, 6),
            Margin = new Thickness(0, 0, 0, 10)
        };
        stack.Children.Add(tb1);

        stack.Children.Add(new TextBlock { Text = label2, FontSize = 12, Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(226, 232, 240)), Margin = new Thickness(0, 0, 0, 4) });
        System.Windows.Controls.TextBox? tb2 = null;
        PasswordBox? pb2 = null;
        if (maskSecondAsPassword)
        {
            pb2 = new PasswordBox
            {
                Password = default2,
                Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(36, 255, 255, 255)),
                Foreground = System.Windows.Media.Brushes.White,
                CaretBrush = System.Windows.Media.Brushes.White,
                BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(64, 255, 255, 255)),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                Margin = new Thickness(0, 0, 0, 16)
            };
            stack.Children.Add(pb2);
        }
        else
        {
            tb2 = new System.Windows.Controls.TextBox
            {
                Text = default2,
                Background = new SolidColorBrush(System.Windows.Media.Color.FromArgb(36, 255, 255, 255)),
                Foreground = System.Windows.Media.Brushes.White,
                CaretBrush = System.Windows.Media.Brushes.White,
                BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromArgb(64, 255, 255, 255)),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 6, 8, 6),
                Margin = new Thickness(0, 0, 0, 16)
            };
            stack.Children.Add(tb2);
        }

        var btnRow = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right };
        var cancelBtn = new System.Windows.Controls.Button { Content = "Cancel", Padding = new Thickness(14, 7, 14, 7), Margin = new Thickness(0, 0, 8, 0), IsCancel = true };
        var okBtn = new System.Windows.Controls.Button
        {
            Content = confirmLabel,
            Padding = new Thickness(16, 7, 16, 7),
            Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(10, 132, 255)),
            Foreground = System.Windows.Media.Brushes.White,
            BorderThickness = new Thickness(0),
            IsDefault = true
        };
        cancelBtn.Click += (_, _) => { modal.DialogResult = false; modal.Close(); };
        okBtn.Click += (_, _) => { modal.DialogResult = true; modal.Close(); };

        btnRow.Children.Add(cancelBtn);
        btnRow.Children.Add(okBtn);
        stack.Children.Add(btnRow);
        rootBorder.Child = stack;
        modal.Content = rootBorder;

        tb1.Focus();
        bool ok = modal.ShowDialog() == true;
        string val2 = maskSecondAsPassword ? (pb2?.Password ?? string.Empty) : (tb2?.Text ?? string.Empty);
        return (ok, tb1.Text, val2);
    }

    private async void VaultRestoreButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not VaultRowViewModel row)
        {
            return;
        }

        if (!await VerifyMasterAuthIfRequiredAsync(
            $"Unlock Vault Item: {row.OriginalName}",
            "Verify your identity to decrypt and restore this item from the WinLock Vault."))
        {
            return;
        }

        VaultOperationResult res = _fileVaultService.RestoreItem(row.Record.Id);
        if (!res.Succeeded)
        {
            SetFooter(res.ErrorMessage ?? "Failed to restore vault item.", isError: true);
            System.Windows.MessageBox.Show(this, res.ErrorMessage ?? "Failed to restore vault item.", "WinLock Vault", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        _coordinator.LogLifecycleEvent(AuditEventType.VaultItemRestored, "FileVault", $"Restored vault item to {res.RestoredPath}");
        SetFooter($"Restored {row.OriginalName} to {res.RestoredPath}.");
        RefreshVaultAndIntruders();
        RefreshAuditLog(verifyChain: true);
    }

    private async void VaultDeleteButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not VaultRowViewModel row)
        {
            return;
        }

        if (!await VerifyMasterAuthIfRequiredAsync(
            $"Delete Vault Item: {row.OriginalName}",
            "Verify your identity before permanently deleting this encrypted vault item."))
        {
            return;
        }

        if (System.Windows.MessageBox.Show(
            this,
            $"Permanently delete encrypted vault copy of '{row.OriginalName}'? This cannot be undone.",
            "Confirm Vault Deletion",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        _fileVaultService.DeleteItem(row.Record.Id);
        SetFooter($"Deleted vault item {row.OriginalName}.");
        RefreshVaultAndIntruders();
    }

    private async void ClearIntruderAlertsButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await VerifyMasterAuthIfRequiredAsync(
            "Clear Intruder Alerts",
            "Verify your identity before clearing intruder logs and snapshots."))
        {
            return;
        }

        _coordinator.ClearIntruderAlerts();
        IntruderPhotoPreviewBorder.Visibility = Visibility.Collapsed;
        IntruderPhotoImage.Source = null;
        SetFooter("Cleared all intruder alerts.");
        RefreshVaultAndIntruders();
    }

    private async void ViewIntruderPhotoButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not IntruderAlertViewModel row)
        {
            return;
        }

        if (!await VerifyMasterAuthIfRequiredAsync(
            "View Intruder Snapshot",
            "Verify your identity to decrypt the captured intruder photo."))
        {
            return;
        }

        byte[]? jpegBytes = _coordinator.GetIntruderPhotoBytes(row.Record.Id);
        if (jpegBytes is null || jpegBytes.Length == 0)
        {
            SetFooter("Intruder snapshot could not be decrypted or is missing.", isError: true);
            return;
        }

        try
        {
            using var ms = new MemoryStream(jpegBytes);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.StreamSource = ms;
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.EndInit();
            bmp.Freeze();

            IntruderPhotoImage.Source = bmp;
            IntruderPhotoCaptionText.Text = $"{row.Record.Target} · {row.Record.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}";
            IntruderPhotoPreviewBorder.Visibility = Visibility.Visible;
        }
        catch
        {
            SetFooter("Captured snapshot image could not be decoded.", isError: true);
        }
    }

    private void HideIntruderPhotoButton_Click(object sender, RoutedEventArgs e)
    {
        IntruderPhotoPreviewBorder.Visibility = Visibility.Collapsed;
        IntruderPhotoImage.Source = null;
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024 * 1024 * 1024) return $"{bytes / (1024.0 * 1024.0):F1} MB";
        return $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB";
    }

    private void VerifyAuditButton_Click(object sender, RoutedEventArgs e) => RefreshAuditLog(verifyChain: true);
    private void RefreshAuditButton_Click(object sender, RoutedEventArgs e) => RefreshAuditLog(verifyChain: true);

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

    private static string BuildInitials(string name)
    {
        var parts = name.Split(new[] { ' ', '.', '_' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            return $"{char.ToUpperInvariant(parts[0][0])}{char.ToUpperInvariant(parts[1][0])}";
        }

        return name.Length >= 2
            ? name[..2].ToUpperInvariant()
            : (name.Length == 1 ? name.ToUpperInvariant() : "WL");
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
