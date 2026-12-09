using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using WinLock.App.Native;
using WinLock.App.Services;
using WinLock.App.Views;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.App;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = @"Local\WinLock_SingleInstance_9E7B4F2A";

    private Mutex? _instanceMutex;
    private LockCoordinator? _coordinator;
    private KeyboardInterceptor? _keyboardInterceptor;
    private LockScreenManager? _lockScreenManager;
    private InstalledAppDiscoveryService? _discoveryService;
    private AppGuardService? _appGuardService;
    private FileVaultService? _fileVaultService;
    private GlobalHotkeyService? _hotkeyService;
    private TrayIconService? _trayService;
    private StartupRegistryService? _startupService;
    private SingleInstanceIpcService? _ipcService;
    private MainWindow? _mainWindow;
    private bool _isVerifyingSettingsAccess;
    private bool _isVerifyingExit;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            CleanupResources();
            System.Windows.MessageBox.Show(
                $"WinLock encountered an unexpected error: {args.Exception.Message}",
                "WinLock Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            args.Handled = true;
            Shutdown(1);
        };

        AppDomain.CurrentDomain.UnhandledException += (_, _) => CleanupResources();

        _instanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out bool createdNew);
        if (!createdNew)
        {
            if (!SingleInstanceIpcService.TrySignalExistingInstance())
            {
                System.Windows.MessageBox.Show(
                    "WinLock is already running in the system tray.",
                    "WinLock",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
            Shutdown(0);
            return;
        }

        string dataDir = WindowsStorageHardening.EnsureProtectedDataDirectory();
        IClock clock = new SystemClock();
        IDataProtector protector = new DpapiDataProtector();
        var settingsStore = new SettingsStore(dataDir);
        var credentialStore = new CredentialStore(dataDir, protector);
        var hasher = new CompositePasswordHasher();
        var policyValidator = new SecretPolicyValidator();
        var lockoutManager = new LockoutManager(dataDir, protector, clock);
        var auditLogger = new AuditLogger(dataDir, clock);
        var systemLockProvider = new WindowsSystemLockProvider();
        var appLockStore = new AppLockStore(dataDir, protector);
        var recoveryKeyStore = new RecoveryKeyStore(dataDir, protector);
        var intruderAlertStore = new IntruderAlertStore(dataDir, protector);
        _fileVaultService = new FileVaultService(dataDir, protector, clock);

        _coordinator = new LockCoordinator(
            settingsStore,
            credentialStore,
            hasher,
            policyValidator,
            lockoutManager,
            auditLogger,
            systemLockProvider,
            clock,
            appLockStore,
            recoveryKeyStore,
            intruderAlertStore);

        _keyboardInterceptor = new KeyboardInterceptor();
        _lockScreenManager = new LockScreenManager(_coordinator, _keyboardInterceptor);
        _discoveryService = new InstalledAppDiscoveryService();
        _appGuardService = new AppGuardService(_coordinator, _discoveryService, _lockScreenManager, _fileVaultService);
        _hotkeyService = new GlobalHotkeyService();
        _trayService = new TrayIconService();
        _startupService = new StartupRegistryService();
        _ipcService = new SingleInstanceIpcService();
        _ipcService.StartListening(() => Dispatcher.BeginInvoke(new Action(async () => await OpenMainWindowAsync())));

        _mainWindow = new MainWindow(
            _coordinator,
            _lockScreenManager,
            _hotkeyService,
            _startupService,
            _trayService,
            _discoveryService,
            _appGuardService,
            _fileVaultService);

        _hotkeyService.LockHotkeyPressed += async (_, _) => await TriggerLockAsync(null);
        _hotkeyService.NativeLockHotkeyPressed += (_, _) =>
        {
            bool ok = _coordinator.TriggerNativeWindowsLock("Triggered via global native lock hotkey");
            if (ok && _coordinator.GetSettings().RelockAppsOnScreenLock)
            {
                _coordinator.RelockAllApps("Screen locked");
            }
        };
        _hotkeyService.BossKeyHotkeyPressed += (_, _) =>
        {
            int relocked = _appGuardService.TriggerBossKeyPanic();
            _trayService.ShowNotification(
                "WinLock Boss-Key Activated",
                relocked > 0
                    ? $"Shielded and re-locked {relocked} app session(s)."
                    : "All protected apps shielded.");
        };

        _appGuardService.IdleScreenLockRequested += async (_, _) => await TriggerLockAsync(null);

        _trayService.LockNowRequested += async (_, _) => await TriggerLockAsync(null);
        _trayService.NativeLockRequested += (_, _) =>
        {
            bool ok = _coordinator.TriggerNativeWindowsLock("Triggered via system tray");
            if (ok && _coordinator.GetSettings().RelockAppsOnScreenLock)
            {
                _coordinator.RelockAllApps("Screen locked");
            }
        };
        _trayService.CustomLockRequested += async (_, _) => await TriggerLockAsync(LockMode.CustomOverlay);
        _trayService.RelockAllRequested += (_, _) =>
        {
            int count = _coordinator.RelockAllApps("System tray Re-lock All");
            _fileVaultService?.CleanupAllPreviews();
            _trayService.ShowNotification(
                "WinLock Privacy Guard",
                count > 0 ? $"Re-locked {count} active app session(s)." : "All protected apps are already locked.");
            _appGuardService?.EnforceNow();
        };
        _trayService.ProfileChangeRequested += async (_, profile) => await SwitchProfileFromTrayAsync(profile);
        _trayService.OpenSettingsRequested += async (_, _) => await OpenMainWindowAsync();
        _trayService.ExitRequested += async (_, _) => await RequestExitAsync();

        _appGuardService.Start();
        _trayService.UpdateAppGuardSummary(_coordinator.GetAppLockRules().Rules.Count(r => r.IsLocked));

        AppSettings settings = _coordinator.GetSettings();
        _trayService.UpdateActiveProfile(settings.ActiveProfile);
        _startupService.SyncIfEnabled(settings.StartWithWindows, settings.UseTaskSchedulerStartup);
        if (settings.EnableWatchdogTask)
        {
            _startupService.SetWatchdogEnabled(true);
        }
        HotkeyRegistrationStatus hotkeyStatus = _hotkeyService.ApplyBindings(
            settings.LockHotkey,
            settings.NativeLockHotkey,
            settings.BossKeyHotkey);

        _trayService.UpdateHotkeys(
            settings.LockHotkey.ToDisplayString(),
            settings.NativeLockHotkey.ToDisplayString());
        _mainWindow.UpdateHotkeyStatus(hotkeyStatus);

        _coordinator.LogLifecycleEvent(
            AuditEventType.AppStarted,
            settings.LockMode.ToString(),
            $"WinLock started (LockHotkey={settings.LockHotkey.ToDisplayString()}, NativeHotkey={settings.NativeLockHotkey.ToDisplayString()}).");

        if (hotkeyStatus.WarningMessage is not null)
        {
            _trayService.ShowNotification("Hotkey Registration Warning", hotkeyStatus.WarningMessage, isError: true);
        }

        bool startMinimizedArg = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
        bool shouldStartMinimized = startMinimizedArg ||
                                    (settings.StartMinimizedToTray &&
                                     (_coordinator.HasValidCustomCredential() || settings.LockMode == LockMode.NativeWindows));

        if (shouldStartMinimized)
        {
            _trayService.ShowNotification(
                "WinLock Active",
                $"Running in system tray. Press {settings.LockHotkey.ToDisplayString()} to lock.");
        }
        else
        {
            await OpenMainWindowAsync();
        }
    }

    private async Task TriggerLockAsync(LockMode? overrideMode)
    {
        if (_lockScreenManager is null || _trayService is null)
        {
            return;
        }

        _fileVaultService?.CleanupAllPreviews();
        LockActionResult result = await _lockScreenManager.LockAsync(overrideMode);
        if (!result.NativeLockTriggered && !result.ShowCustomOverlay && result.ErrorMessage is not null)
        {
            _trayService.ShowNotification("Unable to Lock", result.ErrorMessage, isError: true);
        }
    }

    private async Task SwitchProfileFromTrayAsync(LockProfilePreset targetProfile)
    {
        if (_coordinator is null || _trayService is null)
        {
            return;
        }

        AppSettings current = _coordinator.GetSettings();
        if (current.ActiveProfile == targetProfile)
        {
            return;
        }

        // Moving back to a less strict profile requires authentication if enabled.
        if (targetProfile == LockProfilePreset.Standard && current.RequireAuthForAppChanges)
        {
            bool hasAuth = _coordinator.HasValidCustomCredential() ||
                           await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;
            if (hasAuth)
            {
                var dialog = new VerifyAuthDialog(
                    _coordinator,
                    "Switch to Standard Profile",
                    "Verify your identity before disabling Guest Mode / Work Focus auto-locks.");
                if (dialog.ShowDialog() != true)
                {
                    return;
                }
            }
        }

        _coordinator.SetActiveProfile(targetProfile);
        _trayService.UpdateActiveProfile(targetProfile);
        _trayService.ShowNotification("WinLock Profile Active", $"Switched privacy profile to {targetProfile}.");
        _appGuardService?.EnforceNow();
        if (_mainWindow is not null && _mainWindow.IsVisible)
        {
            await _mainWindow.RefreshAllAsync();
        }
    }

    private async Task OpenMainWindowAsync()
    {
        if (_mainWindow is null || _coordinator is null || _lockScreenManager is null)
        {
            return;
        }

        if (_lockScreenManager.IsOverlayActive)
        {
            return;
        }

        AppSettings settings = _coordinator.GetSettings();
        if (settings.RequireAuthForSettings && !_mainWindow.IsVisible)
        {
            if (_isVerifyingSettingsAccess)
            {
                return;
            }

            bool hasAuth = _coordinator.HasValidCustomCredential() ||
                           await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;
            if (hasAuth)
            {
                _isVerifyingSettingsAccess = true;
                try
                {
                    var dialog = new VerifyAuthDialog(
                        _coordinator,
                        "Unlock WinLock Settings",
                        "Authentication is required before opening Settings.");
                    if (dialog.ShowDialog() != true)
                    {
                        return;
                    }
                }
                finally
                {
                    _isVerifyingSettingsAccess = false;
                }
            }
        }

        if (!_mainWindow.IsVisible)
        {
            _mainWindow.Show();
        }

        if (_mainWindow.WindowState == WindowState.Minimized)
        {
            _mainWindow.WindowState = WindowState.Normal;
        }

        _mainWindow.Activate();
        await _mainWindow.RefreshAllAsync();
    }

    private async Task RequestExitAsync()
    {
        if (_coordinator is null || _lockScreenManager is null)
        {
            Shutdown(0);
            return;
        }

        if (_lockScreenManager.IsOverlayActive || _isVerifyingExit)
        {
            return;
        }

        AppSettings settings = _coordinator.GetSettings();
        if (settings.RequireAuthToExit)
        {
            bool hasAuth = _coordinator.HasValidCustomCredential() ||
                           await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;
            if (hasAuth)
            {
                _isVerifyingExit = true;
                try
                {
                    var dialog = new VerifyAuthDialog(
                        _coordinator,
                        "Authenticate to Exit WinLock",
                        "Verify your identity before closing WinLock protection.");
                    if (dialog.ShowDialog() != true)
                    {
                        return;
                    }
                }
                finally
                {
                    _isVerifyingExit = false;
                }
            }
        }

        if (settings.EnableWatchdogTask)
        {
            _startupService?.SetWatchdogEnabled(false);
        }

        _fileVaultService?.CleanupAllPreviews();
        _coordinator.LogLifecycleEvent(AuditEventType.AppExited, settings.LockMode.ToString(), "WinLock exited cleanly.");
        _mainWindow?.PrepareForShutdown();
        _mainWindow?.Close();
        CleanupResources();
        Shutdown(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        CleanupResources();
        base.OnExit(e);
    }

    private void CleanupResources()
    {
        _fileVaultService?.CleanupAllPreviews();
        _ipcService?.Dispose();
        _ipcService = null;

        _appGuardService?.Dispose();
        _appGuardService = null;

        _lockScreenManager?.Dispose();
        _lockScreenManager = null;

        _hotkeyService?.Dispose();
        _hotkeyService = null;

        _trayService?.Dispose();
        _trayService = null;

        _keyboardInterceptor?.Dispose();
        _keyboardInterceptor = null;

        if (_instanceMutex is not null)
        {
            try { _instanceMutex.ReleaseMutex(); } catch { /* ignore if not owned */ }
            _instanceMutex.Dispose();
            _instanceMutex = null;
        }
    }
}
