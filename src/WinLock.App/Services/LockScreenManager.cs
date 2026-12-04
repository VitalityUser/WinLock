using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows;
using WinLock.App.Native;
using WinLock.App.Views;
using WinLock.Core.Models;
using WinLock.Core.Services;

namespace WinLock.App.Services;

/// <summary>
/// Manages multi-monitor fullscreen lock overlays and coordinates keyboard-hook lifecycle.
/// </summary>
public sealed class LockScreenManager : IDisposable
{
    private readonly LockCoordinator _coordinator;
    private readonly KeyboardInterceptor _keyboardInterceptor;
    private readonly List<LockOverlayWindow> _activeWindows = new();
    private bool _isOverlayActive;
    private bool _disposed;

    public LockScreenManager(LockCoordinator coordinator, KeyboardInterceptor keyboardInterceptor)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _keyboardInterceptor = keyboardInterceptor ?? throw new ArgumentNullException(nameof(keyboardInterceptor));
    }

    public bool IsOverlayActive => _isOverlayActive;

    public async Task<LockActionResult> LockAsync(LockMode? overrideMode = null)
    {
        if (_disposed)
        {
            return new LockActionResult(false, false, overrideMode ?? LockMode.Hybrid, "Lock manager is disposed.");
        }

        if (_isOverlayActive)
        {
            var currentSettings = _coordinator.GetSettings();
            return new LockActionResult(false, true, overrideMode ?? currentSettings.LockMode);
        }

        LockActionResult action = await _coordinator.DetermineLockActionAsync(overrideMode);
        if (!action.ShowCustomOverlay)
        {
            return action;
        }

        AppSettings settings = _coordinator.GetSettings();
        bool hasCustomCred = _coordinator.HasValidCustomCredential();
        bool helloAvailable = action.EffectiveMode == LockMode.Hybrid &&
                              await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;

        System.Windows.Application.Current.Dispatcher.Invoke(() =>
        {
            if (_isOverlayActive || _disposed)
            {
                return;
            }

            try
            {
                var allScreens = System.Windows.Forms.Screen.AllScreens;
                var primaryScreen = System.Windows.Forms.Screen.PrimaryScreen ?? allScreens[0];
                System.Windows.Forms.Screen[] targetScreens = settings.CoverAllMonitors
                    ? allScreens
                    : new[] { primaryScreen };

                _isOverlayActive = true;
                _keyboardInterceptor.Start();

                LockOverlayWindow? primaryWindow = null;

                foreach (System.Windows.Forms.Screen screen in targetScreens)
                {
                    bool isPrimary = string.Equals(screen.DeviceName, primaryScreen.DeviceName, StringComparison.Ordinal);
                    if (!settings.CoverAllMonitors)
                    {
                        isPrimary = true;
                    }

                    var overlay = new LockOverlayWindow(
                        _coordinator,
                        screen.Bounds,
                        isPrimary,
                        action.EffectiveMode,
                        hasCustomCred,
                        helloAvailable);

                    if (isPrimary)
                    {
                        primaryWindow = overlay;
                        overlay.Unlocked += (_, _) => CloseOverlays();
                        overlay.SwitchedToNativeLock += (_, _) => CloseOverlays();
                    }

                    _activeWindows.Add(overlay);
                }

                // Fallback in case DeviceName didn't match PrimaryScreen
                if (primaryWindow is null && _activeWindows.Count > 0)
                {
                    primaryWindow = _activeWindows[0];
                }

                foreach (LockOverlayWindow window in _activeWindows)
                {
                    if (!ReferenceEquals(window, primaryWindow))
                    {
                        window.Show();
                    }
                }

                if (primaryWindow is not null)
                {
                    primaryWindow.Show();
                    primaryWindow.FocusInput();
                }
            }
            catch
            {
                CloseOverlays();
                throw;
            }
        });

        return action;
    }

    public void CloseOverlays()
    {
        if (System.Windows.Application.Current?.Dispatcher is { } dispatcher && !dispatcher.CheckAccess())
        {
            dispatcher.Invoke(CloseOverlays);
            return;
        }

        _keyboardInterceptor.Stop();

        foreach (LockOverlayWindow window in _activeWindows)
        {
            try
            {
                window.AllowClose();
                window.Close();
            }
            catch
            {
                // Ignore window-close errors during teardown
            }
        }

        _activeWindows.Clear();
        _isOverlayActive = false;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CloseOverlays();
        _keyboardInterceptor.Dispose();
    }
}
