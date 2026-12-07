using System;
using System.ComponentModel;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using WinLock.App.Native;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.App.Views;

public partial class LockOverlayWindow : Window
{
    private readonly LockCoordinator _coordinator;
    private readonly Rectangle _physicalBounds;
    private readonly bool _isPrimary;
    private readonly LockMode _effectiveMode;
    private readonly bool _hasCustomCredential;
    private readonly bool _windowsHelloAvailable;
    private readonly DispatcherTimer? _timer;

    private bool _authorizedToClose;
    private bool _isWindowsHelloInProgress;

    public event EventHandler? Unlocked;
    public event EventHandler? SwitchedToNativeLock;

    public LockOverlayWindow(
        LockCoordinator coordinator,
        Rectangle physicalBounds,
        bool isPrimary,
        LockMode effectiveMode,
        bool hasCustomCredential,
        bool windowsHelloAvailable)
    {
        InitializeComponent();

        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _physicalBounds = physicalBounds;
        _isPrimary = isPrimary;
        _effectiveMode = effectiveMode;
        _hasCustomCredential = hasCustomCredential;
        _windowsHelloAvailable = windowsHelloAvailable;

        if (!_isPrimary)
        {
            PrimaryPanel.Visibility = Visibility.Collapsed;
            SecondaryPanel.Visibility = Visibility.Visible;
            return;
        }

        ModeSubtitleText.Text = effectiveMode switch
        {
            LockMode.Hybrid => "Hybrid Security Mode",
            LockMode.CustomOverlay => "Custom Credential Mode",
            _ => "Protected Session"
        };

        if (!_hasCustomCredential)
        {
            CustomCredentialPanel.Visibility = Visibility.Collapsed;
            LockInfoText.Text = "Verify your identity with Windows Hello or switch to Native Windows Lock.";
        }
        else
        {
            CredentialStatusInfo credInfo = _coordinator.GetCredentialStatus();
            PromptLabel.Text = credInfo.Kind == CredentialKind.Pin
                ? "Custom PIN"
                : "Custom Password";
        }

        if (_windowsHelloAvailable && _effectiveMode == LockMode.Hybrid)
        {
            WindowsHelloButton.Visibility = Visibility.Visible;
        }

        UpdateClockAndLockoutState();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => UpdateClockAndLockoutState();
        _timer.Start();
    }

    public void AllowClose()
    {
        _authorizedToClose = true;
        _timer?.Stop();
    }

    public void FocusInput()
    {
        if (!_isPrimary)
        {
            return;
        }

        Activate();
        if (CustomCredentialPanel.Visibility == Visibility.Visible && SecretInput.IsEnabled)
        {
            SecretInput.Focus();
            Keyboard.Focus(SecretInput);
        }
        else if (WindowsHelloButton.Visibility == Visibility.Visible)
        {
            WindowsHelloButton.Focus();
        }
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);

        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        uint flags = NativeMethods.SWP_SHOWWINDOW;
        if (!_isPrimary)
        {
            flags |= NativeMethods.SWP_NOACTIVATE;
        }

        NativeMethods.SetWindowPos(
            hwnd,
            NativeMethods.HWND_TOPMOST,
            _physicalBounds.X,
            _physicalBounds.Y,
            _physicalBounds.Width,
            _physicalBounds.Height,
            flags);

        if (_isPrimary)
        {
            NativeMethods.BringWindowToTop(hwnd);
            NativeMethods.SetForegroundWindow(hwnd);
        }
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_authorizedToClose)
        {
            e.Cancel = true;
            return;
        }

        _timer?.Stop();
        base.OnClosing(e);
    }

    private void SecretInput_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            AttemptCustomUnlock();
        }
    }

    private void UnlockButton_Click(object sender, RoutedEventArgs e)
    {
        AttemptCustomUnlock();
    }

    private void AttemptCustomUnlock()
    {
        if (!_hasCustomCredential)
        {
            return;
        }

        string candidate = SecretInput.Password;
        SecretInput.Clear();

        UnlockResult result = _coordinator.VerifyCustomSecret(candidate.AsSpan());
        if (result.Succeeded)
        {
            HideStatusBanner();
            Unlocked?.Invoke(this, EventArgs.Empty);
            return;
        }

        if (result.EscalatedToNativeLock)
        {
            _ = Task.Run(() => IntruderCaptureHelper.TryRecordFailureAsync(
                _coordinator,
                "Workstation Lock Screen",
                "CustomCredential",
                result.ConsecutiveFailures));
            SwitchedToNativeLock?.Invoke(this, EventArgs.Empty);
            return;
        }

        _ = Task.Run(() => IntruderCaptureHelper.TryRecordFailureAsync(
            _coordinator,
            "Workstation Lock Screen",
            "CustomCredential",
            result.ConsecutiveFailures));
        ShowStatusBanner(result.Message, isWarning: true);
        UpdateClockAndLockoutState();
        SecretInput.Focus();
    }

    private async void WindowsHelloButton_Click(object sender, RoutedEventArgs e)
    {
        if (_isWindowsHelloInProgress)
        {
            return;
        }

        _isWindowsHelloInProgress = true;
        WindowsHelloButton.IsEnabled = false;
        ShowStatusBanner("Waiting for Windows Hello verification...", isWarning: false);

        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            WindowsHelloResult result = await _coordinator.VerifyWindowsHelloAsync(
                hwnd,
                "Verify your Windows PIN or biometrics to unlock WinLock");

            if (result == WindowsHelloResult.Verified)
            {
                HideStatusBanner();
                Unlocked?.Invoke(this, EventArgs.Empty);
                return;
            }

            string msg = result switch
            {
                WindowsHelloResult.Canceled => "Windows Hello verification was canceled.",
                WindowsHelloResult.DeviceBusy => "Windows Hello device is busy. Try again shortly.",
                WindowsHelloResult.RetriesExhausted => "Too many failed Windows Hello attempts. Switch to Native Windows Lock or wait.",
                WindowsHelloResult.NotAvailable => "Windows Hello is not available or not configured for this account.",
                _ => "Windows Hello verification did not succeed."
            };
            ShowStatusBanner(msg, isWarning: true);
        }
        finally
        {
            _isWindowsHelloInProgress = false;
            WindowsHelloButton.IsEnabled = true;
            FocusInput();
        }
    }

    private void NativeWindowsLockButton_Click(object sender, RoutedEventArgs e)
    {
        bool ok = _coordinator.TriggerNativeWindowsLock("User escalated from custom lock overlay");
        if (ok)
        {
            SwitchedToNativeLock?.Invoke(this, EventArgs.Empty);
        }
        else
        {
            ShowStatusBanner("Windows LockWorkStation failed.", isWarning: true);
        }
    }

    private void UpdateClockAndLockoutState()
    {
        DateTime now = DateTime.Now;
        ClockText.Text = now.ToString("HH:mm");
        DateText.Text = now.ToString("dddd, MMMM d");

        if (!_hasCustomCredential)
        {
            return;
        }

        LockoutStatus lockout = _coordinator.GetLockoutStatus();
        if (lockout.IsLockedOut)
        {
            int sec = Math.Max(1, (int)Math.Ceiling(lockout.Remaining.TotalSeconds));
            SecretInput.IsEnabled = false;
            UnlockButton.IsEnabled = false;
            ShowStatusBanner($"Locked out due to failed attempts. Retry in {sec}s (or use Windows Hello / Native Lock).", isWarning: true);
        }
        else if (!SecretInput.IsEnabled)
        {
            SecretInput.IsEnabled = true;
            UnlockButton.IsEnabled = true;
            HideStatusBanner();
            SecretInput.Focus();
        }
    }

    private void ShowStatusBanner(string message, bool isWarning)
    {
        StatusText.Text = message;
        StatusBanner.Background = new SolidColorBrush(
            isWarning ? System.Windows.Media.Color.FromRgb(59, 18, 25) : System.Windows.Media.Color.FromRgb(23, 37, 84));
        StatusBanner.BorderBrush = new SolidColorBrush(
            isWarning ? System.Windows.Media.Color.FromRgb(239, 68, 68) : System.Windows.Media.Color.FromRgb(59, 130, 246));
        StatusText.Foreground = new SolidColorBrush(
            isWarning ? System.Windows.Media.Color.FromRgb(252, 165, 165) : System.Windows.Media.Color.FromRgb(191, 219, 254));
        StatusBanner.Visibility = Visibility.Visible;
    }

    private void HideStatusBanner()
    {
        StatusBanner.Visibility = Visibility.Collapsed;
        StatusText.Text = string.Empty;
    }
}
