using System;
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

public partial class AppUnlockWindow : Window
{
    private readonly LockCoordinator _coordinator;
    private readonly LockedAppRule _rule;
    private readonly bool _hasCustomCredential;
    private readonly DispatcherTimer _timer;
    private bool _helloAvailable;

    public string UnlockMethod { get; private set; } = "PIN";

    public AppUnlockWindow(
        LockCoordinator coordinator,
        LockedAppRule rule,
        ImageSource? appIcon)
    {
        InitializeComponent();

        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _rule = rule ?? throw new ArgumentNullException(nameof(rule));

        TitleText.Text = $"{_rule.DisplayName} is Locked";
        SubtitleText.Text = _rule.GuardAction == AppGuardAction.TerminateAndPrompt
            ? "Strict Privacy Guard blocked launch. Authenticate to open."
            : "WinLock minimized this window for privacy. Authenticate to resume.";

        FallbackBadgeText.Text = string.IsNullOrWhiteSpace(_rule.DisplayName)
            ? "A"
            : _rule.DisplayName.Trim()[0].ToString().ToUpperInvariant();

        if (appIcon is not null)
        {
            AppIconImage.Source = appIcon;
            FallbackBadgeText.Visibility = Visibility.Collapsed;
        }

        _hasCustomCredential = _coordinator.HasValidCustomCredential();
        if (!_hasCustomCredential)
        {
            SecretPanel.Visibility = Visibility.Collapsed;
            UnlockButton.Visibility = Visibility.Collapsed;
        }
        else
        {
            var cred = _coordinator.GetCredentialStatus();
            PromptLabel.Text = cred.Kind == CredentialKind.Pin
                ? "Enter Custom PIN"
                : "Enter Custom Password";
        }

        ModeHintText.Text = _rule.RelockOnExit
            ? "Auto-relocks on app exit"
            : (_rule.UnlockGraceMinutes > 0 ? $"Unlocks for {_rule.UnlockGraceMinutes}m" : "Session unlock");

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => UpdateLockoutState();

        Loaded += AppUnlockWindow_Loaded;
        Closed += (_, _) => _timer.Stop();
    }

    private async void AppUnlockWindow_Loaded(object sender, RoutedEventArgs e)
    {
        _helloAvailable = await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;
        if (_helloAvailable)
        {
            HelloButton.Visibility = Visibility.Visible;
        }

        UpdateLockoutState();
        _timer.Start();

        Activate();
        if (_hasCustomCredential && SecretBox.IsEnabled)
        {
            SecretBox.Focus();
            Keyboard.Focus(SecretBox);
        }
        else if (_helloAvailable)
        {
            HelloButton.Focus();
        }
        else
        {
            ShowError("No custom PIN/password or Windows Hello is configured. Configure authentication in WinLock Settings.");
        }
    }

    private void UpdateLockoutState()
    {
        if (!_hasCustomCredential)
        {
            return;
        }

        LockoutStatus lockout = _coordinator.GetLockoutStatus();
        if (lockout.IsLockedOut)
        {
            int sec = Math.Max(1, (int)Math.Ceiling(lockout.Remaining.TotalSeconds));
            SecretBox.IsEnabled = false;
            UnlockButton.IsEnabled = false;
            ShowError($"Too many failed attempts. Retry in {sec}s (or verify with Windows Hello).");
        }
        else if (!SecretBox.IsEnabled)
        {
            SecretBox.IsEnabled = true;
            UnlockButton.IsEnabled = true;
            ErrorBanner.Visibility = Visibility.Collapsed;
            SecretBox.Focus();
        }
    }

    private void SecretBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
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

        string candidate = SecretBox.Password;
        SecretBox.Clear();

        UnlockResult result = _coordinator.VerifyCustomSecret(candidate.AsSpan());
        if (result.Succeeded)
        {
            UnlockMethod = "CustomCredential";
            DialogResult = true;
            Close();
            return;
        }

        _coordinator.RecordAppUnlockFailed(_rule.Id, result.Message);
        _ = Task.Run(() => IntruderCaptureHelper.TryRecordFailureAsync(
            _coordinator,
            _rule.DisplayName,
            "CustomCredential",
            result.ConsecutiveFailures));
        ShowError(result.Message);
        UpdateLockoutState();
        SecretBox.Focus();
    }

    private async void HelloButton_Click(object sender, RoutedEventArgs e)
    {
        HelloButton.IsEnabled = false;
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            WindowsHelloResult result = await _coordinator.VerifyWindowsHelloAsync(
                hwnd,
                $"Unlock {_rule.DisplayName}");

            if (result == WindowsHelloResult.Verified)
            {
                UnlockMethod = "WindowsHello";
                DialogResult = true;
                Close();
                return;
            }

            _coordinator.RecordAppUnlockFailed(_rule.Id, $"Windows Hello: {result}");
            ShowError($"Windows Hello verification did not succeed ({result}).");
        }
        finally
        {
            HelloButton.IsEnabled = true;
        }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowError(string message)
    {
        ErrorText.Text = message;
        ErrorBanner.Visibility = Visibility.Visible;
    }
}
