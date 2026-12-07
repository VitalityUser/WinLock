using System;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using WinLock.Core.Services;

namespace WinLock.App.Views;

public partial class VerifyAuthDialog : Window
{
    private readonly LockCoordinator _coordinator;
    private readonly bool _hasCustomCredential;
    private bool _helloAvailable;
    private bool _isRecoveryMode;

    public bool VerifiedByWindowsHello { get; private set; }
    public bool VerifiedByRecoveryKey { get; private set; }
    public string? VerifiedSecret { get; private set; }

    public VerifyAuthDialog(LockCoordinator coordinator, string actionTitle, string subtitle)
    {
        InitializeComponent();

        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        TitleText.Text = actionTitle;
        SubtitleText.Text = subtitle;

        _hasCustomCredential = _coordinator.HasValidCustomCredential();
        if (!_hasCustomCredential)
        {
            SecretPanel.Visibility = Visibility.Collapsed;
            ConfirmButton.Visibility = Visibility.Collapsed;
        }

        if (_coordinator.HasRecoveryKey())
        {
            ToggleRecoveryModeBtn.Visibility = Visibility.Visible;
        }

        Loaded += VerifyAuthDialog_Loaded;
    }

    private async void VerifyAuthDialog_Loaded(object sender, RoutedEventArgs e)
    {
        _helloAvailable = await _coordinator.CheckWindowsHelloAvailabilityAsync() == WindowsHelloAvailability.Available;
        if (_helloAvailable)
        {
            HelloButton.Visibility = Visibility.Visible;
        }

        if (_hasCustomCredential)
        {
            SecretBox.Focus();
        }
        else if (_helloAvailable)
        {
            HelloButton.Focus();
        }
        else if (_coordinator.HasRecoveryKey())
        {
            SetRecoveryMode(true);
        }
        else
        {
            ShowError("No custom credential, recovery key, or Windows Hello is configured. Cannot verify.");
        }
    }

    private void ToggleRecoveryModeBtn_Click(object sender, RoutedEventArgs e)
    {
        SetRecoveryMode(!_isRecoveryMode);
    }

    private void SetRecoveryMode(bool recovery)
    {
        _isRecoveryMode = recovery;
        ErrorText.Visibility = Visibility.Collapsed;

        if (_isRecoveryMode)
        {
            SecretPanel.Visibility = Visibility.Collapsed;
            RecoveryKeyPanel.Visibility = Visibility.Visible;
            ConfirmButton.Visibility = Visibility.Visible;
            RecoveryKeyBox.Focus();
        }
        else
        {
            RecoveryKeyPanel.Visibility = Visibility.Collapsed;
            SecretPanel.Visibility = _hasCustomCredential ? Visibility.Visible : Visibility.Collapsed;
            ConfirmButton.Visibility = _hasCustomCredential ? Visibility.Visible : Visibility.Collapsed;
            if (_hasCustomCredential)
            {
                SecretBox.Focus();
            }
        }
    }

    private void SecretBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            VerifyCustom();
        }
    }

    private void RecoveryKeyBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            VerifyCustom();
        }
    }

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        VerifyCustom();
    }

    private void VerifyCustom()
    {
        if (_isRecoveryMode)
        {
            string key = RecoveryKeyBox.Text.Trim();
            UnlockResult keyRes = _coordinator.VerifyRecoveryKey(key.AsSpan());
            if (keyRes.Succeeded)
            {
                VerifiedByWindowsHello = false;
                VerifiedByRecoveryKey = true;
                VerifiedSecret = null;
                DialogResult = true;
                Close();
                return;
            }

            ShowError(keyRes.Message);
            RecoveryKeyBox.Focus();
            return;
        }

        string candidate = SecretBox.Password;
        SecretBox.Clear();

        UnlockResult result = _coordinator.VerifyCustomSecret(candidate.AsSpan());
        if (result.Succeeded)
        {
            VerifiedByWindowsHello = false;
            VerifiedByRecoveryKey = false;
            VerifiedSecret = candidate;
            DialogResult = true;
            Close();
            return;
        }

        ShowError(result.Message);
        SecretBox.Focus();
    }

    private async void HelloButton_Click(object sender, RoutedEventArgs e)
    {
        HelloButton.IsEnabled = false;
        try
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            WindowsHelloResult result = await _coordinator.VerifyWindowsHelloAsync(hwnd, TitleText.Text);
            if (result == WindowsHelloResult.Verified)
            {
                VerifiedByWindowsHello = true;
                VerifiedByRecoveryKey = false;
                VerifiedSecret = null;
                DialogResult = true;
                Close();
                return;
            }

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
        ErrorText.Visibility = Visibility.Visible;
    }
}
