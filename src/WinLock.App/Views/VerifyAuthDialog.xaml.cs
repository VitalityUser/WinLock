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

    public bool VerifiedByWindowsHello { get; private set; }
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
        else
        {
            ShowError("No custom credential or Windows Hello is configured. Cannot verify.");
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

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        VerifyCustom();
    }

    private void VerifyCustom()
    {
        string candidate = SecretBox.Password;
        SecretBox.Clear();

        UnlockResult result = _coordinator.VerifyCustomSecret(candidate.AsSpan());
        if (result.Succeeded)
        {
            VerifiedByWindowsHello = false;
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
