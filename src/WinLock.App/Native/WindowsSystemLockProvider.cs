using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Windows.Security.Credentials.UI;
using WinLock.Core.Services;

namespace WinLock.App.Native;

/// <summary>
/// Implements native Windows locking (LockWorkStation) and Windows Hello verification
/// via Windows.Security.Credentials.UI.UserConsentVerifierInterop.
/// </summary>
public sealed class WindowsSystemLockProvider : ISystemLockProvider
{
    public bool LockNativeWorkstation()
    {
        return NativeMethods.LockWorkStation();
    }

    public async Task<WindowsHelloAvailability> CheckWindowsHelloAvailabilityAsync()
    {
        try
        {
            UserConsentVerifierAvailability availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability switch
            {
                UserConsentVerifierAvailability.Available => WindowsHelloAvailability.Available,
                UserConsentVerifierAvailability.DeviceNotPresent => WindowsHelloAvailability.DeviceNotPresent,
                UserConsentVerifierAvailability.NotConfiguredForUser => WindowsHelloAvailability.NotConfigured,
                UserConsentVerifierAvailability.DisabledByPolicy => WindowsHelloAvailability.DisabledByPolicy,
                _ => WindowsHelloAvailability.Unknown
            };
        }
        catch (Exception ex) when (ex is COMException or PlatformNotSupportedException or UnauthorizedAccessException)
        {
            return WindowsHelloAvailability.Unknown;
        }
    }

    public async Task<WindowsHelloResult> VerifyWithWindowsHelloAsync(IntPtr ownerWindowHandle, string message)
    {
        string prompt = string.IsNullOrWhiteSpace(message)
            ? "Verify your identity to unlock WinLock"
            : message;

        try
        {
            UserConsentVerificationResult result = ownerWindowHandle != IntPtr.Zero
                ? await UserConsentVerifierInterop.RequestVerificationForWindowAsync(ownerWindowHandle, prompt)
                : await UserConsentVerifier.RequestVerificationAsync(prompt);

            return result switch
            {
                UserConsentVerificationResult.Verified => WindowsHelloResult.Verified,
                UserConsentVerificationResult.Canceled => WindowsHelloResult.Canceled,
                UserConsentVerificationResult.DeviceBusy => WindowsHelloResult.DeviceBusy,
                UserConsentVerificationResult.DeviceNotPresent => WindowsHelloResult.NotAvailable,
                UserConsentVerificationResult.NotConfiguredForUser => WindowsHelloResult.NotAvailable,
                UserConsentVerificationResult.DisabledByPolicy => WindowsHelloResult.NotAvailable,
                UserConsentVerificationResult.RetriesExhausted => WindowsHelloResult.RetriesExhausted,
                _ => WindowsHelloResult.Failed
            };
        }
        catch (Exception ex) when (ex is COMException or PlatformNotSupportedException or UnauthorizedAccessException)
        {
            return WindowsHelloResult.Failed;
        }
    }
}
