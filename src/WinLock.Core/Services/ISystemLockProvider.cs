namespace WinLock.Core.Services;

public enum WindowsHelloAvailability
{
    Available = 0,
    NotConfigured = 1,
    DeviceNotPresent = 2,
    DisabledByPolicy = 3,
    Unknown = 4
}

public enum WindowsHelloResult
{
    Verified = 0,
    Canceled = 1,
    DeviceBusy = 2,
    NotAvailable = 3,
    RetriesExhausted = 4,
    Failed = 5
}

/// <summary>
/// Abstraction over Windows workstation locking and Windows Hello user verification.
/// </summary>
public interface ISystemLockProvider
{
    bool LockNativeWorkstation();

    Task<WindowsHelloAvailability> CheckWindowsHelloAvailabilityAsync();

    Task<WindowsHelloResult> VerifyWithWindowsHelloAsync(IntPtr ownerWindowHandle, string message);
}
