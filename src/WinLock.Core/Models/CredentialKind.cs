namespace WinLock.Core.Models;

/// <summary>
/// Distinguishes numeric PINs from full passwords for policy validation and UI guidance.
/// </summary>
public enum CredentialKind
{
    Pin = 0,
    Password = 1
}
