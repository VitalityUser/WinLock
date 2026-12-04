using System;
using System.Security.Cryptography;
using System.Text;
using WinLock.Core.Security;

namespace WinLock.App.Native;

/// <summary>
/// Protects local secrets and lockout state using Windows DPAPI scoped to the current user.
/// </summary>
public sealed class DpapiDataProtector : IDataProtector
{
    private static readonly byte[] AppEntropy = Encoding.UTF8.GetBytes("WinLock.DPAPI.v1.Entropy");

    public byte[] Protect(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        return ProtectedData.Protect(plaintext, AppEntropy, DataProtectionScope.CurrentUser);
    }

    public byte[] Unprotect(byte[] ciphertext)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);
        return ProtectedData.Unprotect(ciphertext, AppEntropy, DataProtectionScope.CurrentUser);
    }
}
