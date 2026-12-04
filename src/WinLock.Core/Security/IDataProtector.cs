namespace WinLock.Core.Security;

/// <summary>
/// Encrypts and authenticates sensitive local state (implemented via Windows DPAPI in WinLock.App).
/// </summary>
public interface IDataProtector
{
    byte[] Protect(byte[] plaintext);

    byte[] Unprotect(byte[] ciphertext);
}
