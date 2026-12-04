using System.Security.Cryptography;
using WinLock.Core.Services;

namespace WinLock.Core.Tests;

internal sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);

    public void Advance(TimeSpan delta) => UtcNow += delta;
}

internal sealed class TestDataProtector : WinLock.Core.Security.IDataProtector
{
    // 256-bit deterministic test key used only in unit tests to simulate authenticated encryption (DPAPI semantics).
    private static readonly byte[] TestKey = SHA256.HashData("WinLock.UnitTest.DataProtector.Key"u8);

    public byte[] Protect(byte[] plaintext)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var aes = new AesGcm(TestKey, 16);
        aes.Encrypt(nonce, plaintext, ciphertext, tag);

        byte[] output = new byte[nonce.Length + tag.Length + ciphertext.Length];
        Buffer.BlockCopy(nonce, 0, output, 0, nonce.Length);
        Buffer.BlockCopy(tag, 0, output, nonce.Length, tag.Length);
        Buffer.BlockCopy(ciphertext, 0, output, nonce.Length + tag.Length, ciphertext.Length);
        return output;
    }

    public byte[] Unprotect(byte[] payload)
    {
        if (payload.Length < 28)
        {
            throw new CryptographicException("Ciphertext payload too short.");
        }

        ReadOnlySpan<byte> span = payload;
        ReadOnlySpan<byte> nonce = span[..12];
        ReadOnlySpan<byte> tag = span.Slice(12, 16);
        ReadOnlySpan<byte> ciphertext = span[28..];
        byte[] plaintext = new byte[ciphertext.Length];

        using var aes = new AesGcm(TestKey, 16);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext;
    }
}

internal sealed class FakeSystemLockProvider : ISystemLockProvider
{
    public int LockNativeCallCount { get; private set; }
    public int VerifyHelloCallCount { get; private set; }
    public bool LockNativeReturnValue { get; set; } = true;
    public WindowsHelloAvailability HelloAvailability { get; set; } = WindowsHelloAvailability.NotConfigured;
    public WindowsHelloResult NextHelloResult { get; set; } = WindowsHelloResult.Verified;

    public bool LockNativeWorkstation()
    {
        LockNativeCallCount++;
        return LockNativeReturnValue;
    }

    public Task<WindowsHelloAvailability> CheckWindowsHelloAvailabilityAsync()
        => Task.FromResult(HelloAvailability);

    public Task<WindowsHelloResult> VerifyWithWindowsHelloAsync(IntPtr ownerWindowHandle, string message)
    {
        VerifyHelloCallCount++;
        return Task.FromResult(NextHelloResult);
    }
}

internal sealed class TempDirectoryScope : IDisposable
{
    public string Path { get; }

    public TempDirectoryScope()
    {
        Path = System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "WinLockTests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public void Dispose()
    {
        if (Directory.Exists(Path))
        {
            try { Directory.Delete(Path, recursive: true); } catch { /* ignore */ }
        }
    }
}
