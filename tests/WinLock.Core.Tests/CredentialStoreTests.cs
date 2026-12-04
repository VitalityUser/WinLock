using System.Security.Cryptography;
using System.Text;
using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Tests;

public sealed class CredentialStoreTests
{
    [Fact]
    public void SaveLoadDelete_EncryptsAtRestAndDetectsTampering()
    {
        using var dir = new TempDirectoryScope();
        var protector = new TestDataProtector();
        var store = new CredentialStore(dir.Path, protector);
        var hasher = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);

        Assert.False(store.HasCredential());
        Assert.Null(store.Load());

        CredentialRecord record = hasher.Hash("741852".AsSpan(), CredentialKind.Pin, DateTimeOffset.UtcNow);
        store.Save(record);

        Assert.True(store.HasCredential());

        string rawDiskText = Encoding.UTF8.GetString(File.ReadAllBytes(store.FilePath));
        Assert.DoesNotContain(record.HashBase64, rawDiskText, StringComparison.Ordinal);
        Assert.DoesNotContain(record.SaltBase64, rawDiskText, StringComparison.Ordinal);
        Assert.DoesNotContain("argon2id", rawDiskText, StringComparison.OrdinalIgnoreCase);

        CredentialRecord? loaded = store.Load();
        Assert.NotNull(loaded);
        Assert.Equal(record, loaded);

        // Simulate tampering on disk
        byte[] encrypted = File.ReadAllBytes(store.FilePath);
        encrypted[encrypted.Length / 2] ^= 0x5A;
        File.WriteAllBytes(store.FilePath, encrypted);

        Assert.Throws<AuthenticationTagMismatchException>(() => store.Load());

        store.Delete();
        Assert.False(store.HasCredential());
        Assert.Null(store.Load());
    }
}
