using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Tests;

public sealed class Pbkdf2AndCompositeHasherTests
{
    [Fact]
    public void Pbkdf2_HashAndVerify_RoundTripWorks()
    {
        var hasher = new Pbkdf2PasswordHasher(iterations: 10_000);
        CredentialRecord record = hasher.Hash("MySecret#2026".AsSpan(), CredentialKind.Password, DateTimeOffset.UtcNow);

        Assert.Equal(Pbkdf2PasswordHasher.Id, record.Algorithm);
        Assert.True(hasher.Verify("MySecret#2026".AsSpan(), record));
        Assert.False(hasher.Verify("MySecret#2025".AsSpan(), record));
    }

    [Fact]
    public void CompositeHasher_UsesArgon2idPrimaryAndVerifiesLegacyPbkdf2()
    {
        var argon2 = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);
        var pbkdf2 = new Pbkdf2PasswordHasher(iterations: 10_000);
        var composite = new CompositePasswordHasher(argon2, new IPasswordHasher[] { pbkdf2 });

        CredentialRecord newRecord = composite.Hash("8362".AsSpan(), CredentialKind.Pin, DateTimeOffset.UtcNow);
        CredentialRecord legacyRecord = pbkdf2.Hash("LegacyPass#9".AsSpan(), CredentialKind.Password, DateTimeOffset.UtcNow);

        Assert.Equal(Argon2idPasswordHasher.Id, newRecord.Algorithm);
        Assert.True(composite.Verify("8362".AsSpan(), newRecord));
        Assert.True(composite.Verify("LegacyPass#9".AsSpan(), legacyRecord));
        Assert.False(composite.Verify("LegacyPass#9".AsSpan(), legacyRecord with { Algorithm = "bcrypt" }));
    }
}
