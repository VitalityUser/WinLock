using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Tests;

public sealed class Argon2idPasswordHasherTests
{
    [Fact]
    public void HashAndVerify_WithFastParameters_AcceptsValidAndRejectsInvalid()
    {
        var hasher = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);
        var now = new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero);

        CredentialRecord record = hasher.Hash("849271".AsSpan(), CredentialKind.Pin, now);

        Assert.Equal(Argon2idPasswordHasher.Id, record.Algorithm);
        Assert.Equal(CredentialKind.Pin, record.Kind);
        Assert.True(hasher.Verify("849271".AsSpan(), record));
        Assert.False(hasher.Verify("849272".AsSpan(), record));
        Assert.False(hasher.Verify("".AsSpan(), record));
    }

    [Fact]
    public void Hash_GeneratesUniqueSaltAndHashPerCall()
    {
        var hasher = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);
        var now = DateTimeOffset.UtcNow;

        CredentialRecord first = hasher.Hash("Correct#Pass99".AsSpan(), CredentialKind.Password, now);
        CredentialRecord second = hasher.Hash("Correct#Pass99".AsSpan(), CredentialKind.Password, now);

        Assert.NotEqual(first.SaltBase64, second.SaltBase64);
        Assert.NotEqual(first.HashBase64, second.HashBase64);
        Assert.True(hasher.Verify("Correct#Pass99".AsSpan(), first));
        Assert.True(hasher.Verify("Correct#Pass99".AsSpan(), second));
    }

    [Fact]
    public void ProductionDefaults_64MiB_4Iterations_RoundTripSucceeds()
    {
        var hasher = new Argon2idPasswordHasher();
        var now = DateTimeOffset.UtcNow;

        CredentialRecord record = hasher.Hash("Str0ng!WinLockPass".AsSpan(), CredentialKind.Password, now);

        Assert.Equal(65_536, record.MemoryKiB);
        Assert.Equal(4, record.Iterations);
        Assert.Equal(2, record.Parallelism);
        Assert.True(hasher.Verify("Str0ng!WinLockPass".AsSpan(), record));
        Assert.False(hasher.Verify("Wrong!WinLockPass".AsSpan(), record));
    }

    [Fact]
    public void Verify_RejectsTamperedOrMalformedRecords()
    {
        var hasher = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);
        CredentialRecord valid = hasher.Hash("7391".AsSpan(), CredentialKind.Pin, DateTimeOffset.UtcNow);

        Assert.False(hasher.Verify("7391".AsSpan(), valid with { Algorithm = "unknown" }));
        Assert.False(hasher.Verify("7391".AsSpan(), valid with { Version = 2 }));
        Assert.False(hasher.Verify("7391".AsSpan(), valid with { MemoryKiB = 1_000_000 }));
        Assert.False(hasher.Verify("7391".AsSpan(), valid with { Iterations = 0 }));
        Assert.False(hasher.Verify("7391".AsSpan(), valid with { SaltBase64 = "not-base64!!!" }));
    }
}
