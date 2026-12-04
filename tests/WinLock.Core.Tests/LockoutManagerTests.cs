using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Tests;

public sealed class LockoutManagerTests
{
    [Fact]
    public void ExponentialBackoffAndPersistence_WorkAcrossRestarts()
    {
        using var dir = new TempDirectoryScope();
        var clock = new FakeClock();
        var protector = new TestDataProtector();
        var settings = AppSettings.CreateDefault(); // threshold=5, escalate=10, base=30s, max=900s

        var manager = new LockoutManager(dir.Path, protector, clock);

        for (int i = 1; i <= 4; i++)
        {
            var s = manager.RecordFailure(settings);
            Assert.False(s.IsLockedOut);
            Assert.Equal(i, s.ConsecutiveFailures);
            Assert.False(s.ShouldEscalateToNativeLock);
        }

        // 5th failure triggers 30s lockout
        var fifth = manager.RecordFailure(settings);
        Assert.True(fifth.IsLockedOut);
        Assert.Equal(TimeSpan.FromSeconds(30), fifth.Remaining);
        Assert.False(fifth.ShouldEscalateToNativeLock);

        // New instance preserves lockout state
        var reloaded = new LockoutManager(dir.Path, protector, clock);
        Assert.True(reloaded.GetStatus(settings).IsLockedOut);

        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.False(reloaded.GetStatus(settings).IsLockedOut);

        // 6th -> 60s, 7th -> 120s, 8th -> 240s, 9th -> 480s, 10th -> 900s (clamped) + escalate
        var sixth = reloaded.RecordFailure(settings);
        Assert.Equal(TimeSpan.FromSeconds(60), sixth.Remaining);
        clock.Advance(TimeSpan.FromSeconds(60));

        Assert.Equal(TimeSpan.FromSeconds(120), reloaded.RecordFailure(settings).Remaining);
        clock.Advance(TimeSpan.FromSeconds(120));

        Assert.Equal(TimeSpan.FromSeconds(240), reloaded.RecordFailure(settings).Remaining);
        clock.Advance(TimeSpan.FromSeconds(240));

        Assert.Equal(TimeSpan.FromSeconds(480), reloaded.RecordFailure(settings).Remaining);
        clock.Advance(TimeSpan.FromSeconds(480));

        var tenth = reloaded.RecordFailure(settings);
        Assert.Equal(TimeSpan.FromSeconds(900), tenth.Remaining);
        Assert.True(tenth.ShouldEscalateToNativeLock);

        reloaded.RecordSuccess();
        var reset = reloaded.GetStatus(settings);
        Assert.False(reset.IsLockedOut);
        Assert.Equal(0, reset.ConsecutiveFailures);
        Assert.False(reset.ShouldEscalateToNativeLock);
    }

    [Fact]
    public void CorruptedLockoutFile_FailsClosedWithCooldown()
    {
        using var dir = new TempDirectoryScope();
        var clock = new FakeClock();
        var protector = new TestDataProtector();
        var settings = AppSettings.CreateDefault();
        var manager = new LockoutManager(dir.Path, protector, clock);

        manager.RecordFailure(settings);
        string lockoutPath = Path.Combine(dir.Path, "lockout.dat");
        byte[] bytes = File.ReadAllBytes(lockoutPath);
        bytes[^1] ^= 0xFF;
        File.WriteAllBytes(lockoutPath, bytes);

        LockoutStatus status = manager.GetStatus(settings);
        Assert.True(status.Tampered);
        Assert.True(status.IsLockedOut);
        Assert.Equal(TimeSpan.FromSeconds(settings.BaseLockoutSeconds), status.Remaining);
    }
}
