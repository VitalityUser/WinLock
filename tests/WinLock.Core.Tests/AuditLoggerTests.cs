using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Tests;

public sealed class AuditLoggerTests
{
    [Fact]
    public void AppendAndVerify_ValidAcrossRestartsAndDetectsTampering()
    {
        using var dir = new TempDirectoryScope();
        var clock = new FakeClock();
        var logger1 = new AuditLogger(dir.Path, clock);

        logger1.Log(AuditEventType.AppStarted, "Hybrid", "Started");
        clock.Advance(TimeSpan.FromMinutes(1));
        logger1.Log(AuditEventType.CredentialConfigured, "Pin", "Configured custom PIN");
        clock.Advance(TimeSpan.FromMinutes(1));

        // Simulate new process opening the same audit log
        var logger2 = new AuditLogger(dir.Path, clock);
        logger2.Log(AuditEventType.UnlockSucceeded, "Pin", "Unlocked workstation");

        AuditVerificationResult validResult = logger2.VerifyChain();
        Assert.True(validResult.IsValid);
        Assert.Equal(3, validResult.TotalEntries);
        Assert.Null(validResult.FirstBrokenSequence);

        // ReadRecent returns newest-first
        var recent = logger2.ReadRecent(10);
        Assert.Equal(3, recent.Count);
        Assert.Equal(3, recent[0].Sequence);
        Assert.Equal(1, recent[2].Sequence);

        // Tamper with line 2
        string[] lines = File.ReadAllLines(logger2.FilePath);
        lines[1] = lines[1].Replace("Configured custom PIN", "Tampered entry");
        File.WriteAllLines(logger2.FilePath, lines);

        AuditVerificationResult tamperedResult = logger2.VerifyChain();
        Assert.False(tamperedResult.IsValid);
        Assert.Equal(2, tamperedResult.FirstBrokenSequence);
    }

    [Fact]
    public void VerifyChain_DetectsDeletedMiddleEntry()
    {
        using var dir = new TempDirectoryScope();
        var clock = new FakeClock();
        var logger = new AuditLogger(dir.Path, clock);

        logger.Log(AuditEventType.AppStarted, "Hybrid", "One");
        logger.Log(AuditEventType.LockInitiated, "Hybrid", "Two");
        logger.Log(AuditEventType.UnlockSucceeded, "Hybrid", "Three");

        string[] lines = File.ReadAllLines(logger.FilePath);
        File.WriteAllLines(logger.FilePath, new[] { lines[0], lines[2] });

        AuditVerificationResult result = logger.VerifyChain();
        Assert.False(result.IsValid);
        Assert.Equal(2, result.FirstBrokenSequence);
    }
}
