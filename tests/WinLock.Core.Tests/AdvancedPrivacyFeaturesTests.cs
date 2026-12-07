using System.Security.Cryptography;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.Core.Tests;

public sealed class AdvancedPrivacyFeaturesTests
{
    private static (LockCoordinator Coordinator, FakeClock Clock) CreateSut(string dirPath)
    {
        var clock = new FakeClock
        {
            // Friday 2026-12-04 10:00:00 UTC
            UtcNow = new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero)
        };
        var protector = new TestDataProtector();
        var settingsStore = new SettingsStore(dirPath);
        var credStore = new CredentialStore(dirPath, protector);
        var hasher = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);
        var validator = new SecretPolicyValidator();
        var lockout = new LockoutManager(dirPath, protector, clock);
        var audit = new AuditLogger(dirPath, clock);
        var systemLock = new FakeSystemLockProvider { HelloAvailability = WindowsHelloAvailability.Available };
        var appLockStore = new AppLockStore(dirPath, protector);
        var recoveryStore = new RecoveryKeyStore(dirPath, protector);
        var intruderStore = new IntruderAlertStore(dirPath, protector);

        var coordinator = new LockCoordinator(
            settingsStore,
            credStore,
            hasher,
            validator,
            lockout,
            audit,
            systemLock,
            clock,
            appLockStore,
            recoveryStore,
            intruderStore);

        return (coordinator, clock);
    }

    [Fact]
    public void ScheduleEvaluator_SupportsSameDayAndOvernightWindows()
    {
        // Monday 09:00-17:00 rule
        int mondayOnlyMask = AppScheduleEvaluator.ToggleDay(0, DayOfWeek.Monday, true);
        var workHoursRule = new LockedAppRule
        {
            Id = "steam.exe",
            DisplayName = "Steam",
            ExecutableName = "steam.exe",
            IsLocked = true,
            ScheduleEnabled = true,
            ScheduleStartTime = "09:00",
            ScheduleEndTime = "17:00",
            ScheduleDaysMask = mondayOnlyMask
        };

        var mon10am = new DateTimeOffset(2026, 12, 7, 10, 0, 0, TimeSpan.Zero); // Monday
        var mon6pm = new DateTimeOffset(2026, 12, 7, 18, 0, 0, TimeSpan.Zero);
        var tue10am = new DateTimeOffset(2026, 12, 8, 10, 0, 0, TimeSpan.Zero); // Tuesday

        Assert.True(AppScheduleEvaluator.IsRuleActiveAt(workHoursRule, mon10am));
        Assert.False(AppScheduleEvaluator.IsRuleActiveAt(workHoursRule, mon6pm));
        Assert.False(AppScheduleEvaluator.IsRuleActiveAt(workHoursRule, tue10am));

        // Overnight 22:00-06:00 on Friday night (should remain active Saturday 03:00!)
        int fridayMask = AppScheduleEvaluator.ToggleDay(0, DayOfWeek.Friday, true);
        var nightRule = workHoursRule with
        {
            ScheduleStartTime = "22:00",
            ScheduleEndTime = "06:00",
            ScheduleDaysMask = fridayMask
        };

        var fri11pm = new DateTimeOffset(2026, 12, 4, 23, 0, 0, TimeSpan.Zero);
        var sat3am = new DateTimeOffset(2026, 12, 5, 3, 0, 0, TimeSpan.Zero);
        var sat10am = new DateTimeOffset(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);

        Assert.True(AppScheduleEvaluator.IsRuleActiveAt(nightRule, fri11pm));
        Assert.True(AppScheduleEvaluator.IsRuleActiveAt(nightRule, sat3am));
        Assert.False(AppScheduleEvaluator.IsRuleActiveAt(nightRule, sat10am));
    }

    [Fact]
    public void ProtectSystemAdminTools_EnforcesTaskmgrAndRegeditOnlyWhenEnabled()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _) = CreateSut(dir.Path);

        Assert.True(sut.SetCredential("4829".AsSpan(), CredentialKind.Pin).Succeeded);
        Assert.Null(sut.FindMatchingLockedRule(@"C:\Windows\System32\Taskmgr.exe", "Taskmgr.exe"));

        var updated = sut.GetSettings() with { ProtectSystemAdminTools = true };
        Assert.True(sut.UpdateSettings(updated).IsValid);

        LockedAppRule? taskmgrRule = sut.FindMatchingLockedRule(@"C:\Windows\System32\Taskmgr.exe", "Taskmgr.exe");
        LockedAppRule? regeditRule = sut.FindMatchingLockedRule(@"C:\Windows\regedit.exe", "regedit.exe");
        Assert.NotNull(taskmgrRule);
        Assert.NotNull(regeditRule);
        Assert.Equal(LockCoordinator.AdminTaskMgrRuleId, taskmgrRule!.Id);

        sut.GrantTemporaryAppUnlock(taskmgrRule.Id, "PIN", processId: 4242);
        Assert.True(sut.IsAppTemporarilyUnlocked(taskmgrRule.Id, new[] { 4242 }));
    }

    [Fact]
    public void RecoveryKey_GeneratesVerifiesAndResetsForgottenCredential()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _) = CreateSut(dir.Path);

        Assert.True(sut.SetCredential("4829".AsSpan(), CredentialKind.Pin).Succeeded);

        // Must verify current credential before generating recovery key
        var unauthGen = sut.GenerateRecoveryKey("0000".AsSpan());
        Assert.False(unauthGen.Succeeded);

        var gen = sut.GenerateRecoveryKey("4829".AsSpan());
        Assert.True(gen.Succeeded);
        Assert.NotNull(gen.FormattedRecoveryKey);
        Assert.True(sut.HasRecoveryKey());

        // Verify works case-insensitively without hyphens
        string compactLower = gen.FormattedRecoveryKey!.Replace("-", "").ToLowerInvariant();
        Assert.True(sut.VerifyRecoveryKey(compactLower.AsSpan()).Succeeded);

        // Reset forgotten PIN using recovery key
        var reset = sut.ResetCredentialWithRecoveryKey(gen.FormattedRecoveryKey.AsSpan(), "7391".AsSpan(), CredentialKind.Pin);
        Assert.True(reset.Succeeded);
        Assert.True(sut.VerifyCustomSecret("7391".AsSpan()).Succeeded);
        Assert.False(sut.VerifyCustomSecret("4829".AsSpan()).Succeeded);
    }

    [Fact]
    public void IntruderAlerts_EncryptPhotoAndRespectThreshold()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _) = CreateSut(dir.Path);

        Assert.False(sut.ShouldTriggerIntruderAlert(1));
        Assert.True(sut.ShouldTriggerIntruderAlert(2));

        byte[] fakeJpeg = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3, 4 };
        var alert = sut.RecordIntruderAlert("WhatsApp", "PIN", 3, fakeJpeg);
        Assert.NotNull(alert);
        Assert.True(alert!.HasPhoto);

        var list = sut.GetIntruderAlerts();
        Assert.Single(list);
        Assert.Equal("WhatsApp", list[0].Target);

        byte[]? loadedPhoto = sut.GetIntruderPhotoBytes(alert.Id);
        Assert.Equal(fakeJpeg, loadedPhoto);

        sut.ClearIntruderAlerts();
        Assert.Empty(sut.GetIntruderAlerts());
        Assert.Null(sut.GetIntruderPhotoBytes(alert.Id));
    }

    [Fact]
    public void FileVaultService_LocksRestoresAndDetectsTamperingForFilesAndFolders()
    {
        using var dir = new TempDirectoryScope();
        var protector = new TestDataProtector();
        var clock = new FakeClock();
        var vault = new FileVaultService(Path.Combine(dir.Path, "data"), protector, clock);

        // Single file round-trip
        string workDir = Path.Combine(dir.Path, "userfiles");
        Directory.CreateDirectory(workDir);
        string secretFile = Path.Combine(workDir, "passwords.txt");
        File.WriteAllText(secretFile, "top-secret-contents-123");

        var lockFileRes = vault.LockPath(secretFile, removeOriginal: true);
        Assert.True(lockFileRes.Succeeded);
        Assert.False(File.Exists(secretFile));
        Assert.Single(vault.ListItems());

        var restoreFileRes = vault.RestoreItem(lockFileRes.Item!.Id);
        Assert.True(restoreFileRes.Succeeded);
        Assert.True(File.Exists(secretFile));
        Assert.Equal("top-secret-contents-123", File.ReadAllText(secretFile));
        Assert.Empty(vault.ListItems());

        // Folder round-trip + HMAC tamper detection
        string secretFolder = Path.Combine(workDir, "PrivateDocs");
        Directory.CreateDirectory(Path.Combine(secretFolder, "Nested"));
        File.WriteAllText(Path.Combine(secretFolder, "Nested", "note.txt"), "vault-folder-ok");

        var lockFolderRes = vault.LockPath(secretFolder, removeOriginal: true);
        Assert.True(lockFolderRes.Succeeded);
        Assert.False(Directory.Exists(secretFolder));

        // Tamper vault payload and verify restore fails closed
        string vaultPayloadPath = Path.Combine(dir.Path, "data", "Vault", lockFolderRes.Item!.VaultFileName);
        byte[] payloadBytes = File.ReadAllBytes(vaultPayloadPath);
        payloadBytes[payloadBytes.Length - 5] ^= 0x77;
        File.WriteAllBytes(vaultPayloadPath, payloadBytes);

        var tamperedRes = vault.RestoreItem(lockFolderRes.Item.Id);
        Assert.False(tamperedRes.Succeeded);

        // Restore untampered copy by flipping byte back
        payloadBytes[payloadBytes.Length - 5] ^= 0x77;
        File.WriteAllBytes(vaultPayloadPath, payloadBytes);

        var restoredFolder = vault.RestoreItem(lockFolderRes.Item.Id);
        Assert.True(restoredFolder.Succeeded);
        Assert.Equal("vault-folder-ok", File.ReadAllText(Path.Combine(secretFolder, "Nested", "note.txt")));
    }

    [Fact]
    public void AppSettings_RejectsBossKeyCollisionAndInvalidIdleOrIntruderBounds()
    {
        AppSettings bossCollision = AppSettings.CreateDefault() with
        {
            BossKeyHotkey = HotkeyBinding.DefaultLock
        };
        Assert.False(bossCollision.Validate().IsValid);

        AppSettings badIdle = AppSettings.CreateDefault() with { IdleRelockMinutes = -5 };
        Assert.False(badIdle.Validate().IsValid);

        AppSettings badIntruder = AppSettings.CreateDefault() with { IntruderAlertThreshold = 25 };
        Assert.False(badIntruder.Validate().IsValid);
    }
}
