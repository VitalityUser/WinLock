using System.Security.Cryptography;
using System.Text;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.Core.Tests;

public sealed class AppLockCoordinatorTests
{
    private static (LockCoordinator Coordinator, FakeClock Clock, AppLockStore Store) CreateSut(string dirPath)
    {
        var clock = new FakeClock();
        var protector = new TestDataProtector();
        var settingsStore = new SettingsStore(dirPath);
        var credStore = new CredentialStore(dirPath, protector);
        var hasher = new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1);
        var validator = new SecretPolicyValidator();
        var lockout = new LockoutManager(dirPath, protector, clock);
        var audit = new AuditLogger(dirPath, clock);
        var systemLock = new FakeSystemLockProvider { HelloAvailability = WindowsHelloAvailability.Available };
        var appLockStore = new AppLockStore(dirPath, protector);

        var coordinator = new LockCoordinator(
            settingsStore,
            credStore,
            hasher,
            validator,
            lockout,
            audit,
            systemLock,
            clock,
            appLockStore);

        return (coordinator, clock, appLockStore);
    }

    [Fact]
    public void AppLockStore_EncryptsAtRestAndDetectsTampering()
    {
        using var dir = new TempDirectoryScope();
        var protector = new TestDataProtector();
        var store = new AppLockStore(dir.Path, protector);

        Assert.Empty(store.LoadAll());

        var rule = new LockedAppRule
        {
            Id = @"c:\program files\google\chrome\application\chrome.exe",
            DisplayName = "Google Chrome",
            ExecutablePath = @"c:\program files\google\chrome\application\chrome.exe",
            ExecutableName = "chrome.exe",
            Publisher = "Google LLC",
            Category = AppCategory.Browser,
            IsLocked = true,
            GuardAction = AppGuardAction.MinimizeAndPrompt,
            RelockOnExit = true,
            UnlockGraceMinutes = 15,
            AddedUtc = DateTimeOffset.UtcNow
        };

        store.SaveAll(new[] { rule });

        string rawDiskText = Encoding.UTF8.GetString(File.ReadAllBytes(store.FilePath));
        Assert.DoesNotContain("Google Chrome", rawDiskText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("chrome.exe", rawDiskText, StringComparison.OrdinalIgnoreCase);

        var loaded = store.LoadAll();
        Assert.Single(loaded);
        Assert.Equal("Google Chrome", loaded[0].DisplayName);
        Assert.Equal(AppCategory.Browser, loaded[0].Category);

        // Tamper ciphertext on disk
        byte[] bytes = File.ReadAllBytes(store.FilePath);
        bytes[bytes.Length / 2] ^= 0x33;
        File.WriteAllBytes(store.FilePath, bytes);

        Assert.Throws<AuthenticationTagMismatchException>(() => store.LoadAll());
    }

    [Fact]
    public void SetAppLockRule_ProtectsCriticalSystemProcessesAndPersistsRules()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _, _) = CreateSut(dir.Path);

        var systemApp = new InstalledAppInfo
        {
            DisplayName = "Windows Explorer",
            ExecutablePath = @"C:\Windows\explorer.exe",
            ExecutableName = "explorer.exe"
        };

        var systemResult = sut.SetAppLockRule(systemApp, isLocked: true);
        Assert.False(systemResult.Succeeded);
        Assert.Empty(sut.GetAppLockRules().Rules);

        var chromeApp = new InstalledAppInfo
        {
            DisplayName = "Google Chrome",
            ExecutablePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ExecutableName = "chrome.exe",
            Publisher = "Google LLC",
            Category = AppCategory.Browser
        };

        var addRes = sut.SetAppLockRule(chromeApp, isLocked: true, AppGuardAction.TerminateAndPrompt, relockOnExit: true, unlockGraceMinutes: 10);
        Assert.True(addRes.Succeeded);
        Assert.NotNull(addRes.Rule);
        Assert.Equal(AppGuardAction.TerminateAndPrompt, addRes.Rule!.GuardAction);

        var matched = sut.FindMatchingLockedRule(@"C:\Program Files\Google\Chrome\Application\chrome.exe");
        Assert.NotNull(matched);
        Assert.Equal("Google Chrome", matched!.DisplayName);

        sut.RecordAppLaunchBlocked(matched.Id, "Blocked unauthorized launch");
        var rulesAfterBlock = sut.GetAppLockRules().Rules;
        Assert.Single(rulesAfterBlock);
        Assert.Equal(1, rulesAfterBlock[0].BlockedCount);

        var removeRes = sut.SetAppLockRule(chromeApp, isLocked: false);
        Assert.True(removeRes.Succeeded);
        Assert.Empty(sut.GetAppLockRules().Rules);
    }

    [Fact]
    public async Task TemporaryUnlock_EnforcesGraceTimeoutRelockOnExitAndScreenLockRelock()
    {
        using var dir = new TempDirectoryScope();
        var (sut, clock, _) = CreateSut(dir.Path);

        var discord = new InstalledAppInfo
        {
            DisplayName = "Discord",
            ExecutablePath = @"C:\Users\Test\AppData\Local\Discord\app-1.0\Discord.exe",
            ExecutableName = "Discord.exe",
            Category = AppCategory.Messaging
        };

        var addRes = sut.SetAppLockRule(discord, isLocked: true, AppGuardAction.MinimizeAndPrompt, relockOnExit: true, unlockGraceMinutes: 5);
        Assert.True(addRes.Succeeded);
        string ruleId = addRes.Rule!.Id;

        Assert.False(sut.IsAppTemporarilyUnlocked(ruleId));

        sut.GrantTemporaryAppUnlock(ruleId, "PIN", processId: 1234);
        Assert.True(sut.IsAppTemporarilyUnlocked(ruleId, new[] { 1234 }));

        // Exiting the app automatically re-locks when RelockOnExit is enabled
        Assert.False(sut.IsAppTemporarilyUnlocked(ruleId, Array.Empty<int>()));

        // Re-grant and verify grace timeout expiration
        sut.GrantTemporaryAppUnlock(ruleId, "WindowsHello", processId: 5678);
        Assert.True(sut.IsAppTemporarilyUnlocked(ruleId, new[] { 5678 }));

        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.False(sut.IsAppTemporarilyUnlocked(ruleId, new[] { 5678 }));

        // Re-grant and verify locking the workstation re-locks all apps
        sut.GrantTemporaryAppUnlock(ruleId, "PIN", processId: 9012);
        Assert.True(sut.IsAppTemporarilyUnlocked(ruleId, new[] { 9012 }));

        var lockAction = await sut.DetermineLockActionAsync(LockMode.Hybrid);
        Assert.True(lockAction.ShowCustomOverlay);
        Assert.False(sut.IsAppTemporarilyUnlocked(ruleId, new[] { 9012 }));
        Assert.True(sut.VerifyAuditChain().IsValid);
    }

    [Fact]
    public void CategoryClassifier_GroupsKnownAppsAccurately()
    {
        Assert.Equal(AppCategory.Browser, AppCategoryClassifier.Classify("Google Chrome", "chrome.exe", "Google LLC"));
        Assert.Equal(AppCategory.Messaging, AppCategoryClassifier.Classify("WhatsApp", "WhatsApp.exe", "WhatsApp Inc."));
        Assert.Equal(AppCategory.Developer, AppCategoryClassifier.Classify("Visual Studio Code", "Code.exe", "Microsoft Corporation"));
        Assert.Equal(AppCategory.Media, AppCategoryClassifier.Classify("Spotify", "Spotify.exe", "Spotify AB"));
        Assert.Equal(AppCategory.Gaming, AppCategoryClassifier.Classify("Steam", "steam.exe", "Valve"));
        Assert.Equal(AppCategory.Productivity, AppCategoryClassifier.Classify("Notion", "Notion.exe", "Notion Labs"));
    }
}
