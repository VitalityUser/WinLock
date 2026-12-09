using System.Security.Cryptography;
using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.Core.Tests;

public sealed class V2FeaturesTests
{
    private static LockCoordinator CreateCoordinator(string dirPath, IDataProtector? protector = null)
    {
        var clock = new FakeClock { UtcNow = new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero) };
        protector ??= new TestDataProtector();
        return new LockCoordinator(
            new SettingsStore(dirPath),
            new CredentialStore(dirPath, protector),
            new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1),
            new SecretPolicyValidator(),
            new LockoutManager(dirPath, protector, clock),
            new AuditLogger(dirPath, clock),
            new FakeSystemLockProvider { HelloAvailability = WindowsHelloAvailability.Available },
            clock,
            new AppLockStore(dirPath, protector),
            new RecoveryKeyStore(dirPath, protector),
            new IntruderAlertStore(dirPath, protector));
    }

    [Fact]
    public void VaultMasterKeyBackup_ExportsAndRestoresAcrossSeparateProtectors()
    {
        using var dir1 = new TempDirectoryScope();
        using var dir2 = new TempDirectoryScope();

        string data1 = Path.Combine(dir1.Path, "data1");
        string data2 = Path.Combine(dir2.Path, "data2");
        string workDir = Path.Combine(dir1.Path, "work");
        Directory.CreateDirectory(workDir);

        string secretFile = Path.Combine(workDir, "recover-me.txt");
        File.WriteAllText(secretFile, "portable-vault-key-v2");

        var vault1 = new FileVaultService(data1, new TestDataProtector(), new FakeClock());
        var locked = vault1.LockPath(secretFile, removeOriginal: true);
        Assert.True(locked.Succeeded);

        // Short passphrase rejected
        Assert.False(vault1.ExportMasterKeyBackup("123".AsSpan()).Succeeded);

        var exported = vault1.ExportMasterKeyBackup("MyStrongRecoveryKey-99".AsSpan());
        Assert.True(exported.Succeeded);
        Assert.False(string.IsNullOrWhiteSpace(exported.BackupPayload));

        // Copy encrypted vault files to a brand new environment with an incompatible protector mock / fresh vault_key.dat
        var vault2 = new FileVaultService(data2, new TestDataProtector(), new FakeClock());
        File.Copy(Path.Combine(data1, "vault_index.dat"), Path.Combine(data2, "vault_index.dat"), overwrite: true);
        File.Copy(
            Path.Combine(data1, "Vault", locked.Item!.VaultFileName),
            Path.Combine(data2, "Vault", locked.Item.VaultFileName),
            overwrite: true);

        // Wrong passphrase fails closed
        Assert.False(vault2.ImportMasterKeyBackup(exported.BackupPayload!, "WrongPassphrase".AsSpan()).Succeeded);

        // Correct passphrase restores master key and decrypts payload
        var imported = vault2.ImportMasterKeyBackup(exported.BackupPayload!, "MyStrongRecoveryKey-99".AsSpan());
        Assert.True(imported.Succeeded);

        string restoreDir = Path.Combine(dir2.Path, "out");
        var restored = vault2.RestoreItem(locked.Item.Id, targetDirectoryOverride: restoreDir);
        Assert.True(restored.Succeeded);
        Assert.Equal("portable-vault-key-v2", File.ReadAllText(restored.RestoredPath!));
    }

    [Fact]
    public void FileVaultService_SurfacesWarningWhenOriginalLockedByOpenHandle()
    {
        using var dir = new TempDirectoryScope();
        var vault = new FileVaultService(Path.Combine(dir.Path, "data"), new TestDataProtector(), new FakeClock());

        string file = Path.Combine(dir.Path, "open.txt");
        File.WriteAllText(file, "busy-file-content");

        using (var holder = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var res = vault.LockPath(file, removeOriginal: true);
            Assert.True(res.Succeeded);
            Assert.True(res.OriginalStillExists);
            Assert.False(string.IsNullOrWhiteSpace(res.WarningMessage));
        }

        Assert.True(File.Exists(file));
    }

    [Fact]
    public void FileVaultService_SafePreviewSupportsInMemoryTextAndZeroWipesTempFiles()
    {
        using var dir = new TempDirectoryScope();
        string dataDir = Path.Combine(dir.Path, "data");
        var vault = new FileVaultService(dataDir, new TestDataProtector(), new FakeClock());

        string txtPath = Path.Combine(dir.Path, "notes.txt");
        File.WriteAllText(txtPath, "hello-in-memory-preview");
        var txtLocked = vault.LockPath(txtPath, removeOriginal: true);
        Assert.True(txtLocked.Succeeded);

        var memPreview = vault.OpenSafePreview(txtLocked.Item!.Id, preferInMemoryForSmallMedia: true);
        Assert.True(memPreview.Succeeded);
        Assert.True(memPreview.IsInlineText);
        Assert.Null(memPreview.TempFilePath);
        Assert.Equal("hello-in-memory-preview", System.Text.Encoding.UTF8.GetString(memPreview.InMemoryBytes!));

        // Non-inline file creates temp preview and cleans/wipes cleanly
        string binPath = Path.Combine(dir.Path, "report.pdf");
        File.WriteAllBytes(binPath, new byte[] { 0x25, 0x50, 0x44, 0x46, 1, 2, 3, 4 });
        var binLocked = vault.LockPath(binPath, removeOriginal: true);
        Assert.True(binLocked.Succeeded);

        var tempPreview = vault.OpenSafePreview(binLocked.Item!.Id, preferInMemoryForSmallMedia: true);
        Assert.True(tempPreview.Succeeded);
        Assert.NotNull(tempPreview.TempFilePath);
        Assert.True(File.Exists(tempPreview.TempFilePath));

        Assert.True(vault.CloseSafePreview(tempPreview.SessionId));
        Assert.False(File.Exists(tempPreview.TempFilePath));
    }

    [Fact]
    public void WindowTitleAndStandaloneKeywordRules_FilterTargetWindows()
    {
        using var dir = new TempDirectoryScope();
        LockCoordinator sut = CreateCoordinator(dir.Path);

        var chromeInfo = new InstalledAppInfo
        {
            Id = @"c:\program files\google\chrome\application\chrome.exe",
            DisplayName = "Google Chrome",
            ExecutablePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ExecutableName = "chrome.exe",
            Category = AppCategory.Browser
        };

        var chromeRule = sut.SetAppLockRule(chromeInfo, isLocked: true, windowTitleKeywords: "WhatsApp, Gmail");
        Assert.True(chromeRule.Succeeded);

        // Non-matching browser tab stays unlocked; matching tab is locked
        Assert.Null(sut.FindMatchingLockedRule(chromeInfo.ExecutablePath, chromeInfo.ExecutableName, "New Tab - Google Chrome"));
        Assert.NotNull(sut.FindMatchingLockedRule(chromeInfo.ExecutablePath, chromeInfo.ExecutableName, "WhatsApp Web - Google Chrome"));

        // Standalone site/title rule applies across any process
        var titleRule = sut.SetTitleKeywordRule("Banking Portal", "Chase Bank, NetBanking");
        Assert.True(titleRule.Succeeded);
        Assert.NotNull(sut.FindMatchingLockedRule(@"C:\Program Files\Mozilla Firefox\firefox.exe", "firefox.exe", "NetBanking Login - Mozilla Firefox"));
        Assert.Null(sut.FindMatchingLockedRule(@"C:\Program Files\Mozilla Firefox\firefox.exe", "firefox.exe", "Wikipedia - Mozilla Firefox"));
    }

    [Fact]
    public void LockProfilePresetsAndCommandShells_EnforceExpectedApps()
    {
        using var dir = new TempDirectoryScope();
        LockCoordinator sut = CreateCoordinator(dir.Path);
        Assert.True(sut.SetCredential("4829".AsSpan(), CredentialKind.Pin).Succeeded);

        // Standard: cmd.exe not blocked unless ProtectCommandShells is enabled
        Assert.Null(sut.FindMatchingLockedRule(@"C:\Windows\System32\cmd.exe", "cmd.exe", "Command Prompt"));

        Assert.True(sut.SetActiveProfile(LockProfilePreset.GuestMode).IsValid);
        LockedAppRule? guestEdge = sut.FindMatchingLockedRule(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "msedge.exe");
        Assert.NotNull(guestEdge);
        Assert.StartsWith("profile:guest:", guestEdge!.Id);

        Assert.True(sut.SetActiveProfile(LockProfilePreset.WorkFocus).IsValid);
        Assert.Null(sut.FindMatchingLockedRule(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "msedge.exe"));
        LockedAppRule? focusSteam = sut.FindMatchingLockedRule(@"C:\Program Files (x86)\Steam\steam.exe", "steam.exe");
        Assert.NotNull(focusSteam);
        Assert.StartsWith("profile:focus:", focusSteam!.Id);

        var updated = sut.GetSettings() with { ProtectCommandShells = true };
        Assert.True(sut.UpdateSettings(updated).IsValid);
        Assert.NotNull(sut.FindMatchingLockedRule(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe"));
        Assert.NotNull(sut.FindMatchingLockedRule(@"C:\Windows\System32\cmd.exe", "cmd.exe"));
    }
}
