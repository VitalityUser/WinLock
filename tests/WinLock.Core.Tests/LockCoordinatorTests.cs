using WinLock.Core.Models;
using WinLock.Core.Security;
using WinLock.Core.Services;

namespace WinLock.Core.Tests;

public sealed class LockCoordinatorTests
{
    private sealed class CountingPasswordHasher : IPasswordHasher
    {
        private readonly IPasswordHasher _inner;
        public int VerifyCalls { get; private set; }

        public CountingPasswordHasher(IPasswordHasher inner) => _inner = inner;

        public string AlgorithmId => _inner.AlgorithmId;

        public CredentialRecord Hash(ReadOnlySpan<char> secret, CredentialKind kind, DateTimeOffset nowUtc)
            => _inner.Hash(secret, kind, nowUtc);

        public bool Verify(ReadOnlySpan<char> secret, CredentialRecord record)
        {
            VerifyCalls++;
            return _inner.Verify(secret, record);
        }
    }

    private static (LockCoordinator Coordinator, FakeClock Clock, FakeSystemLockProvider SystemLock, CountingPasswordHasher HasherSpy) CreateSut(
        string dirPath,
        WindowsHelloAvailability helloAvailability = WindowsHelloAvailability.NotConfigured)
    {
        var clock = new FakeClock();
        var protector = new TestDataProtector();
        var settingsStore = new SettingsStore(dirPath);
        var credStore = new CredentialStore(dirPath, protector);
        var hasherSpy = new CountingPasswordHasher(new Argon2idPasswordHasher(memoryKiB: 1024, iterations: 2, parallelism: 1));
        var validator = new SecretPolicyValidator();
        var lockout = new LockoutManager(dirPath, protector, clock);
        var audit = new AuditLogger(dirPath, clock);
        var systemLock = new FakeSystemLockProvider { HelloAvailability = helloAvailability };

        var coordinator = new LockCoordinator(
            settingsStore,
            credStore,
            hasherSpy,
            validator,
            lockout,
            audit,
            systemLock,
            clock);

        return (coordinator, clock, systemLock, hasherSpy);
    }

    [Fact]
    public async Task DetermineLockAction_DispatchesByModeAndFailsClosedWithoutAuth()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _, sysLock, _) = CreateSut(dir.Path, WindowsHelloAvailability.NotConfigured);

        // NativeWindows triggers LockWorkStation immediately
        var nativeRes = await sut.DetermineLockActionAsync(LockMode.NativeWindows);
        Assert.True(nativeRes.NativeLockTriggered);
        Assert.False(nativeRes.ShowCustomOverlay);
        Assert.Equal(1, sysLock.LockNativeCallCount);

        // Hybrid fails closed when neither custom credential nor Windows Hello exists
        var hybridNoAuth = await sut.DetermineLockActionAsync(LockMode.Hybrid);
        Assert.False(hybridNoAuth.ShowCustomOverlay);
        Assert.NotNull(hybridNoAuth.ErrorMessage);

        // CustomOverlay fails closed without custom credential
        var customNoAuth = await sut.DetermineLockActionAsync(LockMode.CustomOverlay);
        Assert.False(customNoAuth.ShowCustomOverlay);
        Assert.NotNull(customNoAuth.ErrorMessage);

        // Configure PIN -> CustomOverlay and Hybrid now allow overlay
        Assert.True(sut.SetCredential("4829".AsSpan(), CredentialKind.Pin).Succeeded);
        Assert.True((await sut.DetermineLockActionAsync(LockMode.CustomOverlay)).ShowCustomOverlay);
        Assert.True((await sut.DetermineLockActionAsync(LockMode.Hybrid)).ShowCustomOverlay);
    }

    [Fact]
    public async Task DetermineLockAction_HybridAllowsOverlayWithWindowsHelloAlone()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _, _, _) = CreateSut(dir.Path, WindowsHelloAvailability.Available);

        var res = await sut.DetermineLockActionAsync(LockMode.Hybrid);
        Assert.True(res.ShowCustomOverlay);
        Assert.False(res.NativeLockTriggered);
    }

    [Fact]
    public void SetAndRemoveCredential_RequireExistingVerification()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _, _, _) = CreateSut(dir.Path);

        Assert.True(sut.SetCredential("5927".AsSpan(), CredentialKind.Pin).Succeeded);

        // Cannot overwrite without current secret or Windows Hello
        var noAuth = sut.SetCredential("8492".AsSpan(), CredentialKind.Pin);
        Assert.False(noAuth.Succeeded);

        var wrongAuth = sut.SetCredential("8492".AsSpan(), CredentialKind.Pin, "0000".AsSpan());
        Assert.False(wrongAuth.Succeeded);

        // Valid current secret succeeds
        var validUpdate = sut.SetCredential("8492".AsSpan(), CredentialKind.Pin, "5927".AsSpan());
        Assert.True(validUpdate.Succeeded);
        Assert.True(sut.VerifyCustomSecret("8492".AsSpan()).Succeeded);

        // Removal requires auth; Windows Hello authorization succeeds
        Assert.False(sut.RemoveCredential("1111".AsSpan()).Succeeded);
        Assert.True(sut.RemoveCredential(currentUserVerifiedByWindowsHello: true).Succeeded);
        Assert.False(sut.HasValidCustomCredential());
    }

    [Fact]
    public void VerifyCustomSecret_BlocksKdfDuringLockoutAndAutoEscalatesAtThreshold()
    {
        using var dir = new TempDirectoryScope();
        var (sut, clock, sysLock, spy) = CreateSut(dir.Path);

        Assert.True(sut.SetCredential("6183".AsSpan(), CredentialKind.Pin).Succeeded);

        AppSettings customSettings = AppSettings.CreateDefault() with
        {
            MaxFailedAttemptsBeforeLockout = 2,
            AutoEscalateToWindowsLockAttempts = 4,
            BaseLockoutSeconds = 15,
            MaxLockoutSeconds = 120
        };
        Assert.True(sut.UpdateSettings(customSettings).IsValid);

        // Failure 1 -> allowed, calls KDF
        var f1 = sut.VerifyCustomSecret("9999".AsSpan());
        Assert.False(f1.Succeeded);
        Assert.False(f1.IsLockedOut);
        Assert.Equal(1, spy.VerifyCalls);

        // Failure 2 -> triggers 15s lockout
        var f2 = sut.VerifyCustomSecret("9999".AsSpan());
        Assert.False(f2.Succeeded);
        Assert.True(f2.IsLockedOut);
        Assert.Equal(2, spy.VerifyCalls);

        // Attempt during cooldown must NOT execute Argon2id KDF even with the right PIN
        var blocked = sut.VerifyCustomSecret("6183".AsSpan());
        Assert.False(blocked.Succeeded);
        Assert.True(blocked.IsLockedOut);
        Assert.Equal(2, spy.VerifyCalls);

        // Advance past cooldown -> fail 3 (lockout 30s) -> advance -> fail 4 (escalates to native lock!)
        clock.Advance(TimeSpan.FromSeconds(16));
        var f3 = sut.VerifyCustomSecret("9999".AsSpan());
        Assert.True(f3.IsLockedOut);
        Assert.False(f3.EscalatedToNativeLock);

        clock.Advance(TimeSpan.FromSeconds(31));
        var f4 = sut.VerifyCustomSecret("9999".AsSpan());
        Assert.True(f4.EscalatedToNativeLock);
        Assert.Equal(1, sysLock.LockNativeCallCount);

        // Audit chain remains valid throughout
        AuditVerificationResult chain = sut.VerifyAuditChain();
        Assert.True(chain.IsValid);
        Assert.True(chain.TotalEntries >= 6);
    }

    [Fact]
    public void UpdateSettings_RejectsReservedOrDuplicateHotkeysAndOutOfRangeBounds()
    {
        using var dir = new TempDirectoryScope();
        var (sut, _, _, _) = CreateSut(dir.Path);

        AppSettings invalidCad = AppSettings.CreateDefault() with
        {
            LockHotkey = new HotkeyBinding
            {
                Modifiers = HotkeyModifiers.Control | HotkeyModifiers.Alt,
                VirtualKey = 0x2E, // VK_DELETE
                KeyName = "Delete"
            }
        };
        Assert.False(sut.UpdateSettings(invalidCad).IsValid);

        AppSettings duplicateHotkeys = AppSettings.CreateDefault() with
        {
            NativeLockHotkey = HotkeyBinding.DefaultLock
        };
        Assert.False(sut.UpdateSettings(duplicateHotkeys).IsValid);

        AppSettings badBounds = AppSettings.CreateDefault() with
        {
            MaxFailedAttemptsBeforeLockout = 10,
            AutoEscalateToWindowsLockAttempts = 5 // cannot be less than lockout threshold
        };
        Assert.False(sut.UpdateSettings(badBounds).IsValid);
    }
}
