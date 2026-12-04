using WinLock.Core.Models;
using WinLock.Core.Security;

namespace WinLock.Core.Tests;

public sealed class SecretPolicyValidatorTests
{
    private readonly SecretPolicyValidator _validator = new();

    [Theory]
    [InlineData("4829")]
    [InlineData("739104")]
    [InlineData("90421857")]
    public void ValidatePin_AcceptsNonTrivialDigits(string pin)
    {
        var result = _validator.Validate(pin.AsSpan(), CredentialKind.Pin);
        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("")]
    [InlineData("123")]
    [InlineData("12345678901234567")]
    [InlineData("12a4")]
    [InlineData("0000")]
    [InlineData("111111")]
    [InlineData("1234")]
    [InlineData("9876")]
    [InlineData("234567")]
    public void ValidatePin_RejectsWeakOrMalformedPins(string pin)
    {
        var result = _validator.Validate(pin.AsSpan(), CredentialKind.Pin);
        Assert.False(result.IsValid);
    }

    [Theory]
    [InlineData("Str0ng!Pass")]
    [InlineData("MyPin123")]
    [InlineData("correct horse battery staple")]
    public void ValidatePassword_AcceptsStrongOrPassphrasePasswords(string password)
    {
        var result = _validator.Validate(password.AsSpan(), CredentialKind.Password);
        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Short1!")]
    [InlineData("abcdefgh")]
    [InlineData("12345678")]
    [InlineData("aaaaaaaaaaaaaa")]
    [InlineData(" Leading1")]
    [InlineData("Trailing1 ")]
    [InlineData("Bad\nPassword1")]
    public void ValidatePassword_RejectsWeakPasswords(string password)
    {
        var result = _validator.Validate(password.AsSpan(), CredentialKind.Password);
        Assert.False(result.IsValid);
    }
}
