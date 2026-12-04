using WinLock.Core.Models;

namespace WinLock.Core.Security;

public sealed record SecretValidationResult(bool IsValid, string? ErrorMessage = null);

/// <summary>
/// Enforces baseline PIN and password strength rules without rejecting valid passphrases.
/// </summary>
public sealed class SecretPolicyValidator
{
    public const int MinPinLength = 4;
    public const int MaxPinLength = 16;
    public const int MinPasswordLength = 8;
    public const int PassphraseOverrideLength = 14;
    public const int MaxPasswordLength = 128;

    public SecretValidationResult Validate(ReadOnlySpan<char> secret, CredentialKind kind)
    {
        if (secret.IsEmpty)
        {
            return new SecretValidationResult(false, $"{kind} cannot be empty.");
        }

        foreach (char c in secret)
        {
            if (char.IsControl(c))
            {
                return new SecretValidationResult(false, $"{kind} cannot contain control characters.");
            }
        }

        return kind == CredentialKind.Pin
            ? ValidatePin(secret)
            : ValidatePassword(secret);
    }

    private static SecretValidationResult ValidatePin(ReadOnlySpan<char> pin)
    {
        if (pin.Length < MinPinLength || pin.Length > MaxPinLength)
        {
            return new SecretValidationResult(
                false,
                $"PIN must be between {MinPinLength} and {MaxPinLength} digits.");
        }

        foreach (char c in pin)
        {
            if (c is < '0' or > '9')
            {
                return new SecretValidationResult(false, "PIN must contain digits (0-9) only.");
            }
        }

        if (AllSameDigit(pin))
        {
            return new SecretValidationResult(false, "PIN cannot consist of a single repeated digit.");
        }

        if (IsSequentialRun(pin))
        {
            return new SecretValidationResult(false, "PIN cannot be a simple ascending or descending sequence.");
        }

        return new SecretValidationResult(true);
    }

    private static SecretValidationResult ValidatePassword(ReadOnlySpan<char> password)
    {
        if (password.Length < MinPasswordLength || password.Length > MaxPasswordLength)
        {
            return new SecretValidationResult(
                false,
                $"Password must be between {MinPasswordLength} and {MaxPasswordLength} characters.");
        }

        if (char.IsWhiteSpace(password[0]) || char.IsWhiteSpace(password[^1]))
        {
            return new SecretValidationResult(false, "Password cannot start or end with whitespace.");
        }

        if (password.Length >= PassphraseOverrideLength)
        {
            if (AllSameChar(password))
            {
                return new SecretValidationResult(false, "Password cannot consist of a single repeated character.");
            }

            return new SecretValidationResult(true);
        }

        bool hasLower = false;
        bool hasUpper = false;
        bool hasDigit = false;
        bool hasSymbol = false;

        foreach (char c in password)
        {
            if (char.IsLower(c)) hasLower = true;
            else if (char.IsUpper(c)) hasUpper = true;
            else if (char.IsDigit(c)) hasDigit = true;
            else hasSymbol = true;
        }

        int classCount = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
        if (classCount < 2)
        {
            return new SecretValidationResult(
                false,
                $"Passwords under {PassphraseOverrideLength} characters must combine at least 2 character classes (uppercase, lowercase, digits, or symbols).");
        }

        return new SecretValidationResult(true);
    }

    private static bool AllSameDigit(ReadOnlySpan<char> pin)
    {
        char first = pin[0];
        for (int i = 1; i < pin.Length; i++)
        {
            if (pin[i] != first)
            {
                return false;
            }
        }

        return true;
    }

    private static bool AllSameChar(ReadOnlySpan<char> value)
    {
        char first = value[0];
        for (int i = 1; i < value.Length; i++)
        {
            if (value[i] != first)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsSequentialRun(ReadOnlySpan<char> pin)
    {
        bool ascending = true;
        bool descending = true;

        for (int i = 1; i < pin.Length; i++)
        {
            int diff = pin[i] - pin[i - 1];
            if (diff != 1) ascending = false;
            if (diff != -1) descending = false;
        }

        return ascending || descending;
    }
}
