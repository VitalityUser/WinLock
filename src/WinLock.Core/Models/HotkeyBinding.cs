using System.Text;

namespace WinLock.Core.Models;

/// <summary>
/// Win32 RegisterHotKey modifier flags.
/// </summary>
[Flags]
public enum HotkeyModifiers
{
    None = 0,
    Alt = 1,
    Control = 2,
    Shift = 4,
    Win = 8
}

/// <summary>
/// Represents a global keyboard shortcut binding compatible with Win32 RegisterHotKey.
/// </summary>
public sealed record HotkeyBinding
{
    public HotkeyModifiers Modifiers { get; init; } = HotkeyModifiers.Control | HotkeyModifiers.Alt;
    public uint VirtualKey { get; init; } = 0x4C; // 'L'
    public string KeyName { get; init; } = "L";

    public static HotkeyBinding DefaultLock => new()
    {
        Modifiers = HotkeyModifiers.Control | HotkeyModifiers.Alt,
        VirtualKey = 0x4C,
        KeyName = "L"
    };

    public static HotkeyBinding DefaultNativeLock => new()
    {
        Modifiers = HotkeyModifiers.Control | HotkeyModifiers.Alt | HotkeyModifiers.Shift,
        VirtualKey = 0x4C,
        KeyName = "L"
    };

    public static HotkeyBinding DefaultBossKey => new()
    {
        Modifiers = HotkeyModifiers.Control | HotkeyModifiers.Alt,
        VirtualKey = 0x48, // 'H'
        KeyName = "H"
    };

    /// <summary>
    /// Ensures at least one modifier key and a valid non-zero virtual key code are configured.
    /// Avoids bare printable keys or Windows-reserved Ctrl+Alt+Del.
    /// </summary>
    public bool IsValid()
    {
        if (Modifiers == HotkeyModifiers.None)
        {
            return false;
        }

        if (VirtualKey is 0 or > 0xFE)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(KeyName))
        {
            return false;
        }

        // Reject VK_DELETE (0x2E) with Ctrl+Alt as that collides with Windows Secure Attention Sequence.
        if (VirtualKey == 0x2E &&
            Modifiers.HasFlag(HotkeyModifiers.Control) &&
            Modifiers.HasFlag(HotkeyModifiers.Alt))
        {
            return false;
        }

        return true;
    }

    public string ToDisplayString()
    {
        var sb = new StringBuilder();
        if (Modifiers.HasFlag(HotkeyModifiers.Control)) sb.Append("Ctrl+");
        if (Modifiers.HasFlag(HotkeyModifiers.Alt)) sb.Append("Alt+");
        if (Modifiers.HasFlag(HotkeyModifiers.Shift)) sb.Append("Shift+");
        if (Modifiers.HasFlag(HotkeyModifiers.Win)) sb.Append("Win+");
        sb.Append(string.IsNullOrWhiteSpace(KeyName) ? $"0x{VirtualKey:X2}" : KeyName.Trim());
        return sb.ToString();
    }
}
