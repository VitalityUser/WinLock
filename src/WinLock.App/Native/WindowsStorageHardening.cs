using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace WinLock.App.Native;

/// <summary>
/// Hardens WinLock's local data directory with current-user-only NTFS ACLs (best-effort).
/// </summary>
public static class WindowsStorageHardening
{
    public static string EnsureProtectedDataDirectory()
    {
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(appData))
        {
            appData = AppContext.BaseDirectory;
        }

        string dataDir = Path.Combine(appData, "WinLock");
        Directory.CreateDirectory(dataDir);

        try
        {
            SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser is not null)
            {
                var dirInfo = new DirectoryInfo(dataDir);
                DirectorySecurity security = dirInfo.GetAccessControl();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                var existingRules = security.GetAccessRules(
                    includeExplicit: true,
                    includeInherited: false,
                    typeof(SecurityIdentifier));
                foreach (FileSystemAccessRule rule in existingRules)
                {
                    security.RemoveAccessRule(rule);
                }

                security.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                dirInfo.SetAccessControl(security);
            }
        }
        catch
        {
            // Best-effort hardening; DPAPI UserScope encryption remains primary confidentiality boundary.
        }

        return dataDir;
    }
}
