// <copyright file="UserPreferenceDirectoryAclAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;

/// <summary>Conservative Windows-only descriptor preflight for a user-owned app-preference directory.</summary>
/// <remarks>
/// This read-only review neither selects a storage path nor authorizes persistence.
/// Passing a descriptor does not establish handle/path identity or defeat TOCTOU attacks.
/// </remarks>
public static class UserPreferenceDirectoryAclAdmission
{
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdministratorsSid = new(
        WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>Checks a supplied descriptor without filesystem access or security changes.</summary>
    /// <param name="descriptor">Untrusted descriptor input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedUser">Untrusted expectedUser input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment Evaluate(RawSecurityDescriptor descriptor, SecurityIdentifier expectedUser)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        ArgumentNullException.ThrowIfNull(expectedUser);

        // The caller must additionally prove the SID came from an authenticated user token.
        // An account-shaped SID alone is not authorization to use any filesystem path.
        if (!expectedUser.IsAccountSid())
        {
            return new(false, "Expected user SID is not an account-shaped identity.");
        }

        if (expectedUser.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            expectedUser.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            expectedUser.IsWellKnown(WellKnownSidType.WorldSid) ||
            expectedUser.IsWellKnown(WellKnownSidType.AuthenticatedUserSid))
        {
            return new(false, "Expected user principal is not a distinct user identity.");
        }

        if (descriptor.Owner is null || !descriptor.Owner.Equals(expectedUser))
        {
            return new(false, "Directory owner is not the expected user.");
        }

        if (!descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent) ||
            !descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected) ||
            descriptor.DiscretionaryAcl is null)
        {
            return new(false, "Protected, explicit DACL is mandatory.");
        }

        return InspectExplicitAces(descriptor.DiscretionaryAcl, expectedUser);
    }

    /// <summary>Reads an existing directory descriptor only; never creates or changes any ACL.</summary>
    /// <param name="candidate">Untrusted candidate input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedUser">Untrusted expectedUser input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment InspectExistingDirectory(string? candidate, SecurityIdentifier expectedUser)
    {
        ArgumentNullException.ThrowIfNull(expectedUser);
        if (string.IsNullOrWhiteSpace(candidate) || !Path.IsPathFullyQualified(candidate))
        {
            return new(false, "Absolute existing directory required.");
        }

        try
        {
            string full = Path.GetFullPath(candidate);
            if (string.Equals(full.TrimEnd(Path.DirectorySeparatorChar), Path.GetPathRoot(full)?.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
            {
                return new(false, "Volume root is not an application storage directory.");
            }

            var directory = new DirectoryInfo(full);
            if (!directory.Exists)
            {
                return new(false, "No existing directory.");
            }

            for (DirectoryInfo? current = directory; current is not null; current = current.Parent)
            {
                if ((current.Attributes & FileAttributes.ReparsePoint) != default(FileAttributes))
                {
                    return new(false, "Reparse point in settings path.");
                }
            }

            DirectorySecurity security = directory.GetAccessControl(
                AccessControlSections.Owner | AccessControlSections.Access);
            return Evaluate(new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0), expectedUser);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            SecurityException or ArgumentException or NotSupportedException)
        {
            return new(false, "Unreadable or unqualified preferences directory.");
        }
    }

    /// <summary>Rejects unsupported or insufficient ACEs after the original owner and protected-DACL preflight.</summary>
    private static AclAssessment InspectExplicitAces(
        RawAcl? discretionaryAcl,
        SecurityIdentifier expectedUser)
    {
        if (discretionaryAcl is null)
        {
            return new(false, "Protected, explicit DACL is mandatory.");
        }

        var required = new HashSet<string>(StringComparer.Ordinal)
        {
            expectedUser.Value,
            SystemSid.Value,
            AdministratorsSid.Value,
        };
        var granted = new HashSet<string>(StringComparer.Ordinal);
        const int fullControl = (int)FileSystemRights.FullControl;

        foreach (GenericAce ace in discretionaryAcl)
        {
            if (ace is not CommonAce entry || entry.IsCallback ||
                entry.AceQualifier != AceQualifier.AccessAllowed ||
                (entry.AceFlags & (AceFlags.Inherited | AceFlags.InheritOnly |
                    AceFlags.SuccessfulAccess | AceFlags.FailedAccess)) != AceFlags.None)
            {
                return new(false, "Inherited, conditional, deny, audit or unqualified ACE.");
            }

            if (!required.Contains(entry.SecurityIdentifier.Value))
            {
                return new(false, "Unexpected principal has directory access.");
            }

            if ((entry.AccessMask & ~fullControl) != 0 ||
                (entry.AccessMask & fullControl) != fullControl)
            {
                return new(false, "Only explicit full control by the three trusted identities is accepted.");
            }

            granted.Add(entry.SecurityIdentifier.Value);
        }

        if (!required.SetEquals(granted))
        {
            return new(false, "User, SYSTEM and Administrators full-control entries are mandatory.");
        }

        return new(true, "Descriptor passes read-only inspection; path identity and user-profile custody are not proved.");
    }
}
