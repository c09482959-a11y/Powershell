// <copyright file="ProtectedAclInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.AccessControl;
using System.Security.Principal;

/// <summary>Provides conservative descriptor assessment without establishing trusted path identity.</summary>
public static class ProtectedAclInspection
{
    private static readonly HashSet<string> Trusted = new(StringComparer.Ordinal) { "S-1-5-18", "S-1-5-32-544" };

    // Conservative descriptor inspection only. Does not prove path identity or eliminate races.

    /// <summary>Assesses the supplied descriptor against the implemented inspection criteria.</summary>
    /// <param name="descriptor">The descriptor to assess.</param>
    /// <returns>The descriptor assessment.</returns>
    public static AclAssessment Evaluate(RawSecurityDescriptor descriptor)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        if (descriptor.Owner is null || !Trusted.Contains(descriptor.Owner.Value))
        {
            return new(Accepted: false, "Untrusted owner");
        }

        if (!descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclProtected))
        {
            return new(Accepted: false, "DACL inheritance enabled");
        }

        if (!descriptor.ControlFlags.HasFlag(ControlFlags.DiscretionaryAclPresent) || descriptor.DiscretionaryAcl is null)
        {
            return new(Accepted: false, "Missing DACL");
        }

        var granted = new HashSet<string>(StringComparer.Ordinal);
        foreach (GenericAce ace in descriptor.DiscretionaryAcl)
        {
            if (ace is not CommonAce common || common.IsCallback || common.AceQualifier != AceQualifier.AccessAllowed ||
               (common.AceFlags & (AceFlags.Inherited | AceFlags.InheritOnly)) != AceFlags.None)
            {
                return new(Accepted: false, "Unqualified ACE");
            }

            if (!Trusted.Contains(common.SecurityIdentifier.Value))
            {
                return new(Accepted: false, "Untrusted ACE principal");
            }

            if ((common.AccessMask & (int)FileSystemRights.FullControl) == (int)FileSystemRights.FullControl)
            {
                granted.Add(common.SecurityIdentifier.Value);
            }
        }

        if (!Trusted.All(granted.Contains))
        {
            return new(Accepted: false, "Required administrator/SYSTEM access missing");
        }

        return new(Accepted: true, "Descriptor matches strict administrator/SYSTEM policy; path trust not established");
    }

    /// <summary>Inspects the descriptor of an existing filesystem object.</summary>
    /// <param name="path">The object to inspect.</param>
    /// <param name="directory">Whether a directory is expected.</param>
    /// <returns>The descriptor assessment.</returns>
    public static AclAssessment InspectExisting(string path, bool directory)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var attrs = File.GetAttributes(full);
            if (attrs.HasFlag(FileAttributes.ReparsePoint) || attrs.HasFlag(FileAttributes.Directory) != directory)
            {
                return new(Accepted: false, "Unexpected filesystem object");
            }

            for (var parent = Directory.GetParent(full); parent is not null; parent = parent.Parent)
            {
                if (parent.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    return new(Accepted: false, "Reparse ancestor");
                }
            }

            FileSystemSecurity acl = directory ? new DirectoryInfo(full).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access) :
                new FileInfo(full).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            return Evaluate(new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException)
        {
            return new(Accepted: false, "Descriptor unavailable");
        }
    }
}
