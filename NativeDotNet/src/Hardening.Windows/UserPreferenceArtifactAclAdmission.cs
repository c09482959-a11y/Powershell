// <copyright file="UserPreferenceArtifactAclAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;

/// <summary>Read-only, fail-closed ACL preflight for the two exact application-preference artifacts.</summary>
/// <remarks>
/// Descriptor acceptance alone is NOT authority for profile settings persistence. A caller must
/// separately prove authenticated folder identity, opened-handle object identity, hardlink/reparse
/// and race safety, and controlled migration before enabling Save.
/// </remarks>
public static class UserPreferenceArtifactAclAdmission
{
    private const string Preferences = "application-preferences.json";
    private const string Gate = ".application-preferences.lock";

    /// <summary>Validates an exact settings-file or lock-file artifact name, not an arbitrary path.</summary>
    /// <param name="artifactName">Untrusted artifactName input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static bool IsExpectedArtifactName(string? artifactName) =>
        string.Equals(artifactName, Preferences, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(artifactName, Gate, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Qualifies a supplied synthetic descriptor without accessing the host filesystem.
    /// Files must have precisely three trusted explicit full-control ACEs with no inheritance flags.
    /// </summary>
    /// <param name="descriptor">Untrusted descriptor input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedUser">Untrusted expectedUser input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="artifactName">Untrusted artifactName input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment Evaluate(
        RawSecurityDescriptor descriptor,
        SecurityIdentifier expectedUser,
        string? artifactName)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        ArgumentNullException.ThrowIfNull(expectedUser);

        if (!IsExpectedArtifactName(artifactName))
        {
            return new(false, "Only the exact preferences JSON file and lock file are recognized.");
        }

        AclAssessment directoryEquivalent = UserPreferenceDirectoryAclAdmission.Evaluate(
            descriptor, expectedUser);
        if (!directoryEquivalent.Accepted)
        {
            return directoryEquivalent;
        }

        if (descriptor.DiscretionaryAcl is null)
        {
            return new(false, "Explicit protected file DACL is required.");
        }

        foreach (GenericAce ace in descriptor.DiscretionaryAcl)
        {
            // Files never inherit access to their children. Reject even explicit OI/CI/NP metadata.
            if ((ace.AceFlags & (AceFlags.ObjectInherit | AceFlags.ContainerInherit |
                AceFlags.NoPropagateInherit)) != AceFlags.None)
            {
                return new(false, "File ACE must not carry inheritance permissions.");
            }
        }

        return new(true, "Read-only file descriptor check passed; handle identity and profile custody remain unproven.");
    }

    /// <summary>
    /// Reads an existing private file's Windows metadata only, after the current-user directory
    /// preflight. Does not create any files, lock files, directories, ACLs or policy state.
    /// </summary>
    /// <param name="candidateDirectory">Untrusted candidateDirectory input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="artifactName">Untrusted artifactName input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment InspectExistingCurrentUserFile(
        string? candidateDirectory, string? artifactName)
    {
        if (!IsExpectedArtifactName(artifactName))
        {
            return new(false, "Unexpected preferences artifact filename.");
        }

        AclAssessment folder = UserPreferenceKnownFolderAdmission.InspectCurrentUser(candidateDirectory);
        if (!folder.Accepted)
        {
            return folder;
        }

        try
        {
            // The guarded name is one file segment, and candidateDirectory passed known-folder review.
            string path = Path.Combine(candidateDirectory!, artifactName!);
            var existing = new FileInfo(path);
            if (!existing.Exists)
            {
                return new(false, "Required preference or lock file is not present.");
            }

            if ((existing.Attributes & FileAttributes.ReparsePoint) != default(FileAttributes))
            {
                return new(false, "Reparse-point preference or lock file is rejected.");
            }

            using WindowsIdentity current = WindowsIdentity.GetCurrent();
            SecurityIdentifier? sid = current.User;
            if (!current.IsAuthenticated || sid is null || !sid.IsAccountSid())
            {
                return new(false, "Authenticated current-user token is required.");
            }

            // One native held handle now owns BOTH filesystem-identity and ACL inspection.
            // No separate pathname-based GetAccessControl call may race another file object.
            // This is a read-only admission check, NOT a persistent settings writer.
            return ReadOnlyHandleBoundAclAdmission.InspectExistingFile(path, sid, artifactName);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            SecurityException or ArgumentException or NotSupportedException or
            InvalidOperationException)
        {
            return new(false, "Existing preference artifact cannot be safely inspected.");
        }
    }
}
