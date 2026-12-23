// <copyright file="UserPreferenceKnownFolderAdmission.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security;
using System.Security.Principal;

/// <summary>Read-only known-folder and authenticated-current-user preflight for future app preferences.</summary>
/// <remarks>
/// This is NOT authorization to persist user settings: path/handle identity, root trust, hardlinks,
/// races, file/lock ACLs and migration must be independently proven before any Save is enabled.
/// </remarks>
public static class UserPreferenceKnownFolderAdmission
{
    private const string AppFolderName = "WindowsSecurityHardening";

    /// <summary>Pure lexical boundary check: only one exact, canonical child under LocalAppData is considered.</summary>
    /// <param name="knownLocalAppData">Untrusted knownLocalAppData input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="candidate">Untrusted candidate input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment EvaluateCanonicalChild(string? knownLocalAppData, string? candidate)
    {
        if (string.IsNullOrWhiteSpace(knownLocalAppData) ||
            string.IsNullOrWhiteSpace(candidate) ||
            !Path.IsPathFullyQualified(knownLocalAppData) ||
            !Path.IsPathFullyQualified(candidate))
        {
            return new(false, "A fully qualified LocalAppData base and preferences directory are required.");
        }

        try
        {
            // Reject device namespaces and UNC roots before Win32 path normalization.
            if (knownLocalAppData.StartsWith(@"\\", StringComparison.Ordinal) ||
                candidate.StartsWith(@"\\", StringComparison.Ordinal))
            {
                return new(false, "Network and device namespace paths are not admitted.");
            }

            string basePath = Path.TrimEndingDirectorySeparator(knownLocalAppData);
            string requested = Path.TrimEndingDirectorySeparator(candidate);
            string canonicalBase = Path.TrimEndingDirectorySeparator(Path.GetFullPath(basePath));
            string canonicalRequest = Path.TrimEndingDirectorySeparator(Path.GetFullPath(requested));
            if (!string.Equals(basePath, canonicalBase, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(requested, canonicalRequest, StringComparison.OrdinalIgnoreCase))
            {
                return new(false, "Path aliases, relative segments and normalization are rejected.");
            }

            if (!string.Equals(Path.GetFileName(canonicalBase), "Local", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetFileName(Path.GetDirectoryName(canonicalBase)), "AppData", StringComparison.OrdinalIgnoreCase))
            {
                return new(false, "Expected LocalAppData folder structure is missing.");
            }

            string expected = Path.Combine(canonicalBase, AppFolderName);
            if (!string.Equals(canonicalRequest, expected, StringComparison.OrdinalIgnoreCase))
            {
                return new(false, "Settings directory is not the single approved LocalAppData application child.");
            }

            return new(true, "Lexical known-folder boundary passes; no storage or filesystem identity authority granted.");
        }
        catch (Exception error) when (error is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new(false, "Malformed or unqualified known-folder path.");
        }
    }

    /// <summary>
    /// Reads the current Windows token and shell LocalAppData known folder, then inspects the
    /// existing directory ACL only. Never creates folders, opens a writer or mutates Windows policy.
    /// </summary>
    /// <param name="candidate">Untrusted candidate input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static AclAssessment InspectCurrentUser(string? candidate)
    {
        try
        {
            using WindowsIdentity current = WindowsIdentity.GetCurrent();
            SecurityIdentifier? sid = current.User;
            if (!current.IsAuthenticated || sid is null || !sid.IsAccountSid())
            {
                return new(false, "Authenticated Windows account token is mandatory.");
            }

            string knownFolder = Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData,
                Environment.SpecialFolderOption.DoNotVerify);
            AclAssessment lexical = EvaluateCanonicalChild(knownFolder, candidate);
            if (!lexical.Accepted)
            {
                return lexical;
            }

            // Only the Windows account token furnishes the expected SID for this read-only review.
            return ReadOnlyHandleBoundDirectoryAclAdmission.InspectExistingDirectory(candidate, sid);
        }
        catch (Exception error) when (error is SecurityException or UnauthorizedAccessException or
            IOException or InvalidOperationException or ArgumentException)
        {
            return new(false, "Current user identity or known folder could not be independently reviewed.");
        }
    }
}
