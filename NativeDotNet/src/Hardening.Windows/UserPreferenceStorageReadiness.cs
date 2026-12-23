// <copyright file="UserPreferenceStorageReadiness.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Combines independent settings-folder and file-handle ACL inspections without authorizing any write.</summary>
/// <remarks>
/// This is not a trusted transaction spanning directory and both files. Handle identity, parent traversal,
/// replacement races, authenticated migration, interruptions and rollback still require independent tests.
/// No directory, file, lock or security policy may be created or modified by this component.
/// </remarks>
public static class UserPreferenceStorageReadiness
{
    /// <summary>Combines three independent read-only preflight results; null and any failure reject.</summary>
    /// <param name="directory">Exact existing current-user LocalAppData application directory preflight.</param>
    /// <param name="preferencesFile">Exact existing application-preferences.json handle-bound ACL preflight.</param>
    /// <param name="lockFile">Exact existing .application-preferences.lock handle-bound ACL preflight.</param>
    /// <returns>Non-authorizing evidence: no result permits disk Save or Windows policy operations.</returns>
    public static PreferenceStorageReadinessReport Evaluate(
        AclAssessment? directory, AclAssessment? preferencesFile, AclAssessment? lockFile)
    {
        if (directory is not { Accepted: true })
        {
            return new(false, false, "Current-user application directory is missing or unqualified; storage Save remains disabled.");
        }

        if (preferencesFile is not { Accepted: true })
        {
            return new(false, false, "Existing preference JSON file is missing or unqualified; storage Save remains disabled.");
        }

        if (lockFile is not { Accepted: true })
        {
            return new(false, false, "Existing preference lock file is missing or unqualified; storage Save remains disabled.");
        }

        return new(true, false, "All three read-only checks passed independently; they are not atomic custody or permission to persist settings.");
    }

    /// <summary>Reads three exact existing objects without creating or writing anything, failing closed on missing artifacts.</summary>
    /// <param name="candidateDirectory">Untrusted directory candidate; must be the exact authenticated current user's known-folder child.</param>
    /// <returns>Evidence only, with persistence always disabled even when all three checks pass.</returns>
    public static PreferenceStorageReadinessReport InspectExistingCurrentUser(string? candidateDirectory)
    {
        AclAssessment directory = UserPreferenceKnownFolderAdmission.InspectCurrentUser(candidateDirectory);
        if (!directory.Accepted)
        {
            return Evaluate(directory, null, null);
        }

        AclAssessment preferences = UserPreferenceArtifactAclAdmission.InspectExistingCurrentUserFile(
            candidateDirectory, "application-preferences.json");
        if (!preferences.Accepted)
        {
            return Evaluate(directory, preferences, null);
        }

        AclAssessment gate = UserPreferenceArtifactAclAdmission.InspectExistingCurrentUserFile(
            candidateDirectory, ".application-preferences.lock");
        return Evaluate(directory, preferences, gate);
    }
}
