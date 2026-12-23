// <copyright file="ReadOnlyPreferenceStorageStatus.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Bounded, non-authorizing current-user settings custody status, with no write operations.</summary>
public static class ReadOnlyPreferenceStorageStatus
{
    /// <summary>Reports a three-artifact ACL preflight without asserting transaction custody or permission to save.</summary>
    /// <param name="report">Untrusted result of three separate settings-object admissions.</param>
    /// <returns>Explicitly non-authorizing bounded preflight summary.</returns>
    public static string Format(PreferenceStorageReadinessReport? report)
    {
        const string notice = "Read-only current-user settings custody preflight. " +
            "Persistent Save, migration and Windows policy Apply/Reset remain disabled. ";
        if (report is null || report.PersistenceAuthorized ||
            string.IsNullOrWhiteSpace(report.Status) || report.Status.Length > 500 ||
            report.Status.Any(c => char.IsControl(c)))
        {
            return notice + "Unqualified or fail-open evidence was rejected. " +
                "No persistent preference storage authority.";
        }

        return notice + (report.AllArtifactsReviewed
            ? "Three existing artifacts reviewed individually, not as a protected atomic transaction. "
            : "One or more required existing artifacts failed or were unavailable. ") +
            report.Status;
    }

    /// <summary>Preflight of exact existing LocalAppData child and two files; never creates anything.</summary>
    /// <returns>Read-only result, never approval to persist settings or change Windows policy.</returns>
    public static PreferenceStorageReadinessReport InspectCurrentUser()
    {
        string local = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);
        if (string.IsNullOrWhiteSpace(local))
        {
            return new(false, false, "Authenticated current-user LocalAppData is unavailable.");
        }

        return UserPreferenceStorageReadiness.InspectExistingCurrentUser(
            Path.Combine(local, "WindowsSecurityHardening"));
    }
}
