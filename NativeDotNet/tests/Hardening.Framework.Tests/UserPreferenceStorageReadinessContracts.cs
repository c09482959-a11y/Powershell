// <copyright file="UserPreferenceStorageReadinessContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only aggregated storage readiness contracts, using synthetic preflight outcomes only.</summary>
public sealed class UserPreferenceStorageReadinessContracts
{
    private static readonly AclAssessment Approved = new(true, "Synthetic preflight accepted.");
    private static readonly AclAssessment Denied = new(false, "Synthetic preflight rejected.");

    /// <summary>Three positive ACL results cannot grant persistent settings Save.</summary>
    [Fact]
    public void AllPositiveChecksReportEvidenceButNeverAuthorizePersistence()
    {
        PreferenceStorageReadinessReport review = UserPreferenceStorageReadiness.Evaluate(
            Approved, Approved, Approved);
        Assert.True(review.AllArtifactsReviewed);
        Assert.False(review.PersistenceAuthorized);
        Assert.Contains("not atomic", review.Status, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Every one-artifact denial independently blocks aggregate readiness.</summary>
    /// <param name="directory">Synthetic directory result.</param>
    /// <param name="preferences">Synthetic preference result.</param>
    /// <param name="gate">Synthetic admission gate result.</param>
    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, false, false)]
    [InlineData(false, false, true)]
    public void ASingleOrMultiplePreflightFailureAlwaysDenies(
        bool directory, bool preferences, bool gate)
    {
        PreferenceStorageReadinessReport review = UserPreferenceStorageReadiness.Evaluate(
            directory ? Approved : Denied,
            preferences ? Approved : Denied,
            gate ? Approved : Denied);
        Assert.False(review.AllArtifactsReviewed);
        Assert.False(review.PersistenceAuthorized);
        Assert.Contains("disabled", review.Status, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Missing inspection evidence must not be mistaken for a trusted artifact.</summary>
    /// <param name="missing">Test input for the documented contract.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void MissingInspectionResultFailsClosed(int missing)
    {
        PreferenceStorageReadinessReport review = UserPreferenceStorageReadiness.Evaluate(
            missing == 0 ? null : Approved,
            missing == 1 ? null : Approved,
            missing == 2 ? null : Approved);
        Assert.False(review.AllArtifactsReviewed);
        Assert.False(review.PersistenceAuthorized);
    }

    /// <summary>Host-specific missing paths cannot cause a directory, lock or JSON file to be created.</summary>
    [Fact]
    public void NonexistentUnqualifiedLocationIsNotCreatedOrModified()
    {
        string missing = Path.Combine(
            AppContext.BaseDirectory, "not-current-user-localappdata-" + Guid.NewGuid().ToString("N"));
        PreferenceStorageReadinessReport review =
            UserPreferenceStorageReadiness.InspectExistingCurrentUser(missing);
        Assert.False(review.AllArtifactsReviewed);
        Assert.False(review.PersistenceAuthorized);
        Assert.False(Directory.Exists(missing));
        Assert.False(File.Exists(Path.Combine(missing, "application-preferences.json")));
        Assert.False(File.Exists(Path.Combine(missing, ".application-preferences.lock")));
    }

    /// <summary>No inputs, including a null directory, can authorize a policy or preference write.</summary>
    [Fact]
    public void MissingDirectoryCannotEverAuthorizeSave()
    {
        PreferenceStorageReadinessReport result =
            UserPreferenceStorageReadiness.InspectExistingCurrentUser(null);
        Assert.False(result.AllArtifactsReviewed);
        Assert.False(result.PersistenceAuthorized);
    }
}
