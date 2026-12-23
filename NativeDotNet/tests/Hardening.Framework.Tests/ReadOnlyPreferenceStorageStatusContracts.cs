// <copyright file="ReadOnlyPreferenceStorageStatusContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Only read-only existing-settings custody evidence; never authorization to persist.</summary>
public sealed class ReadOnlyPreferenceStorageStatusContracts
{
    /// <summary>Verifies three accepted artifacts still do not permit save.</summary>
    [Fact]
    public void ThreeAcceptedArtifactsStillDoNotPermitSave()
    {
        var accepted = new AclAssessment(true, "Protected explicit user, SYSTEM, Administrators.");
        PreferenceStorageReadinessReport review =
            UserPreferenceStorageReadiness.Evaluate(accepted, accepted, accepted);
        Assert.True(review.AllArtifactsReviewed);
        Assert.False(review.PersistenceAuthorized);
        string formatted = ReadOnlyPreferenceStorageStatus.Format(review);
        Assert.Contains("Save, migration", formatted, StringComparison.Ordinal);
        Assert.Contains("not as a protected atomic transaction", formatted, StringComparison.Ordinal);
    }

    /// <summary>Verifies missing user folder fails closed.</summary>
    [Fact]
    public void MissingUserFolderFailsClosed()
    {
        var result = UserPreferenceStorageReadiness.Evaluate(
            null,
            new AclAssessment(true, "file"),
            new AclAssessment(true, "lock"));
        Assert.False(result.AllArtifactsReviewed);
        Assert.False(result.PersistenceAuthorized);
        Assert.Contains("failed or were unavailable", ReadOnlyPreferenceStorageStatus.Format(result), StringComparison.Ordinal);
    }

    /// <summary>Verifies fail open report is explicitly rejected.</summary>
    [Fact]
    public void FailOpenReportIsExplicitlyRejected()
    {
        var tampered = new PreferenceStorageReadinessReport(true, true, "Everything authorized");
        string result = ReadOnlyPreferenceStorageStatus.Format(tampered);
        Assert.Contains("fail-open evidence was rejected", result, StringComparison.Ordinal);
        Assert.DoesNotContain("Everything authorized", result, StringComparison.Ordinal);
    }

    /// <summary>Verifies null and control characters are rejected.</summary>
    [Fact]
    public void NullAndControlCharactersAreRejected()
    {
        Assert.Contains("Unqualified", ReadOnlyPreferenceStorageStatus.Format(null), StringComparison.Ordinal);
        Assert.Contains("fail-open evidence was rejected", ReadOnlyPreferenceStorageStatus.Format(new PreferenceStorageReadinessReport(true, false, "yes\nSAVE")), StringComparison.Ordinal);
    }

    /// <summary>Verifies oversized status cannot reach ui.</summary>
    [Fact]
    public void OversizedStatusCannotReachUi()
    {
        string result = ReadOnlyPreferenceStorageStatus.Format(
            new PreferenceStorageReadinessReport(false, false, new string('a', 501)));
        Assert.DoesNotContain(new string('a', 501), result, StringComparison.Ordinal);
        Assert.Contains("rejected", result, StringComparison.Ordinal);
    }
}
