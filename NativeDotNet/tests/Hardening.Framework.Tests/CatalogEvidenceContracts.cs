// <copyright file="CatalogEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Proves the Baselines and Compliance pages never conflate admission with actual host compliance.</summary>
public sealed class CatalogEvidenceContracts
{
    /// <summary>Both pages report the real current catalog denominator, not an invented compliance rate.</summary>
    [Fact]
    public void ComplianceUsesExactOriginalCatalogAndExplicitUnknownHostState()
    {
        var catalog = Catalog.LoadEmbedded();
        var report = ReadOnlyCatalogEvidence.ReadCompliance(catalog);
        Assert.Equal(4, report.Count);
        Assert.Equal(
            "Compliance & Reports: canonical catalog references=342; individually admitted for selection=0; pending or prohibited=342.",
            report[0]);
        Assert.Contains("Effective host compliance: Unknown", report[1], StringComparison.Ordinal);
        Assert.Contains("Not calculated", report[2], StringComparison.Ordinal);
        Assert.Contains("unqualified controls are not scored as failed", report[2], StringComparison.Ordinal);
        Assert.Equal(
            "Read-only source inventory only. Apply, Windows-default Reset, privileged operations and unsourced baseline import remain blocked.",
            report[3]);
    }

    /// <summary>Baseline imports remain explicitly unsupported by the unapproved source inventory.</summary>
    [Fact]
    public void HistoricalProfilesDoNotClaimAuthorityOrEffectiveCompliance()
    {
        var report = ReadOnlyCatalogEvidence.ReadBaselines(Catalog.LoadEmbedded(), 22621);
        Assert.Equal(4, report.Count);
        Assert.Equal(
            "Baselines: exact original catalog references=342; individually admitted=0; pending or prohibited=342.",
            report[0]);
        Assert.Contains("ASD, Microsoft, CIS and STIG", report[1], StringComparison.Ordinal);
        Assert.Contains("baseline imports remain disabled", report[1], StringComparison.Ordinal);
        Assert.Contains("Maximum=0", report[2], StringComparison.Ordinal);
        Assert.Contains("Medium=0", report[2], StringComparison.Ordinal);
        Assert.Contains("Minimum=0", report[2], StringComparison.Ordinal);
        Assert.Contains("not security coverage or baseline compliance", report[2], StringComparison.Ordinal);
        Assert.Contains("Windows security state: Unknown", report[3], StringComparison.Ordinal);
    }

    /// <summary>Null catalog must not bypass the baseline evidence precondition.</summary>
    [Fact]
    public void NullCatalogCannotProduceBaselineReport()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogEvidence.ReadBaselines(null!, 22621));
    }

    /// <summary>Null catalog must not bypass the compliance evidence precondition.</summary>
    [Fact]
    public void NullCatalogCannotProduceComplianceReport()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlyCatalogEvidence.ReadCompliance(null!));
    }

    /// <summary>Unexpected catalog length must never be silently treated as admission or compliance.</summary>
    [Fact]
    public void TruncatedCatalogIsRejectedBeforeReporting()
    {
        var partial = Catalog.LoadEmbedded().Take(1).ToArray();
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogEvidence.ReadBaselines(partial, 22621));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogEvidence.ReadCompliance(partial));
    }

    /// <summary>A reordered catalog cannot reuse otherwise legitimate identifiers.</summary>
    [Fact]
    public void ReorderedCatalogIsRejectedBeforeReporting()
    {
        var reordered = Catalog.LoadEmbedded().Reverse().ToArray();
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogEvidence.ReadBaselines(reordered, 22621));
        Assert.Throws<InvalidDataException>(() => ReadOnlyCatalogEvidence.ReadCompliance(reordered));
    }

    /// <summary>Changing the Windows build never grants an unqualified historical profile policy authority.</summary>
    [Fact]
    public void DifferentBuildsDoNotCreateUnapprovedSelectionAuthority()
    {
        var catalog = Catalog.LoadEmbedded();
        foreach (int build in new[] { 22000, 22621, 26100 })
        {
            var summary = ReadOnlyCatalogEvidence.ReadBaselines(catalog, build);
            Assert.Contains("individually admitted=0", summary[0], StringComparison.Ordinal);
            Assert.Contains("Maximum=0", summary[2], StringComparison.Ordinal);
        }
    }
}
