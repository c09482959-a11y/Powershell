// <copyright file="ReadOnlySettingsBaselineSourcesEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only original-catalog provenance and four-authority non-admission contracts.</summary>
public sealed class ReadOnlySettingsBaselineSourcesEvidenceContracts
{
    /// <summary>All original 342 identities must remain pending, not falsely approved.</summary>
    [Fact]
    public void ActualOriginalCatalogRemainsUnadmitted()
    {
        var result = ReadOnlySettingsBaselineSourcesEvidence.Read(Catalog.LoadEmbedded());
        Assert.Equal(9, result.Count);
        Assert.Contains("Original security controls=342", result[1], StringComparison.Ordinal);
        Assert.Contains("pending or prohibited=342", result[1], StringComparison.Ordinal);
        Assert.Contains("individually admitted=0", result[1], StringComparison.Ordinal);
    }

    /// <summary>Real catalog references are distinguished from authoritative publisher provenance.</summary>
    [Fact]
    public void RecordedReferencesAreNotAuthenticatedSources()
    {
        var original = Catalog.LoadEmbedded();
        var result = ReadOnlySettingsBaselineSourcesEvidence.Read(original);
        Assert.Contains(
            "Original recorded page references=" + original.Count(x => !string.IsNullOrWhiteSpace(x.Page)),
            result[2],
            StringComparison.Ordinal
        );
        Assert.Contains(
            "optional source references=" + original.Count(x => !string.IsNullOrWhiteSpace(x.Reference)),
            result[2],
            StringComparison.Ordinal
        );
        Assert.Contains("do not authenticate publisher", result[2], StringComparison.Ordinal);
    }

    /// <summary>Each required baseline has its own unresolved independent admission status.</summary>
    /// <param name="index">Expected position in the baseline-source report.</param>
    /// <param name="name">Baseline source-family name expected at the position.</param>
    [Theory]
    [InlineData(3, "ASD hardening guidance")]
    [InlineData(4, "Microsoft Security Baselines")]
    [InlineData(5, "CIS Windows 11 Benchmark")]
    [InlineData(6, "DISA STIG Windows 11")]
    public void FourOriginalSourceFamiliesRemainUnverified(int index, string name)
    {
        var result = ReadOnlySettingsBaselineSourcesEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains(name, result[index], StringComparison.Ordinal);
        Assert.Contains("authoritative original: Not verified", result[index], StringComparison.Ordinal);
        Assert.Contains("mapping approval: Pending", result[index], StringComparison.Ordinal);
    }

    /// <summary>A source-count report is not a parity-approved baseline import.</summary>
    [Fact]
    public void CrosswalkAndNativeSourceImportRemainUnqualified()
    {
        var result = ReadOnlySettingsBaselineSourcesEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("complete 342-control crosswalk: Not independently qualified", result[7], StringComparison.Ordinal);
        Assert.Contains("parser/import equivalence", result[7], StringComparison.Ordinal);
    }

    /// <summary>Neither real provenance nor an offline review can enable policy writes.</summary>
    [Fact]
    public void ReviewCannotAuthorizeApplyResetImportOrSave()
    {
        var result = ReadOnlySettingsBaselineSourcesEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Effective compliance: Unknown", result[8], StringComparison.Ordinal);
        Assert.Contains("Baseline imports, Apply, Reset to Windows Defaults", result[8], StringComparison.Ordinal);
        Assert.Contains("persistent Save remain blocked", result[8], StringComparison.Ordinal);
    }

    /// <summary>Missing canonical catalog cannot be silently accepted.</summary>
    [Fact]
    public void MissingOriginalCatalogFailsClosed()
    {
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlySettingsBaselineSourcesEvidence.Read(null!));
    }

    /// <summary>Truncated canonical source must fail rather than report partial crosswalk success.</summary>
    [Fact]
    public void TruncatedCatalogFailsClosed()
    {
        var original = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlySettingsBaselineSourcesEvidence.Read(original.Take(7).ToArray()));
    }

    /// <summary>Reordered source identities must fail the original admission check.</summary>
    [Fact]
    public void ReorderedCatalogFailsClosed()
    {
        var original = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlySettingsBaselineSourcesEvidence.Read(original.Reverse().ToArray()));
    }
}
