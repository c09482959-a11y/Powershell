// <copyright file="ApplicationSettingsEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Independent fail-closed application settings and profile status contracts.</summary>
public sealed class ApplicationSettingsEvidenceContracts
{
    /// <summary>Reports the actual native runtime without reading user preferences or writing policy.</summary>
    [Fact]
    public void ReadOnlySettingsReportShowsVerifiedOriginalCatalogDenominators()
    {
        var report = ReadOnlyApplicationSettingsEvidence.Read(Catalog.LoadEmbedded(), "Custom");
        Assert.Equal(4, report.Count);
        Assert.Contains("native engineering preview", report[0], StringComparison.Ordinal);
        Assert.Contains(".NET", report[0], StringComparison.Ordinal);
        Assert.Contains("Current in-memory preview profile: Custom", report[1], StringComparison.Ordinal);
        Assert.Contains("Original security controls=342", report[2], StringComparison.Ordinal);
        Assert.Contains("independently admitted=0", report[2], StringComparison.Ordinal);
        Assert.Contains("pending or prohibited=342", report[2], StringComparison.Ordinal);
        Assert.Contains("Unknown", report[3], StringComparison.Ordinal);
    }

    /// <summary>Untrusted selection labels must never be interpreted as approved profile authority.</summary>
    [Fact]
    public void UnexpectedProfileLabelsAreUnknown()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Contains(
            "Unknown (unrecognized in-memory selection)",
            ReadOnlyApplicationSettingsEvidence.Read(catalog, "ASD")[1],
            StringComparison.Ordinal);
        Assert.Contains(
            "Unknown (unrecognized in-memory selection)",
            ReadOnlyApplicationSettingsEvidence.Read(catalog, null)[1],
            StringComparison.Ordinal);
    }

    /// <summary>Only the three historical hardening levels and Custom can be presented as labels.</summary>
    [Fact]
    public void KnownLocalProfileLabelsDoNotGrantAuthority()
    {
        var catalog = Catalog.LoadEmbedded();
        foreach (string label in new[] { "Maximum", "Medium", "Minimum", "Custom" })
        {
            var report = ReadOnlyApplicationSettingsEvidence.Read(catalog, label);
            Assert.Contains("in-memory preview profile: " + label, report[1], StringComparison.Ordinal);
            Assert.Contains("independently admitted=0", report[2], StringComparison.Ordinal);
            Assert.Contains("Apply, Reset, baseline imports", report[3], StringComparison.Ordinal);
        }
    }

    /// <summary>Invalid or reordered security catalogs must fail before the status is presented.</summary>
    [Fact]
    public void InvalidCanonicalCatalogIsRejectedBeforeReporting()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyApplicationSettingsEvidence.Read(catalog.Take(3).ToArray(), "Custom"));
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyApplicationSettingsEvidence.Read(catalog.Reverse().ToArray(), "Custom"));
    }
}
