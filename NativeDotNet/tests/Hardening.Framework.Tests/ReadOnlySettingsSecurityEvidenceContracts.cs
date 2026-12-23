// <copyright file="ReadOnlySettingsSecurityEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Immutable source, explicit unknown state and privileged security denial contracts.</summary>
public sealed class ReadOnlySettingsSecurityEvidenceContracts
{
    /// <summary>Only the source-approved 342 controls can appear in Settings Security.</summary>
    [Fact]
    public void OriginalControlSourceCountAndAdmissionRemainTrue()
    {
        var values = ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded());
        Assert.Equal(5, values.Count);
        Assert.Contains("Original security controls=342", values[1], StringComparison.Ordinal);
        Assert.Contains("independently admitted=0", values[1], StringComparison.Ordinal);
        Assert.Contains("pending or prohibited=342", values[1], StringComparison.Ordinal);
    }

    /// <summary>Opening the page does not secretly query host services.</summary>
    [Fact]
    public void ServiceStatusIsInitiallyNotRequested()
    {
        Assert.Contains(
            "Unknown (not requested)",
            ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded())[2],
            StringComparison.Ordinal
        );
    }

    /// <summary>Additional local security observation requires explicit user action.</summary>
    [Fact]
    public void HostInspectionIsExplicitNotAutomatic()
    {
        Assert.Contains(
            "only by explicit read-only inspection",
            ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded())[2],
            StringComparison.Ordinal
        );
    }

    /// <summary>Service ACL and signed executable evidence is not invented.</summary>
    [Fact]
    public void ServiceAclAndRecoveryStatusStayUnknown()
    {
        var values = ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Service ACLs, privilege rights", values[3], StringComparison.Ordinal);
        Assert.Contains("installed recovery readiness: Unknown", values[3], StringComparison.Ordinal);
    }

    /// <summary>Even source-approved controls never authorize privileged Apply or Reset.</summary>
    [Fact]
    public void PrivilegedActionsRemainBlocked()
    {
        var values = ReadOnlySettingsSecurityEvidence.Read(Catalog.LoadEmbedded());
        Assert.Contains("Effective compliance: Unknown", values[4], StringComparison.Ordinal);
        Assert.Contains("Apply, Reset to Windows Defaults", values[4], StringComparison.Ordinal);
        Assert.Contains("persistent Save remain blocked", values[4], StringComparison.Ordinal);
    }

    /// <summary>Absent source cannot be silently treated as zero security controls.</summary>
    [Fact]
    public void NullCatalogFailsClosed()
    {
        Assert.Throws<ArgumentNullException>(() => ReadOnlySettingsSecurityEvidence.Read(null!));
    }

    /// <summary>Partial original source cannot be accepted as the full baseline.</summary>
    [Fact]
    public void TruncatedCatalogFailsClosed()
    {
        var c = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() => ReadOnlySettingsSecurityEvidence.Read(c.Take(5).ToArray()));
    }

    /// <summary>Reordered original IDs are never interpreted as authentic.</summary>
    [Fact]
    public void ReorderedCatalogFailsClosed()
    {
        var c = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() => ReadOnlySettingsSecurityEvidence.Read(c.Reverse().ToArray()));
    }
}
