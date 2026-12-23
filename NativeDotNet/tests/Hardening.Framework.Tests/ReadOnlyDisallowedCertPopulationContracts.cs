// <copyright file="ReadOnlyDisallowedCertPopulationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Bounded read-only Disallowed certificate registrations, not effective trust decisions.</summary>
public sealed class ReadOnlyDisallowedCertPopulationContracts
{
    /// <summary>Admitted populations are anonymous counts only.</summary>
    /// <param name="count">Synthetic count without any host policy interaction.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4095)]
    [InlineData(4096)]
    public void BoundedDisallowedCountsStayAnonymousAndNonAuthorizing(int count)
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeDisallowedCertificatePopulation(count);
        Assert.Contains(
            "registered=" + count.ToString(System.Globalization.CultureInfo.InvariantCulture),
            summary,
            StringComparison.Ordinal
        );
        Assert.Contains("not effective rejection, trust, chain or compliance", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("thumbprint", summary, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Unknown", summary, StringComparison.Ordinal);
    }

    /// <summary>Invalid or oversized certificate-store populations are never reported as facts.</summary>
    /// <param name="count">Malformed count.</param>
    [Theory]
    [InlineData(-1)]
    [InlineData(4097)]
    [InlineData(int.MaxValue)]
    public void InvalidDisallowedCountsReturnUnknown(int count)
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeDisallowedCertificatePopulation(count);
        Assert.Contains("Unknown", summary, StringComparison.Ordinal);
    }

    /// <summary>Missing store counts cannot claim protection.</summary>
    [Fact]
    public void MissingDisallowedStoreObservationFailsClosed()
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeDisallowedCertificatePopulation(null);
        Assert.StartsWith("Disallowed certificate indicators:", summary, StringComparison.Ordinal);
        Assert.Contains("Unknown", summary, StringComparison.Ordinal);
    }

    /// <summary>Actual Certificate Management route preserves all earlier indicators and privacy.</summary>
    [Fact]
    public void CertificatePageIncludesSeventhIndependentDisallowedObservation()
    {
        IReadOnlyList<string> lines = ReadOnlyExploitCertificateObservations.ReadCertificateManagement();
        Assert.Equal(7, lines.Count);
        Assert.StartsWith("Certificate Management:", lines[0], StringComparison.Ordinal);
        Assert.StartsWith("Root certificate indicators:", lines[1], StringComparison.Ordinal);
        Assert.Contains("No certificate subject", lines[3], StringComparison.Ordinal);
        Assert.StartsWith("Legacy CSP registered providers:", lines[4], StringComparison.Ordinal);
        Assert.StartsWith("Intermediate CA certificate indicators:", lines[5], StringComparison.Ordinal);
        Assert.StartsWith("Disallowed certificate indicators:", lines[6], StringComparison.Ordinal);
        Assert.Contains("Unknown", lines[2], StringComparison.Ordinal);
    }

    /// <summary>Registration and actual trust-chain rejection are separate conclusions.</summary>
    [Fact]
    public void DisallowedStoreCountIsNotAnEffectiveTrustVerdict()
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeDisallowedCertificatePopulation(17);
        Assert.Contains("local-machine Disallowed store registration only", summary, StringComparison.Ordinal);
        Assert.Contains("not effective rejection, trust, chain or compliance", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("verified", summary, StringComparison.OrdinalIgnoreCase);
    }
}
