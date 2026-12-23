// <copyright file="ReadOnlyIntermediateCaPopulationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only anonymous local-machine intermediate CA count, never a chain/trust assertion.</summary>
public sealed class ReadOnlyIntermediateCaPopulationContracts
{
    /// <summary>Bounded populations must report their exact aggregate without identifying certificates.</summary>
    /// <param name="count">Synthetic count with no actual certificate read or policy mutation.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4095)]
    [InlineData(4096)]
    public void AdmittedIntermediateCaPopulationsRemainAnonymous(int count)
    {
        string result = ReadOnlyExploitCertificateObservations.SummarizeIntermediateCaPopulation(count);
        Assert.Contains(
            "registered=" + count.ToString(System.Globalization.CultureInfo.InvariantCulture),
            result,
            StringComparison.Ordinal
        );
        Assert.Contains("not trust, chain, revocation or compliance", result, StringComparison.Ordinal);
        Assert.DoesNotContain("Unknown", result, StringComparison.Ordinal);
        Assert.DoesNotContain("thumbprint", result, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Malformed, negative or oversized host-store counts must never appear as verified.</summary>
    /// <param name="count">Invalid count supplied by a defective or hostile observation.</param>
    [Theory]
    [InlineData(-1)]
    [InlineData(4097)]
    [InlineData(int.MaxValue)]
    public void InvalidIntermediateCaPopulationsFailClosed(int count)
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeIntermediateCaPopulation(count),
            StringComparison.Ordinal
        );
    }

    /// <summary>Unavailable certificate-store information cannot invent a passing observation.</summary>
    [Fact]
    public void MissingIntermediateCaStoreDataFailsClosed()
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeIntermediateCaPopulation(null);
        Assert.StartsWith("Intermediate CA certificate indicators:", summary, StringComparison.Ordinal);
        Assert.Contains("Unknown", summary, StringComparison.Ordinal);
    }

    /// <summary>The existing WPF Certificate Management route presents both trust-boundary disclaimers.</summary>
    [Fact]
    public void CertificateManagementShowsSeparateRootCspAndIntermediateCaIndicators()
    {
        IReadOnlyList<string> summary = ReadOnlyExploitCertificateObservations.ReadCertificateManagement();
        Assert.Equal(7, summary.Count);
        Assert.StartsWith("Certificate Management:", summary[0], StringComparison.Ordinal);
        Assert.Contains("No certificate subject", summary[3], StringComparison.Ordinal);
        Assert.StartsWith("Legacy CSP registered providers:", summary[4], StringComparison.Ordinal);
        Assert.StartsWith("Intermediate CA certificate indicators:", summary[5], StringComparison.Ordinal);
        Assert.StartsWith("Disallowed certificate indicators:", summary[6], StringComparison.Ordinal);
        Assert.Contains("Unknown", summary[2], StringComparison.Ordinal);
    }

    /// <summary>Read-only aggregate data is not evidence that the CA is an effective trusted issuer.</summary>
    [Fact]
    public void IntermediateCaRegistrationIsNotEffectiveChainTrust()
    {
        string result = ReadOnlyExploitCertificateObservations.SummarizeIntermediateCaPopulation(7);
        Assert.Contains("local-machine CA store registration count only", result, StringComparison.Ordinal);
        Assert.Contains("not trust, chain, revocation or compliance", result, StringComparison.Ordinal);
        Assert.DoesNotContain("root", result, StringComparison.OrdinalIgnoreCase);
    }
}
