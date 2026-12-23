// <copyright file="ReadOnlyLegacyCspProviderPopulationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Bounded anonymous CryptoAPI legacy CSP registry-provider listing, not security authority.</summary>
public sealed class ReadOnlyLegacyCspProviderPopulationContracts
{
    private static readonly string?[] MissingName = [null];
    private static readonly string?[] EmptyName = [""];
    private static readonly string?[] WhitespaceName = ["  "];
    private static readonly string?[] DuplicateNames = ["Provider-A", "provider-a"];
    private static readonly string?[] PathName = [@"C:\sensitive"];
    private static readonly string?[] SlashName = ["bad/name"];
    private static readonly string?[] ControlName = ["bad\nname"];

    /// <summary>Valid bounded registries generate only a count, never provider identities.</summary>
    /// <param name="population">Number of non-identifying registry entries.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(256)]
    public void ValidDistinctProvidersProduceNonAuthorizingCount(int population)
    {
        string?[] providers = Enumerable.Range(0, population)
            .Select(x => (string?)"Private-Provider-" + x.ToString(System.Globalization.CultureInfo.InvariantCulture))
            .ToArray();
        string summary = ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(providers);
        Assert.Contains(
            "Legacy CSP registered providers: " + population.ToString(System.Globalization.CultureInfo.InvariantCulture),
            summary,
            StringComparison.Ordinal
        );
        Assert.Contains("not CNG availability, usable keys, trust or compliance", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("Private-Provider-", summary, StringComparison.Ordinal);
    }

    /// <summary>Null, blank, or duplicated registry subkeys cannot be counted as distinct installed providers.</summary>
    [Fact]
    public void NullEmptyWhitespaceAndDuplicateKeysFailClosed()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(null),
            StringComparison.Ordinal
        );
        foreach (string?[] invalid in new[] { MissingName, EmptyName, WhitespaceName, DuplicateNames })
        {
            Assert.Contains(
                "Unknown",
                ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(invalid),
                StringComparison.Ordinal
            );
        }
    }

    /// <summary>Unlimited subkey populations must not be trusted or copied.</summary>
    [Fact]
    public void OverMaximumRegistryPopulationFailsClosed()
    {
        string?[] many = Enumerable.Range(0, 257).Select(i => (string?)"Csp-" + i.ToString(
            System.Globalization.CultureInfo.InvariantCulture)).ToArray();
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(many),
            StringComparison.Ordinal
        );
    }

    /// <summary>Unreasonably long or path-like registry names cannot enter aggregate evidence.</summary>
    [Fact]
    public void MalformedRegistryNamesFailClosed()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames( [new string('x', 257)]),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(PathName),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(SlashName),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(ControlName),
            StringComparison.Ordinal
        );
    }

    /// <summary>Exceptions midway through a provider listing cannot yield a partial success count.</summary>
    [Fact]
    public void ProviderEnumerationExceptionFailsClosed()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames(FaultingProviders()),
            StringComparison.Ordinal
        );
    }

    /// <summary>The actual UI route shows anonymous CSP status alongside the original certificate indicators.</summary>
    [Fact]
    public void ExistingCertificatePagePreservesPrivacyAndExplicitUnknownStatus()
    {
        IReadOnlyList<string> report = ReadOnlyExploitCertificateObservations.ReadCertificateManagement();
        Assert.Equal(7, report.Count);
        Assert.Contains("No certificate subject", report[3], StringComparison.Ordinal);
        Assert.StartsWith("Legacy CSP registered providers:", report[4], StringComparison.Ordinal);
        Assert.DoesNotContain("Private-Provider-", report[4], StringComparison.Ordinal);
        Assert.Contains("Unknown", report[2], StringComparison.Ordinal);
        Assert.StartsWith("Intermediate CA certificate indicators:", report[5], StringComparison.Ordinal);
        Assert.DoesNotContain("Private-Provider-", report[5], StringComparison.Ordinal);
        Assert.StartsWith("Disallowed certificate indicators:", report[6], StringComparison.Ordinal);
    }

    /// <summary>Duplicate names differing only by case are rejected as ambiguous enumeration.</summary>
    [Fact]
    public void CaseInsensitiveDuplicateDetectionDoesNotExaggerateCount()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeLegacyCspNames( ["CSP-A","csp-a" ]),
            StringComparison.Ordinal
        );
    }

    private static IEnumerable<string?> FaultingProviders()
    {
        yield return "First-Csp";
        throw new InvalidOperationException("Simulated provider enumeration failure");
    }
}
