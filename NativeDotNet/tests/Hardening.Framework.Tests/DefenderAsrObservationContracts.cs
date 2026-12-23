// <copyright file="DefenderAsrObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Protects the read-only, non-identifying Defender ASR indicator contract.</summary>
public sealed class DefenderAsrObservationContracts
{
    /// <summary>Valid raw codes are counted without leaking GUIDs or claiming enforcement.</summary>
    [Fact]
    public void BoundedAsrRawCodesNeverClaimEnforcement()
    {
        string one = Guid.NewGuid().ToString("D", System.Globalization.CultureInfo.InvariantCulture);
        string two = Guid.NewGuid().ToString("D", System.Globalization.CultureInfo.InvariantCulture);
        string result = ReadOnlyDefenderAsrObservations.SummarizeRules([one, two], [1, 2]);
        Assert.Contains("raw rule pairs=2", result, StringComparison.Ordinal);
        Assert.Contains("raw action 1=1", result, StringComparison.Ordinal);
        Assert.Contains("raw action 2=1", result, StringComparison.Ordinal);
        Assert.Contains("not an effective-enforcement or compliance verdict", result, StringComparison.Ordinal);
        Assert.DoesNotContain(one, result, StringComparison.Ordinal);
        Assert.DoesNotContain(two, result, StringComparison.Ordinal);
    }

    /// <summary>Missing, mismatched and invalid ASR data fail closed.</summary>
    [Fact]
    public void UntrustedAsrRuleConfigurationsRemainUnknown()
    {
        string id = Guid.NewGuid().ToString("D", System.Globalization.CultureInfo.InvariantCulture);
        Assert.Contains("Unknown", ReadOnlyDefenderAsrObservations.SummarizeRules(null, null), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyDefenderAsrObservations.SummarizeRules([id], []), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyDefenderAsrObservations.SummarizeRules(["not-a-guid"], [1]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyDefenderAsrObservations.SummarizeRules([id, id], [1, 1]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyDefenderAsrObservations.SummarizeRules([id], [18]), StringComparison.Ordinal);
        Assert.Contains(
            "Unknown",
            ReadOnlyDefenderAsrObservations.SummarizeRules(
                Enumerable.Range(0, 257).Select(_ => Guid.NewGuid().ToString("D", System.Globalization.CultureInfo.InvariantCulture)),
                Enumerable.Repeat(1, 257)),
            StringComparison.Ordinal);
    }

    /// <summary>Zero configured results cannot certify absence of effective ASR protection.</summary>
    [Fact]
    public void NoRulesReturnedDoesNotCertifyDisabledAsr()
    {
        string summary = ReadOnlyDefenderAsrObservations.SummarizeRules([], []);
        Assert.Contains("raw rule pairs=0", summary, StringComparison.Ordinal);
        Assert.Contains("not an effective-enforcement or compliance verdict", summary, StringComparison.Ordinal);
    }

    /// <summary>Fixed host WMI query has explicit non-authorizing, non-identifying results.</summary>
    [Fact]
    public void HostAsrReadIsBoundedAndNeverExposesRuleIdentifiers()
    {
        var result = ReadOnlyDefenderAsrObservations.Read();
        Assert.Equal(4, result.Count);
        Assert.StartsWith("Attack Surface Reduction:", result[0], StringComparison.Ordinal);
        Assert.Contains("Unknown", result[2], StringComparison.Ordinal);
        Assert.Contains("No ASR GUIDs", result[3], StringComparison.Ordinal);
    }

    /// <summary>Current system analysis reuses fixed probes without granting policy authority.</summary>
    [Fact]
    public void SystemAnalysisUsesFixedNativeReadinessWithoutComplianceVerdict()
    {
        var result = ReadinessProbes.ReadSystemAnalysis();
        Assert.Equal(11, result.Count);
        Assert.StartsWith("System Analysis:", result[0], StringComparison.Ordinal);
        Assert.Contains("Unknown", result[10], StringComparison.Ordinal);
    }
}
