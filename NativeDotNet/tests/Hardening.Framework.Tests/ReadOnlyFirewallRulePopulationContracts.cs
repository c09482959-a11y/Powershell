// <copyright file="ReadOnlyFirewallRulePopulationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Adversarial exact native provider-code and firewall non-enforcement contracts.</summary>
public sealed class ReadOnlyFirewallRulePopulationContracts
{
    /// <summary>Microsoft MOF numeric values must be decoded exactly, not as booleans.</summary>
    [Fact]
    public void ExactMicrosoftRuleCodesAreCountedWithoutEnforcementInference()
    {
        var entries = new (ushort? Enabled, ushort? Direction, ushort? Action)[]
        {
            (1, 1, 4),
            (2, 2, 2),
            (1, 2, 3),
        };
        string result = ReadOnlyFirewallRulePopulation.SummarizeRules(entries);
        Assert.Contains("raw entries=3", result, StringComparison.Ordinal);
        Assert.Contains("admin enabled=2", result, StringComparison.Ordinal);
        Assert.Contains("admin disabled=1", result, StringComparison.Ordinal);
        Assert.Contains("inbound=1", result, StringComparison.Ordinal);
        Assert.Contains("outbound=2", result, StringComparison.Ordinal);
        Assert.Contains("action Allow=1", result, StringComparison.Ordinal);
        Assert.Contains("action AllowBypass=1", result, StringComparison.Ordinal);
        Assert.Contains("action Block=1", result, StringComparison.Ordinal);
        Assert.Contains("not effective firewall behavior or compliance", result, StringComparison.Ordinal);
    }

    /// <summary>Never turn an unavailable provider into a zero-rule compliance result.</summary>
    [Fact]
    public void NullProviderIsUnknown()
    {
        Assert.Contains("Unknown", ReadOnlyFirewallRulePopulation.SummarizeRules(null), StringComparison.Ordinal);
    }

    /// <summary>Empty and partial collections are unqualified rather than interpreted as firewall off.</summary>
    [Fact]
    public void EmptyProviderIsUnknown()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyFirewallRulePopulation.SummarizeRules(
                Array.Empty<(ushort? Enabled, ushort? Direction, ushort? Action)>()),
            StringComparison.Ordinal);
    }

    /// <summary>No unknown action, direction or enable status may be silently coerced.</summary>
    /// <param name="enabled">Native firewall enabled-state provider code.</param>
    /// <param name="direction">Native firewall direction provider code.</param>
    /// <param name="action">Native firewall action provider code.</param>
    [Theory]
    [InlineData(0, 1, 2)]
    [InlineData(3, 1, 2)]
    [InlineData(1, 0, 2)]
    [InlineData(1, 3, 2)]
    [InlineData(1, 1, 0)]
    [InlineData(1, 1, 1)]
    [InlineData(1, 1, 5)]
    public void UnsupportedMicrosoftProviderCodeFailsClosed(ushort enabled, ushort direction, ushort action)
    {
        var entries = new (ushort? Enabled, ushort? Direction, ushort? Action)[]
        {
            (enabled, direction, action),
        };
        Assert.Contains("Unknown", ReadOnlyFirewallRulePopulation.SummarizeRules(entries), StringComparison.Ordinal);
    }

    /// <summary>Provider nulls cannot grant rule admission.</summary>
    [Fact]
    public void MissingProviderFieldsFailClosed()
    {
        var entries = new (ushort? Enabled, ushort? Direction, ushort? Action)[]
        {
            (1, null, 4),
        };
        Assert.Contains("Unknown", ReadOnlyFirewallRulePopulation.SummarizeRules(entries), StringComparison.Ordinal);
    }

    /// <summary>Oversized untrusted enumeration cannot consume unbounded memory.</summary>
    [Fact]
    public void OversizedProviderSequenceFailsClosed()
    {
        var entries = Enumerable.Repeat<(ushort? Enabled, ushort? Direction, ushort? Action)>(
            (1, 1, 4), 8193);
        Assert.Contains("Unknown", ReadOnlyFirewallRulePopulation.SummarizeRules(entries), StringComparison.Ordinal);
    }

    /// <summary>Provider status codes never grant Windows policy mutation.</summary>
    [Fact]
    public void FullyEnabledAllowRulesAreNotComplianceProof()
    {
        var entries = new (ushort? Enabled, ushort? Direction, ushort? Action)[]
        {
            (1, 1, 2),
        };
        string summary = ReadOnlyFirewallRulePopulation.SummarizeRules(entries);
        Assert.Contains("not effective firewall behavior or compliance", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("compliant", summary, StringComparison.OrdinalIgnoreCase);
    }
}
