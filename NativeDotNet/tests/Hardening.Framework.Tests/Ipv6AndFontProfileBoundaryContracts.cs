// <copyright file="Ipv6AndFontProfileBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Protects IPv6 availability and Maximal-only font controls before policy authorization.</summary>
public sealed class Ipv6AndFontProfileBoundaryContracts
{
    /// <summary>The original disabled-IPv6 control is visible but permanently ineligible.</summary>
    [Fact]
    public void OriginalIpv6DisableIdentityIsRetainedButProhibitedEvenForCustom()
    {
        var catalog = Catalog.LoadEmbedded();
        var entry = catalog.Single(r => string.Equals(r.Id, "C001", StringComparison.Ordinal));
        Assert.True(entry.CustomOnly);
        Assert.Equal("DWORD:255", entry.Value);
        var qualification = RuleQualificationRegistry.Inspect(entry);
        Assert.False(qualification.CanSelect);
        Assert.StartsWith("Prohibited: IPv6", qualification.Status, StringComparison.Ordinal);
        Assert.Contains("Custom", qualification.Reason, StringComparison.Ordinal);
        Assert.Contains(RuleQualificationRegistry.Nonqualified(catalog), r => string.Equals(r.Id, "C001", StringComparison.Ordinal));
        Assert.DoesNotContain("C001", RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, 26300));
    }

    /// <summary>Neither font mitigation is included in a lower automatic profile.</summary>
    /// <param name="controlId">The catalog font control identity.</param>
    [Theory]
    [InlineData("C002")]
    [InlineData("C003")]
    public void FontMitigationIsMaximalTierOnlyAndStillUnapproved(string controlId)
    {
        var catalog = Catalog.LoadEmbedded();
        var entry = catalog.Single(r => string.Equals(r.Id, controlId, StringComparison.Ordinal));
        Assert.Equal("Maximal", entry.Tier);
        Assert.False(entry.CustomOnly);
        Assert.DoesNotContain(controlId, Selection.ForPreset(catalog, Preset.Minimum, 26300));
        Assert.DoesNotContain(controlId, Selection.ForPreset(catalog, Preset.Medium, 26300));
        Assert.Contains(controlId, Selection.ForPreset(catalog, Preset.Maximal, 26300));
        Assert.False(RuleQualificationRegistry.Inspect(entry).CanSelect);
    }
}
