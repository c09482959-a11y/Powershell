// <copyright file="AllControlsFailClosedContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Xunit;

/// <summary>Independently checks the full original policy catalog remains fail-closed until qualification.</summary>
public sealed class AllControlsFailClosedContracts
{
    /// <summary>All 342 original controls remain present, uniquely identified, and explicitly unadmitted.</summary>
    [Fact]
    public void EveryOriginalControlHasAnExplicitUnadmittedDecision()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Equal(342, catalog.Count);
        Assert.Equal(catalog.Count, catalog.Select(row => row.Id).Distinct(StringComparer.Ordinal).Count());

        foreach (var control in catalog)
        {
            var decision = RuleQualificationRegistry.Inspect(control);
            Assert.False(decision.CanSelect);
            Assert.False(string.IsNullOrWhiteSpace(decision.Status));
            Assert.False(string.IsNullOrWhiteSpace(decision.Reason));
        }

        var crossIndex = RuleQualificationRegistry.Nonqualified(catalog);
        Assert.Equal(catalog.Count, crossIndex.Count);
        for (int index = 0; index < catalog.Count; index++)
        {
            Assert.Same(catalog[index], crossIndex[index]);
        }
    }

    /// <summary>All historical presets remain inert at low, current, and future simulated Windows builds.</summary>
    [Fact]
    public void AllHistoricalPresetsDenySelectionAtAllSimulatedBuilds()
    {
        var catalog = Catalog.LoadEmbedded();
        foreach (var build in new[] { 0, 26300, int.MaxValue })
        {
            foreach (var preset in Enum.GetValues<Preset>())
            {
                Assert.Empty(RuleQualificationRegistry.ForPreset(catalog, preset, build));
            }
        }
    }

    /// <summary>Forged catalog records cannot be admitted or silently substituted into presets.</summary>
    [Fact]
    public void AlteredOriginalControlIsRejectedBeforePresetSelection()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        var original = catalog[0];
        catalog[0] = original with { Label = original.Label + " (forged)" };

        var decision = RuleQualificationRegistry.Inspect(catalog[0]);
        Assert.False(decision.CanSelect);
        Assert.Contains("Unadmitted", decision.Status, StringComparison.Ordinal);
        Assert.Throws<InvalidDataException>(() => RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, 26300));
        Assert.Throws<InvalidDataException>(() => RuleQualificationRegistry.Nonqualified(catalog));
    }
}
