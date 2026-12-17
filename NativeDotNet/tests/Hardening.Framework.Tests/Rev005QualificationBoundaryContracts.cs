// <copyright file="Rev005QualificationBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using Hardening.Domain;
using Xunit;

/// <summary>Tests the REV005 fail-closed qualification interface before authorization exists.</summary>
public sealed class Rev005QualificationBoundaryContracts
{
    /// <summary>The unchanged original catalog still provides all canonical identities.</summary>
    [Fact]
    public void OriginalCanonicalCatalogIsComplete()
    {
        Assert.Equal(342, Catalog.LoadEmbedded().Count);
    }

    /// <summary>Unapproved controls must have an explicit structured qualification status.</summary>
    [Fact]
    public void ExplicitQualificationStatusExistsBeforeAnySelection()
    {
        var type = typeof(Catalog).Assembly.GetType("Hardening.Domain.RuleQualificationRegistry");
        Assert.NotNull(type);
        var method = type.GetMethod("Inspect", BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(method);
        var row = Catalog.LoadEmbedded()[0];
        var status = method.Invoke(null, [row]);
        Assert.NotNull(status);
        Assert.False((bool)(status.GetType().GetProperty("CanSelect")?.GetValue(status)
            ?? throw new InvalidOperationException("Eligibility property missing.")));
    }

    /// <summary>Unreviewed historical tier membership cannot authorize a REV005 preset.</summary>
    [Fact]
    public void NoLegacyPresetIdsAreSilentlyPromoted()
    {
        var type = typeof(Catalog).Assembly.GetType("Hardening.Domain.RuleQualificationRegistry");
        Assert.NotNull(type);
        var method = type.GetMethod("ForPreset", BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(method);
        var result = method.Invoke(null, [Catalog.LoadEmbedded(), Preset.Maximal, 26300]);
        var selected = Assert.IsAssignableFrom<IReadOnlySet<string>>(result);
        Assert.Empty(selected);
    }

    /// <summary>Every original rule remains represented once in the pending read-only cross-index.</summary>
    [Fact]
    public void EveryPendingControlAppearsInCrossIndex()
    {
        var type = typeof(Catalog).Assembly.GetType("Hardening.Domain.RuleQualificationRegistry");
        Assert.NotNull(type);
        var method = type.GetMethod("Nonqualified", BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(method);
        var source = Catalog.LoadEmbedded();
        var actual = Assert.IsAssignableFrom<IReadOnlyList<CatalogEntry>>(method.Invoke(null, [source]));
        Assert.Equal(342, actual.Count);
        for (int i = 0; i < source.Count; i++)
        {
            Assert.Same(source[i], actual[i]);
        }
    }
}
