// <copyright file="ReadOnlyCatalogInventorySearchContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Source-bound report filtering never changes rule state.</summary>
public sealed class ReadOnlyCatalogInventorySearchContracts
{
    /// <summary>Verifies full inventory uses 342 real unknown controls.</summary>
    [Fact]
    public void FullInventoryUses342RealUnknownControls()
    {
        var rows = ReadOnlyCatalogInventorySearch.Filter(Catalog.LoadEmbedded(), string.Empty);
        Assert.Equal(342, rows.Count);
        Assert.All(rows, row => Assert.Equal("Unknown", row.ObservationState));
        Assert.All(rows, row => Assert.Null(row.EvidenceReference));
    }

    /// <summary>Verifies exact id is not reinterpreted.</summary>
    [Fact]
    public void ExactIdIsNotReinterpreted()
    {
        var rows = ReadOnlyCatalogInventorySearch.Filter(Catalog.LoadEmbedded(), "R001");
        Assert.Single(rows);
        Assert.Equal("R001", rows[0].Id);
        Assert.Equal("Unknown", rows[0].ObservationState);
    }

    /// <summary>Verifies source title search ignores case.</summary>
    [Fact]
    public void SourceTitleSearchIgnoresCase()
    {
        var catalog = Catalog.LoadEmbedded();
        string query = catalog[0].Label[..Math.Min(5, catalog[0].Label.Length)].ToUpperInvariant();
        Assert.Contains(ReadOnlyCatalogInventorySearch.Filter(catalog, query), row => string.Equals(row.Id, catalog[0].Id, StringComparison.Ordinal));
    }

    /// <summary>Verifies empty filter retains full catalog.</summary>
    /// <param name="term">Input used by this test contract.</param>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void EmptyFilterRetainsFullCatalog(string? term)
    {
        Assert.Equal(342, ReadOnlyCatalogInventorySearch.Filter(Catalog.LoadEmbedded(), term).Count);
    }

    /// <summary>Verifies query is literal and does not fabricate matching rows.</summary>
    /// <param name="term">Input used by this test contract.</param>
    [Theory]
    [InlineData(".*")]
    [InlineData("../")]
    [InlineData("No-Such-Original-Control-2026")]
    public void QueryIsLiteralAndDoesNotFabricateMatchingRows(string term)
    {
        Assert.Empty(ReadOnlyCatalogInventorySearch.Filter(Catalog.LoadEmbedded(), term));
    }

    /// <summary>Verifies excessive query fails closed.</summary>
    [Fact]
    public void ExcessiveQueryFailsClosed()
    {
        Assert.Throws<InvalidDataException>(() =>
            ReadOnlyCatalogInventorySearch.Filter(Catalog.LoadEmbedded(), new string('x', 81)));
    }

    /// <summary>Verifies empty and null sources behave safely.</summary>
    [Fact]
    public void EmptyAndNullSourcesBehaveSafely()
    {
        Assert.Empty(ReadOnlyCatalogInventorySearch.Filter(Array.Empty<CatalogEntry>(), string.Empty));
        Assert.Throws<ArgumentNullException>(() =>
            ReadOnlyCatalogInventorySearch.Filter(null!, string.Empty));
    }
}
