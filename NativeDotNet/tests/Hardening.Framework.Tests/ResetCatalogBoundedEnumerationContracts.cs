// <copyright file="ResetCatalogBoundedEnumerationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Untrusted catalog enumerations must be strictly bounded before reset preview creation.</summary>
public sealed class ResetCatalogBoundedEnumerationContracts
{
    /// <summary>Even dishonest count/indexer claims must not cause unbounded catalog enumeration.</summary>
    /// <param name="path">The reset-preview entrypoint under test.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void CatalogEnumerationStopsAtFirstSurplusControl(int path)
    {
        var catalog = Catalog.LoadEmbedded();
        var caller = new UnboundedCatalog(catalog, declaredCount: catalog.Count);
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        Assert.Throws<InvalidDataException>(() => Preview(path, caller, managed));
        Assert.Equal(catalog.Count + 1, caller.ItemsVisited);
    }

    /// <summary>A grossly false declared Count is rejected before touching the enumerable body.</summary>
    /// <param name="path">The reset-preview entrypoint under test.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void OversizedDeclaredCountIsRejectedBeforeEnumerating(int path)
    {
        var catalog = Catalog.LoadEmbedded();
        var caller = new UnboundedCatalog(catalog, declaredCount: 1_000_000);
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var error = Assert.Throws<InvalidDataException>(() => Preview(path, caller, managed));
        Assert.Equal("Reset mapping requires the exact immutable original catalog.", error.Message);
        Assert.Equal(0, caller.ItemsVisited);
    }

    /// <summary>An enumerator that returns too few controls never passes a dishonest original-size claim.</summary>
    /// <param name="path">The reset-preview entrypoint under test.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void TruncatedCatalogEnumerationIsRejectedWithStableDiagnostic(int path)
    {
        var catalog = Catalog.LoadEmbedded();
        var caller = new TruncatedCatalog(catalog);
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var error = Assert.Throws<InvalidDataException>(() => Preview(path, caller, managed));
        Assert.Equal("Reset mapping requires the exact immutable original catalog.", error.Message);
    }

    /// <summary>The last valid canonical managed identity must not be mistaken for an overlong scope.</summary>
    [Fact]
    public void FullOriginalManagedAndSelectedScopeRemainsPending()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = catalog.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        var entireScope = DefaultResetMapping.ForManaged(catalog, managed);
        Assert.Equal(catalog.Count, entireScope.Count);
        Assert.All(entireScope, item => Assert.False(item.CanReset));
        var selected = DefaultResetMapping.ForManagedSelection(catalog, managed, managed);
        Assert.Equal(catalog.Count, selected.Count);
        Assert.All(selected, item => Assert.False(item.CanReset));
    }

    private static void Preview(int path, IReadOnlyList<CatalogEntry> catalog, IReadOnlySet<string> managed)
    {
        switch (path)
        {
            case 0:
                _ = DefaultResetMapping.ForCatalog(catalog);
                break;
            case 1:
                _ = DefaultResetMapping.ForManaged(catalog, managed);
                break;
            case 2:
                _ = DefaultResetMapping.ForManagedSelection(catalog, managed, managed);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(path));
        }
    }

    private sealed class TruncatedCatalog(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        public int Count => original.Count;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator() => original.Take(original.Count - 1).GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    private sealed class UnboundedCatalog(IReadOnlyList<CatalogEntry> original, int declaredCount) : IReadOnlyList<CatalogEntry>
    {
        public int Count => declaredCount;

        public int ItemsVisited { get; private set; }

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            foreach (CatalogEntry row in original)
            {
                this.ItemsVisited++;
                yield return row;
            }

            while (this.ItemsVisited < 400)
            {
                this.ItemsVisited++;
                yield return original[0];
            }

            throw new InvalidOperationException("Unbounded caller enumeration was not stopped.");
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
