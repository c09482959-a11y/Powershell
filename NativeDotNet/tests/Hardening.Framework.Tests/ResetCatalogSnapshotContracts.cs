// <copyright file="ResetCatalogSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Threading;
using Xunit;

/// <summary>A catalog validated for reset preview must not be read again from an untrusted mutable list.</summary>
public sealed class ResetCatalogSnapshotContracts
{
    /// <summary>An altered second enumeration never replaces a validated original catalog row.</summary>
    [Fact]
    public void CatalogPreviewDoesNotAcceptChangedSecondEnumeration()
    {
        var original = Catalog.LoadEmbedded();
        var preview = DefaultResetMapping.ForCatalog(new DriftingCatalogView(original));
        Assert.Equal(342, preview.Count);
        Assert.Same(original[0], preview[0].Control);
        Assert.Equal("Default reset pending independent review", preview[0].Status);
        Assert.All(preview, item => Assert.False(item.CanReset));
    }

    /// <summary>Managed preview must bind scope selection and output to the same validated catalog snapshot.</summary>
    [Fact]
    public void ManagedPreviewDoesNotTrustCatalogAfterValidation()
    {
        var original = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal) { original[0].Id };
        var preview = DefaultResetMapping.ForManaged(new DriftingCatalogView(original), managed);
        var item = Assert.Single(preview);
        Assert.Same(original[0], item.Control);
        Assert.Equal("Default reset pending independent review", item.Status);
        Assert.False(item.CanReset);
    }

    /// <summary>Selected preview must remain canonical even if the external catalog changes after inspection.</summary>
    [Fact]
    public void SelectedPreviewDoesNotTrustCatalogAfterValidation()
    {
        var original = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal) { original[0].Id, original[1].Id };
        IReadOnlySet<string> selected = new HashSet<string>(StringComparer.Ordinal) { original[0].Id };
        var preview = DefaultResetMapping.ForManagedSelection(new DriftingCatalogView(original), managed, selected);
        var item = Assert.Single(preview);
        Assert.Same(original[0], item.Control);
        Assert.Equal("Default reset pending independent review", item.Status);
        Assert.False(item.CanReset);
    }

    // A caller-provided IReadOnlyList is not necessarily immutable or consistent between enumerations.
    private sealed class DriftingCatalogView(IReadOnlyList<CatalogEntry> canonical) : IReadOnlyList<CatalogEntry>
    {
        private readonly CatalogEntry[] changed = canonical.Select(
            (row, index) => index == 0 ? row with { Value = "FORGED" } : row).ToArray();

        private int enumerationCount;

        public int Count => canonical.Count;

        public CatalogEntry this[int index] => canonical[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            IReadOnlyList<CatalogEntry> snapshot =
                Interlocked.Increment(ref this.enumerationCount) == 1 ? canonical : this.changed;
            return snapshot.GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
