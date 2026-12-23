// <copyright file="ReadOnlyUninspectedCatalogBoundedContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Untrusted inventory collections must never cause unbounded, duplicated or forged Unknown rows.</summary>
public sealed class ReadOnlyUninspectedCatalogBoundedContracts
{
    /// <summary>A dishonest Count cannot permit a 343rd observed record from a 342-row claim.</summary>
    [Fact]
    public void SurplusEnumerationFailsAtTheFirstUnclaimedRecord()
    {
        var canonical = Catalog.LoadEmbedded();
        var source = new HostileCatalog(canonical, canonical.Count, canonical.Count + 20);
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Uninspected(source));
        Assert.Equal(canonical.Count + 1, source.ItemsVisited);
    }

    /// <summary>Truncated iterators cannot silently yield an incomplete security inventory.</summary>
    [Fact]
    public void PrematureEndFailsClosedWithoutInventingRows()
    {
        var canonical = Catalog.LoadEmbedded();
        var source = new HostileCatalog(canonical, canonical.Count, canonical.Count - 1);
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Uninspected(source));
        Assert.Equal(canonical.Count - 1, source.ItemsVisited);
    }

    /// <summary>Excessive declared counts reject before user-controlled enumeration.</summary>
    [Fact]
    public void OversizedCountsRejectBeforeEnumeration()
    {
        var source = new HostileCatalog(Catalog.LoadEmbedded(), 1_000_000, 0);
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Uninspected(source));
        Assert.Equal(0, source.ItemsVisited);
    }

    /// <summary>Even impossible negative Count values remain untrusted and are rejected before iteration.</summary>
    [Fact]
    public void NegativeCountsRejectBeforeEnumeration()
    {
        var source = new HostileCatalog(Catalog.LoadEmbedded(), -1, 1);
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Uninspected(source));
        Assert.Equal(0, source.ItemsVisited);
    }

    /// <summary>Report projection must not use a hostile collection's indexer.</summary>
    [Fact]
    public void ExactCanonicalEnumerationDoesNotAccessIndexers()
    {
        var canonical = Catalog.LoadEmbedded();
        var source = new HostileCatalog(canonical, canonical.Count, canonical.Count);
        var rows = ReadOnlyAssessmentReportFormatter.Uninspected(source);
        Assert.Equal(canonical.Count, rows.Count);
        Assert.Equal(canonical.Count, source.ItemsVisited);
        Assert.All(rows, row => Assert.Equal("Unknown", row.ObservationState));
        Assert.Equal(canonical.Select(row => row.Id), rows.Select(row => row.Id), StringComparer.Ordinal);
    }

    /// <summary>A fault from an adversarial MoveNext becomes an explicit fail-closed data exception.</summary>
    [Fact]
    public void IteratorFailureCannotProducePartialReport()
    {
        var canonical = Catalog.LoadEmbedded();
        var source = new HostileCatalog(canonical, canonical.Count, canonical.Count, throwAfter: 4);
        Assert.Throws<InvalidDataException>(() => ReadOnlyAssessmentReportFormatter.Uninspected(source));
        Assert.Equal(4, source.ItemsVisited);
    }

    private sealed class HostileCatalog(
        IReadOnlyList<CatalogEntry> canonical, int declaredCount, int yieldedCount, int? throwAfter = null)
        : IReadOnlyList<CatalogEntry>
    {
        public int Count => declaredCount;

        public int ItemsVisited { get; private set; }

        public CatalogEntry this[int index] => throw new InvalidOperationException("Untrusted indexer must not run.");

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            for (int index = 0; index < yieldedCount; index++)
            {
                if (throwAfter == index)
                {
                    throw new InvalidOperationException("Synthetic enumeration failure.");
                }

                this.ItemsVisited++;
                yield return canonical[index % canonical.Count];
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
