// <copyright file="ReadOnlyScanCatalogSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Read-only scans must inspect the exact admitted catalog that was validated.</summary>
public sealed class ReadOnlyScanCatalogSnapshotContracts
{
    /// <summary>An inconsistent caller indexer must not substitute an unadmitted identity or desired value.</summary>
    /// <param name="forgeIdentity">Whether the malicious indexer substitutes the ID rather than a catalog value.</param>
    /// <returns>A qualified read-only scan.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IndexedCatalogMutationCannotAlterScanEvidence(bool forgeIdentity)
    {
        var canonical = Catalog.LoadEmbedded();
        var injected = new InconsistentCatalogView(canonical, forgeIdentity);
        var report = await ReadOnlyScanCoordinator.ScanAsync(
            injected,
            (entry, _) => Task.FromResult((
                new PolicyObservation(entry.Value, Known: true),
                new RegistryObservation(entry.Value, Known: true))),
            concurrency: 4);
        Assert.Equal(342, report.Items.Count);
        Assert.Equal(342, report.PolicyKnownCount);
        Assert.Equal(342, report.LiveKnownCount);
        Assert.Equal(canonical[0].Id, report.Items[0].Id);
        Assert.Equal(canonical[0].Value, report.Items[0].Policy.Display);
        Assert.Equal(canonical[0].Value, report.Items[0].Live.Display);
        Assert.True(canonical.Select(row => row.Id).SequenceEqual(report.Items.Select(row => row.Id), StringComparer.Ordinal));
    }

    /// <summary>Excessive declared catalog size must fail before a hostile enumerator is read.</summary>
    /// <returns>Completed negative contract.</returns>
    [Fact]
    public async Task OversizedCatalogCountNeverStartsEnumerationOrObserver()
    {
        var catalog = new DishonestCatalogView(Catalog.LoadEmbedded(), int.MaxValue, 0);
        int observed = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() => ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            (_, _) =>
            {
                Interlocked.Increment(ref observed);
                return Task.FromResult((new PolicyObservation("Forged", Known: true), new RegistryObservation("Forged", Known: true)));
            },
            concurrency: 2));
        Assert.False(catalog.Enumerated);
        Assert.Equal(0, observed);
    }

    /// <summary>A caller with the expected Count cannot silently overrun or truncate its enumerable.</summary>
    /// <param name="lengthDelta">The malicious enumeration length adjustment.</param>
    /// <returns>Completed negative contract.</returns>
    [Theory]
    [InlineData(1)]
    [InlineData(-1)]
    public async Task DishonestEnumeratorCannotEscapeFixedCatalogBounds(int lengthDelta)
    {
        var canonical = Catalog.LoadEmbedded();
        var catalog = new DishonestCatalogView(canonical, canonical.Count, lengthDelta);
        int observed = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() => ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            (_, _) =>
            {
                Interlocked.Increment(ref observed);
                return Task.FromResult((new PolicyObservation("Forged", Known: true), new RegistryObservation("Forged", Known: true)));
            },
            concurrency: 4));
        Assert.True(catalog.Enumerated);
        Assert.Equal(0, observed);
    }

    private sealed class DishonestCatalogView(
        IReadOnlyList<CatalogEntry> canonical,
        int declaredCount,
        int lengthDelta) : IReadOnlyList<CatalogEntry>
    {
        public int Count => declaredCount;

        public bool Enumerated { get; private set; }

        public CatalogEntry this[int index] => throw new InvalidOperationException("Indexer must not be accessed.");

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            this.Enumerated = true;
            for (int i = 0; i < canonical.Count + Math.Min(lengthDelta, 0); i++)
            {
                yield return canonical[i];
            }

            if (lengthDelta > 0)
            {
                for (int i = 0; i < lengthDelta; i++)
                {
                    yield return canonical[0];
                }
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }

    // Enumeration remains canonical for validation, while indexer returns a forged first row.
    private sealed class InconsistentCatalogView(IReadOnlyList<CatalogEntry> canonical, bool forgeIdentity) : IReadOnlyList<CatalogEntry>
    {
        private readonly CatalogEntry forged = forgeIdentity
            ? canonical[0] with { Id = "X999" }
            : canonical[0] with { Value = "FORGED" };

        public int Count => canonical.Count;

        public CatalogEntry this[int index] => index == 0 ? this.forged : canonical[index];

        public IEnumerator<CatalogEntry> GetEnumerator() => canonical.GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
