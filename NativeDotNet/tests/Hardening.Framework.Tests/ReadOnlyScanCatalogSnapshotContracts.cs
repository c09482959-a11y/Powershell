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
