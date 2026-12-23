// <copyright file="AuditCatalogSnapshotBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Adversarial exact-catalog audit admission must use one bounded snapshot.</summary>
public sealed class AuditCatalogSnapshotBoundaryContracts
{
    private static readonly CatalogEntry[] Original = Catalog.LoadEmbedded().ToArray();

    private enum EnumerationMode
    {
        Exact,
        OneExtra,
        OneMissing,
        Throws,
    }

    /// <summary>Untrusted lists may expose a valid first enumeration and a hostile later enumeration.</summary>
    [Fact]
    public void ExactCatalogIsEnumeratedExactlyOnceWithoutUntrustedIndexer()
    {
        var catalog = new CountingList(Original, EnumerationMode.Exact);
        var (native, report) = OriginalEvidence();
        var reconciled = AuditReportReader.Reconcile(catalog, native, report);
        Assert.Equal(native.Count, reconciled.Count);
        Assert.Equal(1, catalog.EnumerationCount);
        Assert.All(reconciled.Values, observed => Assert.True(observed.Known));
    }

    /// <summary>A malicious enumerator must not supply a 343rd catalog entry.</summary>
    [Fact]
    public void Reported342ElementsWithExtraYieldAreRejectedAtBoundedLimit()
    {
        var catalog = new CountingList(Original, EnumerationMode.OneExtra);
        var (native, report) = OriginalEvidence();
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Reconcile(catalog, native, report));
        Assert.Equal(1, catalog.EnumerationCount);
        Assert.Equal(Original.Length + 1, catalog.Emitted);
    }

    /// <summary>A short enumeration contradicting the reported exact catalog count is invalid.</summary>
    [Fact]
    public void Reported342ElementsWithShortEnumerationAreRejected()
    {
        var catalog = new CountingList(Original, EnumerationMode.OneMissing);
        var (native, report) = OriginalEvidence();
        Assert.Throws<InvalidDataException>(() => AuditReportReader.Reconcile(catalog, native, report));
        Assert.Equal(1, catalog.EnumerationCount);
    }

    /// <summary>Hostile enumerator failures produce a nonauthorizing catalog diagnostic.</summary>
    [Fact]
    public void UntrustedCatalogEnumeratorFaultIsNormalizedToInvalidData()
    {
        var catalog = new CountingList(Original, EnumerationMode.Throws);
        var (native, report) = OriginalEvidence();
        var failure = Assert.Throws<InvalidDataException>(
            () => AuditReportReader.Reconcile(catalog, native, report));
        Assert.IsType<InvalidOperationException>(failure.InnerException);
        Assert.Equal(1, catalog.EnumerationCount);
    }

    private static (Dictionary<string, PolicyObservation> Native, Dictionary<Guid, string> Report) OriginalEvidence()
    {
        var audit = Original.Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        return (
            audit.ToDictionary(r => r.Id, _ => new PolicyObservation("1", Known: true), StringComparer.Ordinal),
            audit.ToDictionary(r => Guid.Parse(r.Key), _ => "1"));
    }

    private sealed class CountingList : IReadOnlyList<CatalogEntry>
    {
        private readonly CatalogEntry[] entries;
        private readonly EnumerationMode mode;

        internal CountingList(CatalogEntry[] entries, EnumerationMode mode)
        {
            this.entries = entries;
            this.mode = mode;
        }

        public int Count => this.entries.Length;

        internal int EnumerationCount { get; private set; }

        internal int Emitted { get; private set; }

        public CatalogEntry this[int index] => throw new InvalidOperationException("Untrusted catalog indexer was invoked.");

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            this.EnumerationCount++;
            if (this.EnumerationCount > 1 || this.mode == EnumerationMode.Throws)
            {
                throw new InvalidOperationException("Untrusted audit source enumerator changed.");
            }

            return this.Enumerate().GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CatalogEntry> Enumerate()
        {
            int limit = this.entries.Length - (this.mode == EnumerationMode.OneMissing ? 1 : 0);
            for (int i = 0; i < limit; i++)
            {
                this.Emitted++;
                yield return this.entries[i];
            }

            if (this.mode == EnumerationMode.OneExtra)
            {
                this.Emitted++;
                yield return this.entries[0];
            }
        }
    }
}
