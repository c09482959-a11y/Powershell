// <copyright file="RegistrySelectionSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Threading;
using Xunit;

/// <summary>Registry policy candidate construction must bind validation to the exact selected controls used later.</summary>
public sealed class RegistrySelectionSnapshotContracts
{
    private static readonly CatalogEntry Original = Catalog.LoadEmbedded()
        .First(row => string.Equals(row.Id, "R001", StringComparison.Ordinal));

    /// <summary>A candidate writer must not serialize an altered second view of a previously validated selection.</summary>
    [Fact]
    public void EncoderRejectsInconsistentSecondSelectionView()
    {
        var canonical = RegistryPolCandidateEncoder.Encode([Original], "Computer");
        IReadOnlyList<CatalogEntry> shifting = new DriftingSelection(Original, trustedEnumerations: 1);
        var proposed = RegistryPolCandidateEncoder.Encode(shifting, "Computer");
        Assert.Equal(canonical, proposed);
    }

    /// <summary>A rehearsal must use the same selected record for validation, per-step capture and final preservation inspection.</summary>
    [Fact]
    public void TransactionRehearsalUsesSingleValidatedSelection()
    {
        IReadOnlyList<CatalogEntry> shifting = new DriftingSelection(Original, trustedEnumerations: 2);
        byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];
        var rehearsal = RegistryPolTransactionRehearsal.Create(original, shifting, "Computer", Guid.NewGuid());
        Assert.Equal(RegistryPolCandidateEncoder.Encode([Original], "Computer"), rehearsal.CopyFinalCandidate());
        Assert.Equal(Original.Id, Assert.Single(rehearsal.CapturedJournal.Steps).Id);
        Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
    }

    // An IReadOnlyList can give inconsistent enumerations even if Count and indexer are stable.
    private sealed class DriftingSelection(CatalogEntry original, int trustedEnumerations) : IReadOnlyList<CatalogEntry>
    {
        private readonly CatalogEntry[] canonical = [original];
        private readonly CatalogEntry[] forged = [original with { Value = "DWORD:4294967295" }];
        private int enumerations;

        public int Count => this.canonical.Length;

        public CatalogEntry this[int index] => this.canonical[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            var entries = Interlocked.Increment(ref this.enumerations) <= trustedEnumerations
                ? this.canonical
                : this.forged;
            return ((IEnumerable<CatalogEntry>)entries).GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
