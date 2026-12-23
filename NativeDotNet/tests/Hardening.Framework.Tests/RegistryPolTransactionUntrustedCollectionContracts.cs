// <copyright file="RegistryPolTransactionUntrustedCollectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Read-only Registry.pol transaction rehearsals reject unbounded caller-owned scope input.</summary>
public sealed class RegistryPolTransactionUntrustedCollectionContracts
{
    /// <summary>Collection Count lies cannot drive excess enumeration or allocate unbounded journal entries.</summary>
    [Fact]
    public void RehearsalStopsAnOversizedEnumeratorBeforeCreatingJournalCaptures()
    {
        var entries = new HostileSelection(1, 8000);
        var exception = Assert.Throws<InvalidDataException>(() => RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(), entries, "Computer", Guid.NewGuid()));
        Assert.Equal("Invalid registry selection population or scope.", exception.Message);
        Assert.InRange(entries.Enumerated, 1, 288);
        Assert.Equal(0, entries.IndexReads);
    }

    /// <summary>A forged Count mismatch is not accepted as a durable operation scope.</summary>
    [Fact]
    public void RehearsalRejectsDeclaredAndObservedCountMismatch()
    {
        var entries = new HostileSelection(1, 2);
        var exception = Assert.Throws<InvalidDataException>(() => RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(), entries, "Computer", Guid.NewGuid()));
        Assert.Equal("Registry selection count does not match enumerated controls.", exception.Message);
    }

    /// <summary>A canonical two-entry proposal still provides identical in-memory evidence with no writes.</summary>
    [Fact]
    public void CanonicalRehearsalPreservesTheExistingReadOnlyContract()
    {
        var entries = new HostileSelection(2, 2);
        var transaction = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), entries, "Computer", Guid.NewGuid());
        Assert.Equal(2, transaction.CapturedJournal.Steps.Count);
        Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        Assert.Equal(EmptyPolicy(), transaction.CopyCapturedPolicy());
        Assert.NotEqual(transaction.CopyCapturedPolicy(), transaction.CopyFinalCandidate());
        Assert.Equal(0, entries.IndexReads);
    }

    private static byte[] EmptyPolicy() => [80, 82, 101, 103, 1, 0, 0, 0];

    private sealed class HostileSelection(int declared, int actual) : IReadOnlyList<CatalogEntry>
    {
        public int Enumerated { get; private set; }

        public int IndexReads { get; private set; }

        public int Count => declared;

        public CatalogEntry this[int index]
        {
            get
            {
                this.IndexReads++;
                throw new NotSupportedException("Untrusted indexer.");
            }
        }

        public IEnumerator<CatalogEntry> GetEnumerator() => this.Enumerate().GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CatalogEntry> Enumerate()
        {
            CatalogEntry[] candidates = Catalog.LoadEmbedded()
                .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) && string.Equals(row.Scope, "Computer", StringComparison.Ordinal))
                .Take(2)
                .ToArray();
            for (int index = 0; index < actual; index++)
            {
                this.Enumerated++;
                yield return candidates[index % candidates.Length];
            }
        }
    }
}
