// <copyright file="ManagedIdJournalBoundedSnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Hostile caller-owned collections must be bounded before any managed-ID serialization.</summary>
public sealed class ManagedIdJournalBoundedSnapshotContracts
{
    private const string LimitMessage = "Managed-ID journal identity count exceeds the catalog.";
    private const string MismatchMessage = "Managed-ID journal identity count does not match enumerated identities.";

    /// <summary>A malicious Count of one cannot trigger unbounded enumeration or allocation.</summary>
    /// <param name="inRequested">Test input for the documented contract.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OversizedEnumeratorStopsAtCatalogBoundary(bool inRequested)
    {
        var input = new HostileList(declared: 1, actual: 20_000);
        var state = new ManagedIdJournal(
            Guid.NewGuid(),
            1,
            inRequested ? "Prepared" : "Idle",
            inRequested ? Catalog.LoadEmbedded().Select(row => row.Id).ToArray() : input,
            inRequested ? input : Array.Empty<string>());
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal(LimitMessage, error.Message);
        Assert.InRange(input.Enumerated, 1, 343);
        Assert.Equal(0, input.IndexReads);
    }

    /// <summary>Count under-reporting a short enumeration is never accepted as an honest journal.</summary>
    /// <param name="declared">The declared input provided to DeclaredCountMustEqualActualEnumeration for isolated contract validation.</param>
    /// <param name="actual">The actual input provided to DeclaredCountMustEqualActualEnumeration for isolated contract validation.</param>
    [Theory]
    [InlineData(1, 2)]
    [InlineData(2, 1)]
    [InlineData(0, 1)]
    public void DeclaredCountMustEqualActualEnumeration(int declared, int actual)
    {
        var input = new HostileList(declared, actual);
        var state = new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", input, Array.Empty<string>());
        var error = Assert.Throws<InvalidDataException>(() => ManagedIdJournalCodec.Encode(state));
        Assert.Equal(MismatchMessage, error.Message);
        Assert.Equal(0, input.IndexReads);
    }

    /// <summary>Negative caller Count is a hard bound violation, not an allocation hint.</summary>
    [Fact]
    public void NegativeDeclaredCountFailsBeforeEnumeration()
    {
        var input = new HostileList(declared: -1, actual: 2);
        var error = Assert.Throws<InvalidDataException>(() =>
            ManagedIdJournalCodec.Encode(new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", input, Array.Empty<string>())));
        Assert.Equal(LimitMessage, error.Message);
        Assert.Equal(0, input.Enumerated);
    }

    /// <summary>Concurrent Count changes cannot certify a different set than the captured snapshot.</summary>
    [Fact]
    public void ChangingCountCannotBeAccepted()
    {
        var input = new HostileList(declared: 2, actual: 2, changedCount: 1);
        var error = Assert.Throws<InvalidDataException>(() =>
            ManagedIdJournalCodec.Encode(new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", input, Array.Empty<string>())));
        Assert.Equal(MismatchMessage, error.Message);
    }

    /// <summary>Broken enumeration fails as a controlled invalid-data diagnostic.</summary>
    [Fact]
    public void BrokenEnumeratorFailsClosed()
    {
        var input = new HostileList(declared: 2, actual: 2, throwOnElement: 1);
        var error = Assert.Throws<InvalidDataException>(() =>
            ManagedIdJournalCodec.Encode(new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", input, Array.Empty<string>())));
        Assert.Equal("Managed-ID journal identity list could not be inspected.", error.Message);
        Assert.IsType<InvalidOperationException>(error.InnerException);
    }

    /// <summary>Malformed Count access cannot cause a policy authorization or silent fallback.</summary>
    [Fact]
    public void BrokenCountFailsClosed()
    {
        var input = new HostileList(declared: 1, actual: 1, throwOnCount: true);
        var error = Assert.Throws<InvalidDataException>(() =>
            ManagedIdJournalCodec.Encode(new ManagedIdJournal(Guid.NewGuid(), 1, "Idle", input, Array.Empty<string>())));
        Assert.Equal("Managed-ID journal identity list could not be inspected.", error.Message);
        Assert.IsType<InvalidOperationException>(error.InnerException);
    }

    /// <summary>Honest empty lists and a two-ID canonical list still round-trip unchanged.</summary>
    [Fact]
    public void HonestCanonicalSnapshotPreservesExistingEncoding()
    {
        var ids = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();
        var valid = new HostileList(declared: 2, actual: 2);
        byte[] encoded = ManagedIdJournalCodec.Encode(new ManagedIdJournal(
            Guid.NewGuid(), 4, "Idle", valid, Array.Empty<string>()));
        ManagedIdJournal result = ManagedIdJournalCodec.Decode(encoded);
        Assert.Equal(ids, result.ManagedIds);
        Assert.Empty(result.RequestedIds);
        Assert.Equal(0, valid.IndexReads);
    }

    private sealed class HostileList(
        int declared,
        int actual,
        int? changedCount = null,
        int? throwOnElement = null,
        bool throwOnCount = false) : IReadOnlyList<string>
    {
        private readonly bool failOnCount = throwOnCount;
        private int countReads;

        public int Enumerated { get; private set; }

        public int IndexReads { get; private set; }

        public int Count
        {
            get
            {
                if (this.failOnCount)
                {
                    throw new InvalidOperationException("Injected hostile Count.");
                }

                return ++this.countReads == 1 ? declared : changedCount ?? declared;
            }
        }

        public string this[int index]
        {
            get
            {
                this.IndexReads++;
                throw new NotSupportedException("Indexer is not an admitted trust path.");
            }
        }

        public IEnumerator<string> GetEnumerator() => this.Enumerate().GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<string> Enumerate()
        {
            string[] ids = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();
            for (int index = 0; index < actual; index++)
            {
                if (throwOnElement == index)
                {
                    throw new InvalidOperationException("Injected enumeration failure.");
                }

                this.Enumerated++;
                yield return ids[index % ids.Length];
            }
        }
    }
}
