// <copyright file="RecoveryJournalBoundedCaptureContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Caller-owned recovery capture/catalog enumeration must be bounded before materialization.</summary>
public sealed class RecoveryJournalBoundedCaptureContracts
{
    private const string PopulationFailure = "Invalid capture population.";
    private const string CatalogFailure = "Recovery capture catalog does not match the admitted embedded resource.";

    /// <summary>Long untrusted step enumerators cannot allocate beyond catalog size.</summary>
    [Fact]
    public void LongStepEnumeratorStopsAtCanonicalCatalogLimit()
    {
        var malicious = new CountingSteps(100_000);
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, malicious, Catalog.LoadEmbedded()));
        Assert.Equal(PopulationFailure, failure.Message);
        Assert.InRange(malicious.Enumerated, 1, 343);
    }

    /// <summary>A declared population of 342 cannot conceal thousands of actual catalog entries.</summary>
    [Fact]
    public void DishonestCatalogCountStopsAtCanonicalBoundary()
    {
        var malicious = new DishonestCatalog(declared: 342, actual: 100_000);
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), malicious));
        Assert.Equal(CatalogFailure, failure.Message);
        Assert.InRange(malicious.Enumerated, 1, 343);
        Assert.Equal(0, malicious.IndexReads);
    }

    /// <summary>A short catalog with a dishonest declared Count cannot substitute for the real catalog.</summary>
    [Fact]
    public void UnderEnumeratedCatalogFailsBeforeCapture()
    {
        var malicious = new DishonestCatalog(declared: 342, actual: 1);
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), malicious));
        Assert.Equal(CatalogFailure, failure.Message);
    }

    /// <summary>Untrusted Count disagreement must not change accepted catalog semantics.</summary>
    [Fact]
    public void CatalogCountChangingDuringReadFails()
    {
        var malicious = new DishonestCatalog(declared: 342, actual: 342, laterCount: 1);
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), malicious));
        Assert.Equal(CatalogFailure, failure.Message);
    }

    /// <summary>A broken catalog iterator becomes an explicit denied capture.</summary>
    [Fact]
    public void BrokenCatalogIteratorFailsClosed()
    {
        var malicious = new DishonestCatalog(declared: 342, actual: 342, throwAt: 2);
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), malicious));
        Assert.Equal(CatalogFailure, failure.Message);
        Assert.IsType<InvalidOperationException>(failure.InnerException);
    }

    /// <summary>A broken step iterator becomes a deterministic invalid capture.</summary>
    [Fact]
    public void BrokenStepIteratorFailsClosed()
    {
        var malicious = new CountingSteps(4, throwAt: 1);
        var failure = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, malicious, Catalog.LoadEmbedded()));
        Assert.Equal(PopulationFailure, failure.Message);
        Assert.IsType<InvalidOperationException>(failure.InnerException);
    }

    /// <summary>Existing valid captures preserve two-step order and phase with an unmodified catalog.</summary>
    [Fact]
    public void ValidCanonicalCaptureRemainsUnchanged()
    {
        var source = ValidSteps();
        RecoveryJournal result = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, source, Catalog.LoadEmbedded());
        Assert.Equal(2, result.Steps.Count);
        Assert.Equal(source.Select(row => row.Id), result.Steps.Select(row => row.Id), StringComparer.Ordinal);
        Assert.All(result.Steps, row => Assert.Equal(StepPhase.Captured, row.Phase));
        Assert.False(result.Committed);
        Assert.False(result.RequiresReconciliation);
    }

    /// <summary>Catalog order-independent membership checking remains backward compatible.</summary>
    [Fact]
    public void ReversedCanonicalCatalogRemainsAValidReadOnlyReference()
    {
        var reordered = Catalog.LoadEmbedded().Reverse().ToArray();
        RecoveryJournal journal = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), reordered);
        Assert.Equal(2, journal.Steps.Count);
        Assert.False(journal.Committed);
    }

    private static CapturedStep[] ValidSteps()
    {
        string[] ids = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();
        string prior = new('a', 64);
        string desired = new('b', 64);
        return [new(ids[0], prior, desired, StepPhase.Captured), new(ids[1], prior, desired, StepPhase.Captured)];
    }

    private sealed class CountingSteps(int total, int? throwAt = null) : IEnumerable<CapturedStep>
    {
        public int Enumerated { get; private set; }

        public IEnumerator<CapturedStep> GetEnumerator() => this.Generate().GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CapturedStep> Generate()
        {
            var source = ValidSteps();
            for (int index = 0; index < total; index++)
            {
                if (index == throwAt)
                {
                    throw new InvalidOperationException("Injected hostile step iterator.");
                }

                this.Enumerated++;
                yield return source[index % source.Length];
            }
        }
    }

    private sealed class DishonestCatalog(int declared, int actual, int? laterCount = null, int? throwAt = null)
        : IReadOnlyList<CatalogEntry>
    {
        private int countReads;

        public int Enumerated { get; private set; }

        public int IndexReads { get; private set; }

        public int Count => ++this.countReads == 1 ? declared : laterCount ?? declared;

        public CatalogEntry this[int index]
        {
            get
            {
                this.IndexReads++;
                throw new NotSupportedException("Untrusted catalog indexer.");
            }
        }

        public IEnumerator<CatalogEntry> GetEnumerator() => this.Generate().GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CatalogEntry> Generate()
        {
            var canonical = Catalog.LoadEmbedded();
            for (int index = 0; index < actual; index++)
            {
                if (index == throwAt)
                {
                    throw new InvalidOperationException("Injected hostile catalog iterator.");
                }

                this.Enumerated++;
                yield return canonical[index % canonical.Count];
            }
        }
    }
}
