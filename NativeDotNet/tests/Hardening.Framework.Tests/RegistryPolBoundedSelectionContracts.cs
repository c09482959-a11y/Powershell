// <copyright file="RegistryPolBoundedSelectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Adversarial read-only Registry.pol selection sources are bounded before materialization.</summary>
public sealed class RegistryPolBoundedSelectionContracts
{
    private const string PopulationError = "Invalid registry selection population or scope.";
    private const string CountError = "Registry selection count does not match enumerated controls.";

    /// <summary>Dishonest selections cannot force the candidate encoder to read unlimited entries.</summary>
    /// <param name="compose">Test input for the documented contract.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnUnboundedSelectionStopsAtTheOriginalRegistryCatalogCap(bool compose)
    {
        var input = new HostileSelection(1, 8000);
        var exception = Assert.Throws<InvalidDataException>(() => compose
            ? RegistryPolPreservationInspector.ComposeCandidate(EmptyPolicy(), input, "Computer")
            : RegistryPolCandidateEncoder.Encode(input, "Computer"));
        Assert.Equal(PopulationError, exception.Message);
        Assert.InRange(input.Enumerated, 1, 288);
        Assert.Equal(0, input.IndexReads);
    }

    /// <summary>Both declared and enumerated scope counts must match for an admission snapshot.</summary>
    /// <param name="declared">The declared input provided to CountDisagreementIsRejected for isolated contract validation.</param>
    /// <param name="actual">The actual input provided to CountDisagreementIsRejected for isolated contract validation.</param>
    [Theory]
    [InlineData(1, 2)]
    [InlineData(2, 1)]
    public void CountDisagreementIsRejected(int declared, int actual)
    {
        var input = new HostileSelection(declared, actual);
        var error = Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(input, "Computer"));
        Assert.Equal(CountError, error.Message);
    }

    /// <summary>Invalid reported bounds are rejected before reading any adversarial enumerator.</summary>
    /// <param name="count">Test input for the documented contract.</param>
    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(10000)]
    public void InvalidReportedCountFailsBeforeEnumeration(int count)
    {
        var input = new HostileSelection(count, 20);
        var error = Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(input, "Computer"));
        Assert.Equal(PopulationError, error.Message);
        Assert.Equal(0, input.Enumerated);
    }

    /// <summary>A caller that changes its Count during inspection cannot certify another scope.</summary>
    [Fact]
    public void MutableCountFailsClosed()
    {
        var input = new HostileSelection(2, 2, changedCount: 1);
        var error = Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(input, "Computer"));
        Assert.Equal(CountError, error.Message);
    }

    /// <summary>Broken Count and enumerator members are converted to consistent denial diagnostics.</summary>
    /// <param name="badCount">Test input for the documented contract.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void BrokenCollectionFailsClosed(bool badCount)
    {
        var input = new HostileSelection(2, 2, throwOnCount: badCount, throwOnElement: badCount ? null : 1);
        var error = Assert.Throws<InvalidDataException>(() => RegistryPolCandidateEncoder.Encode(input, "Computer"));
        Assert.Equal("Registry selection could not be inspected.", error.Message);
        Assert.IsType<InvalidOperationException>(error.InnerException);
    }

    /// <summary>Legitimate selected controls keep their binary representation with no filesystem mutation.</summary>
    [Fact]
    public void CanonicalTwoRuleCandidateRemainsByteStable()
    {
        var selected = new HostileSelection(2, 2);
        byte[] policy = RegistryPolCandidateEncoder.Encode(selected, "Computer");
        byte[] composed = RegistryPolPreservationInspector.ComposeCandidate(EmptyPolicy(), selected, "Computer");
        Assert.Equal(policy, composed);
        Assert.True(RegistryPolPreservationInspector.Inspect(EmptyPolicy(), composed, selected, "Computer").StructurallyPreserves);
        Assert.Equal(0, selected.IndexReads);
    }

    /// <summary>A null caller selection must fail with the original argument contract.</summary>
    [Fact]
    public void NullSelectionThrowsAtTheExplicitTrustBoundary()
    {
        Assert.Throws<ArgumentNullException>(() => RegistryPolicySelectionSnapshot.Capture(null!));
    }

    /// <summary>The exact full original 287-rule Registry population is within the snapshot limit.</summary>
    [Fact]
    public void ExactlyTheCanonicalRegistryPopulationIsAcceptedWithoutOvershoot()
    {
        CatalogEntry[] original = Catalog.LoadEmbedded().Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal)).ToArray();
        Assert.Equal(287, original.Length);
        CatalogEntry[] captured = RegistryPolicySelectionSnapshot.Capture(original);
        Assert.Equal(original.Select(row => row.Id), captured.Select(row => row.Id), StringComparer.Ordinal);
        Assert.Equal(original.Length, captured.Length);
    }

    private static byte[] EmptyPolicy() => [80, 82, 101, 103, 1, 0, 0, 0];

    private sealed class HostileSelection(
        int declared,
        int actual,
        int? changedCount = null,
        int? throwOnElement = null,
        bool throwOnCount = false) : IReadOnlyList<CatalogEntry>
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

        public CatalogEntry this[int index]
        {
            get
            {
                this.IndexReads++;
                throw new NotSupportedException("Indexer cannot be trusted.");
            }
        }

        public IEnumerator<CatalogEntry> GetEnumerator() => this.Enumerate().GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CatalogEntry> Enumerate()
        {
            CatalogEntry[] canonical = Catalog.LoadEmbedded()
                .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) && string.Equals(row.Scope, "Computer", StringComparison.Ordinal))
                .Take(2)
                .ToArray();
            Assert.Equal(2, canonical.Length);
            for (int index = 0; index < actual; index++)
            {
                if (throwOnElement == index)
                {
                    throw new InvalidOperationException("Injected hostile enumeration.");
                }

                this.Enumerated++;
                yield return canonical[index % canonical.Length];
            }
        }
    }
}
