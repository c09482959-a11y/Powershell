// <copyright file="QualificationCatalogBoundedEnumerationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Qualification projections must bound untrusted enumerations without authorizing policies.</summary>
public sealed class QualificationCatalogBoundedEnumerationContracts
{
    /// <summary>A dishonest 342-record Count must not permit surplus enumeration.</summary>
    /// <param name="path">The qualification projection entrypoint.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void StopsAtFirstSurplusRecord(int path)
    {
        var catalog = Catalog.LoadEmbedded();
        var source = new AdversarialCatalog(catalog, catalog.Count, 400);
        var error = Assert.Throws<InvalidDataException>(() => Project(path, source));
        Assert.Equal("REV005 qualification projection requires the exact original catalog.", error.Message);
        Assert.Equal(catalog.Count + 1, source.ItemsVisited);
    }

    /// <summary>Oversized declared counts are rejected before enumerating untrusted contents.</summary>
    /// <param name="path">The qualification projection entrypoint.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void RejectsOverlongDeclaredCountWithoutReadingRows(int path)
    {
        var catalog = Catalog.LoadEmbedded();
        var source = new AdversarialCatalog(catalog, 1_000_000, 400);
        var error = Assert.Throws<InvalidDataException>(() => Project(path, source));
        Assert.Equal("REV005 qualification projection requires the exact original catalog.", error.Message);
        Assert.Equal(0, source.ItemsVisited);
    }

    /// <summary>A premature end cannot be misreported as a complete, admitted catalog.</summary>
    /// <param name="path">The qualification projection entrypoint.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void RejectsTruncatedEnumeration(int path)
    {
        var catalog = Catalog.LoadEmbedded();
        var source = new AdversarialCatalog(catalog, catalog.Count, catalog.Count - 1);
        var error = Assert.Throws<InvalidDataException>(() => Project(path, source));
        Assert.Equal("REV005 qualification projection requires the exact original catalog.", error.Message);
        Assert.Equal(catalog.Count - 1, source.ItemsVisited);
    }

    /// <summary>The unchanged 342-record catalog still yields only pending, unqualified identities.</summary>
    [Fact]
    public void CanonicalQualificationProjectionRemainsFailClosed()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Empty(RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, 26300));
        var pending = RuleQualificationRegistry.Nonqualified(catalog);
        Assert.Equal(catalog.Count, pending.Count);
        for (int index = 0; index < pending.Count; index++)
        {
            Assert.Same(catalog[index], pending[index]);
            Assert.False(RuleQualificationRegistry.Inspect(pending[index]).CanSelect);
        }
    }

    private static void Project(int path, IReadOnlyList<CatalogEntry> catalog)
    {
        switch (path)
        {
            case 0:
                _ = RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, 26300);
                break;
            case 1:
                _ = RuleQualificationRegistry.Nonqualified(catalog);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(path));
        }
    }

    private sealed class AdversarialCatalog(IReadOnlyList<CatalogEntry> original, int claimedCount, int yieldedCount)
        : IReadOnlyList<CatalogEntry>
    {
        public int Count => claimedCount;

        public int ItemsVisited { get; private set; }

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            for (int index = 0; index < yieldedCount; index++)
            {
                this.ItemsVisited++;
                yield return original[index % original.Count];
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
