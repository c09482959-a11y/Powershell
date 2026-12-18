// <copyright file="DefaultResetScopeBoundaries.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only reset-scope tests that preserve the original 342-policy safety boundary.</summary>
public sealed class DefaultResetScopeBoundaries
{
    /// <summary>A managed subset never expands to all controls or follows caller insertion order.</summary>
    [Fact]
    public void DisjointManagedSubsetPreservesCanonicalCatalogOrder()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal)
        {
            catalog[^1].Id,
            catalog[5].Id,
            catalog[0].Id,
        };
        var result = DefaultResetMapping.ForManaged(catalog, managed);
        Assert.True(new[] { catalog[0].Id, catalog[5].Id, catalog[^1].Id }.SequenceEqual(result.Select(row => row.Control.Id), StringComparer.Ordinal));
        Assert.All(result, row =>
        {
            Assert.False(row.CanReset);
            Assert.Null(row.VerifiedDefaultPolicyState);
            Assert.Null(row.VerifiedDefaultEffectiveState);
        });
    }

    /// <summary>No independent managed records means no reset scope.</summary>
    [Fact]
    public void EmptyManagedSetProducesNoResetCandidates()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal);
        Assert.Empty(DefaultResetMapping.ForManaged(catalog, managed));
    }

    /// <summary>Catalog identities are exact and cannot be silently normalized.</summary>
    [Fact]
    public void CaseVariantOfOriginalIdentityIsRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        string original = catalog[0].Id;
        Assert.StartsWith("R", original, StringComparison.Ordinal);
        string altered = "r" + original[1..];
        Assert.False(string.Equals(original, altered, StringComparison.Ordinal));
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal) { altered };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, managed));
    }

    /// <summary>Every original policy remains unqualified even if a caller marks the entire catalog managed.</summary>
    [Fact]
    public void FullManagedScopeNeverAuthorizesReset()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> managed = catalog.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        var result = DefaultResetMapping.ForManaged(catalog, managed);
        Assert.Equal(342, result.Count);
        for (int i = 0; i < catalog.Count; i++)
        {
            Assert.Same(catalog[i], result[i].Control);
            Assert.False(result[i].CanReset);
            Assert.Null(result[i].VerifiedDefaultPolicyState);
            Assert.Null(result[i].VerifiedDefaultEffectiveState);
        }
    }

    /// <summary>Duplicate original identities cannot be treated as a canonical reset catalog.</summary>
    [Fact]
    public void DuplicatedCatalogIdentityIsRejectedEvenWithEmptyScope()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[1] = catalog[0];
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, managed));
    }

    /// <summary>A managed identity cannot authorize a modified catalog value.</summary>
    [Fact]
    public void ForgedCatalogValueIsRejectedForManagedSubset()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[2] = catalog[2] with { Value = "FORGED" };
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal) { catalog[2].Id };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, managed));
    }
}
