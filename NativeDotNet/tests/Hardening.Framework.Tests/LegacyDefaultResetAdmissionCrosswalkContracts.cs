// <copyright file="LegacyDefaultResetAdmissionCrosswalkContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Source-derived legacy default-reset admission versus the safe native successor.</summary>
public sealed class LegacyDefaultResetAdmissionCrosswalkContracts
{
    // Original source: NativeDotNet/src/Hardening.Domain/DefaultResetAdmission.cs
    // Original SHA-256: 9e915950807584015540d3b9c3d56c74a16132cf8eeb6d84a2b70a657a4b9003
    private const string LegacyReason =
        "No independently qualified Windows-default reset mapping and verification evidence.";

    /// <summary>All original identities and the fail-closed disposition survive the conversion.</summary>
    [Fact]
    public void AllOriginalPolicyIdentitiesRemainVisibleAndNotResettable()
    {
        var catalog = Catalog.LoadEmbedded();
        var prior = OriginalReview(catalog);
        var modern = DefaultResetMapping.ForCatalog(catalog);
        Assert.Equal(342, prior.Count);
        Assert.Equal(prior.Count, modern.Count);
        Assert.Equal(prior.Select(row => row.PolicyId), modern.Select(row => row.Control.Id), StringComparer.Ordinal);
        for (int i = 0; i < prior.Count; i++)
        {
            Assert.False(prior[i].IsSelectable);
            Assert.Equal(LegacyReason, prior[i].Reason);
            Assert.False(modern[i].CanReset);
            Assert.Null(modern[i].VerifiedDefaultPolicyState);
            Assert.Null(modern[i].VerifiedDefaultEffectiveState);
        }
    }

    /// <summary>The old gate's denial and the new gate's disabled result agree on safety.</summary>
    /// <param name="id">Test input for the documented contract.</param>
    [Theory]
    [InlineData("R001")]
    [InlineData("R219")]
    [InlineData("L003")]
    public void PreviouslyBlockedKnownPolicyRemainsUnqualified(string id)
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Throws<InvalidOperationException>(() => OriginalRequireReset(catalog, [id]));
        var managed = new HashSet<string>(StringComparer.Ordinal) { id };
        var result = DefaultResetMapping.ForManagedSelection(catalog, managed, managed);
        var row = Assert.Single(result);
        Assert.Equal(id, row.Control.Id);
        Assert.False(row.CanReset);
    }

    /// <summary>The old unknown-ID failure cannot become a native policy reset scope.</summary>
    [Fact]
    public void UnknownPolicyIdentityRemainsRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Throws<InvalidDataException>(() => OriginalRequireReset(catalog, ["ZZZZ"]));
        var managed = new HashSet<string>(StringComparer.Ordinal) { "ZZZZ" };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManaged(catalog, managed));
    }

    /// <summary>The new explicit empty scope is safe, although the legacy gate denied all requests.</summary>
    [Fact]
    public void EmptySelectionDifferenceNeverEnablesPolicyMutation()
    {
        var catalog = Catalog.LoadEmbedded();
        Assert.Throws<InvalidOperationException>(() => OriginalRequireReset(catalog, []));
        Assert.Empty(DefaultResetMapping.ForManagedSelection(
            catalog,
            new HashSet<string>(StringComparer.Ordinal),
            new HashSet<string>(StringComparer.Ordinal)));
    }

    /// <summary>The successor adds strict original-catalog identity checking.</summary>
    [Fact]
    public void ForgedRowRejectedBySuccessorEvenWhenLegacyReviewListedIt()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = catalog[0] with { Value = "FORGED" };
        Assert.False(OriginalReview(catalog)[0].IsSelectable);
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForCatalog(catalog));
    }

    /// <summary>Both implementations reject a missing catalog before consulting policy state.</summary>
    [Fact]
    public void NullCatalogCannotEnterEitherAdmissionPath()
    {
        Assert.Throws<ArgumentNullException>(() => OriginalReview(null!));
        Assert.Throws<ArgumentNullException>(() => DefaultResetMapping.ForCatalog(null!));
    }

    /// <summary>Unknown and unowned selections cannot silently expand managed policy scope.</summary>
    [Fact]
    public void UnmanagedSelectionIsExplicitlyDeniedByNativeSuccessor()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var foreign = new HashSet<string>(StringComparer.Ordinal) { catalog[1].Id };
        Assert.Throws<InvalidDataException>(() =>
            DefaultResetMapping.ForManagedSelection(catalog, managed, foreign));
    }

    /// <summary>Every managed record remains disabled until individually reviewed defaults exist.</summary>
    [Fact]
    public void EvenMaximumKnownManagedScopeDoesNotEnableUnqualifiedReset()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = catalog.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        var result = DefaultResetMapping.ForManagedSelection(catalog, managed, managed);
        Assert.Equal(342, result.Count);
        Assert.All(result, row => Assert.False(row.CanReset));
    }

    private static System.Collections.ObjectModel.ReadOnlyCollection<LegacyDisposition> OriginalReview(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        return Array.AsReadOnly(catalog.Select(entry =>
            new LegacyDisposition(entry.Id, IsSelectable: false, LegacyReason)).ToArray());
    }

    private static void OriginalRequireReset(
        IReadOnlyList<CatalogEntry> catalog,
        IReadOnlyList<string> selectedPolicyIds)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(selectedPolicyIds);

        var catalogIds = catalog.Select(entry => entry.Id)
            .ToHashSet(StringComparer.Ordinal);
        foreach (var policyId in selectedPolicyIds)
        {
            if (!catalogIds.Contains(policyId))
            {
                throw new InvalidDataException("Request references an unknown policy.");
            }
        }

        throw new InvalidOperationException("Policy mutation blocked: " + LegacyReason);
    }

    private sealed record LegacyDisposition(string PolicyId, bool IsSelectable, string Reason);
}
