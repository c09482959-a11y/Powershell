// <copyright file="ManagedResetSelectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Xunit;

/// <summary>REV008 guarded selected-reset scope contracts without native policy mutations.</summary>
public sealed class ManagedResetSelectionContracts
{
    /// <summary>An explicitly selected managed subset cannot include unselected managed or unmanaged controls.</summary>
    [Fact]
    public void SelectedResetScopeIsExactAndUsesCanonicalOrder()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal)
        {
            catalog[5].Id, catalog[1].Id, catalog[9].Id,
        };
        var selected = new HashSet<string>(StringComparer.Ordinal) { catalog[9].Id, catalog[1].Id };
        var scoped = DefaultResetMapping.ForManagedSelection(catalog, managed, selected);
        Assert.Equal(new[] { catalog[1].Id, catalog[9].Id }, scoped.Select(x => x.Control.Id), StringComparer.Ordinal);
        Assert.All(scoped, x => Assert.False(x.CanReset));
        Assert.All(scoped, x => Assert.Null(x.VerifiedDefaultPolicyState));
        Assert.All(scoped, x => Assert.Null(x.VerifiedDefaultEffectiveState));
    }

    /// <summary>An empty explicit selection never implicitly means reset the whole catalog or managed set.</summary>
    [Fact]
    public void EmptySelectionProducesNoResetTargets()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        IReadOnlySet<string> selected = new HashSet<string>(StringComparer.Ordinal);
        Assert.Empty(DefaultResetMapping.ForManagedSelection(catalog, managed, selected));
    }

    /// <summary>A canonical but not managed ID cannot be included in selected-reset scope.</summary>
    [Fact]
    public void SelectingAnUnmanagedCanonicalControlFailsClosed()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var selected = new HashSet<string>(StringComparer.Ordinal) { catalog[1].Id };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, selected));
    }

    /// <summary>Unknown, malformed and differently cased selected IDs cannot pass the canonical check.</summary>
    /// <param name="identity">The invalid or noncanonical policy identity.</param>
    [Theory]
    [InlineData("X999")]
    [InlineData("r001")]
    [InlineData("")]
    public void UnknownSelectionFailsClosed(string identity)
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var selected = new HashSet<string>(StringComparer.Ordinal) { identity };
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, selected));
    }

    /// <summary>An invalid protected managed set still blocks an empty selection, not just requested IDs.</summary>
    [Fact]
    public void UnknownManagedIdentityCannotBeHiddenByEmptySelection()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { "X999" };
        IReadOnlySet<string> selected = new HashSet<string>(StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, selected));
    }

    /// <summary>Changed canonical policy values are forbidden even with no requested targets.</summary>
    [Fact]
    public void AlteredCatalogCannotProduceASelectedResetScope()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = catalog[0] with { Value = "FORGED" };
        IReadOnlySet<string> managed = new HashSet<string>(StringComparer.Ordinal);
        IReadOnlySet<string> selected = new HashSet<string>(StringComparer.Ordinal);
        Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, selected));
    }

    /// <summary>Missing caller inputs are rejected before computing any policy scope.</summary>
    [Fact]
    public void NullSelectedIdentitySetIsRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        Assert.Throws<ArgumentNullException>(() => DefaultResetMapping.ForManagedSelection(catalog, managed, null!));
    }
}
