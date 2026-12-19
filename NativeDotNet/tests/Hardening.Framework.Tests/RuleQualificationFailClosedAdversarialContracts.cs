// <copyright file="RuleQualificationFailClosedAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Negative controls prove the unadmitted rule projection never accidentally grants policy authority.</summary>
public sealed class RuleQualificationFailClosedAdversarialContracts
{
    /// <summary>Untrusted null control must fail with the exact public API parameter name.</summary>
    [Fact]
    public void NullControlIsRejectedWithNamedPrecondition()
    {
        var failure = Assert.Throws<ArgumentNullException>(() => RuleQualificationRegistry.Inspect(null!));
        Assert.Equal("row", failure.ParamName);
    }

    /// <summary>Untrusted null catalogs cannot be substituted with an implicitly trusted default catalog.</summary>
    [Fact]
    public void NullCatalogIsRejectedByBothPublicProjectionMethods()
    {
        var selectionFailure = Assert.Throws<ArgumentNullException>(() =>
            RuleQualificationRegistry.ForPreset(null!, Preset.Maximal, 26300));
        var indexFailure = Assert.Throws<ArgumentNullException>(() =>
            RuleQualificationRegistry.Nonqualified(null!));
        Assert.Equal("catalog", selectionFailure.ParamName);
        Assert.Equal("catalog", indexFailure.ParamName);
    }

    /// <summary>Original controls retain the exact visibly pending status and remain completely unselectable.</summary>
    [Fact]
    public void CanonicalControlIsPendingButNeverAdmitted()
    {
        var control = Catalog.LoadEmbedded()[0];
        var result = RuleQualificationRegistry.Inspect(control);
        Assert.Equal("Pending individual qualification", result.Status);
        Assert.Equal(
            "Rule-specific primary-source review, independent approval, compatibility and isolated recovery evidence are pending.",
            result.Reason);
        Assert.False(result.CanSelect);
    }

    /// <summary>Malformed or forged identities are not accepted as original qualified catalog entries.</summary>
    /// <param name="invalidId">The rejected identity, including empty, unknown and case-aliased values.</param>
    [Theory]
    [InlineData("")]
    [InlineData("R999")]
    [InlineData("r001")]
    public void ForgedOrMissingControlIdentityIsUnadmittedWithExactReason(string invalidId)
    {
        var forged = Catalog.LoadEmbedded()[0] with { Id = invalidId };
        var result = RuleQualificationRegistry.Inspect(forged);
        Assert.Equal("Unadmitted original catalog identity", result.Status);
        Assert.Equal("The record does not match the canonical original catalog.", result.Reason);
        Assert.False(result.CanSelect);
    }

    /// <summary>A null identity cannot pass the original-catalog lookup or dictionary admission.</summary>
    [Fact]
    public void NullIdIsUnadmittedRatherThanAuthorized()
    {
        var forged = Catalog.LoadEmbedded()[0] with { Id = null! };
        var result = RuleQualificationRegistry.Inspect(forged);
        Assert.Equal("Unadmitted original catalog identity", result.Status);
        Assert.False(result.CanSelect);
    }

    /// <summary>Known identity with an altered requirement must be rejected by structural equality, not only ID matching.</summary>
    [Fact]
    public void ValidIdWithAlteredDesiredValueIsNotTrusted()
    {
        var original = Catalog.LoadEmbedded()[0];
        var forged = original with { Value = original.Value + "-tampered" };
        var result = RuleQualificationRegistry.Inspect(forged);
        Assert.Equal("Unadmitted original catalog identity", result.Status);
        Assert.False(result.CanSelect);
    }

    /// <summary>A re-ordered but otherwise identical catalog cannot override canonical ordering or scope.</summary>
    [Fact]
    public void WrongCanonicalOrderIsRejectedWithExactDiagnostic()
    {
        var catalog = Catalog.LoadEmbedded();
        CatalogEntry[] altered = [catalog[1], catalog[0], .. catalog.Skip(2)];
        var failure = Assert.Throws<InvalidDataException>(() => RuleQualificationRegistry.Nonqualified(altered));
        Assert.Equal("REV005 qualification projection requires the exact original catalog.", failure.Message);
    }

    /// <summary>Adding an otherwise legitimate duplicate must fail before any preset selection.</summary>
    [Fact]
    public void ExtraDuplicatedCatalogRowIsRejectedByPresetWithExactDiagnostic()
    {
        var catalog = Catalog.LoadEmbedded();
        CatalogEntry[] forged = [.. catalog, catalog[0]];
        var failure = Assert.Throws<InvalidDataException>(() =>
            RuleQualificationRegistry.ForPreset(forged, Preset.Maximal, 26300));
        Assert.Equal("REV005 qualification projection requires the exact original catalog.", failure.Message);
    }

    /// <summary>The excluded cross-index must use the same canonical rows that passed validation.</summary>
    [Fact]
    public void CrossIndexCannotSubstituteRowsAfterValidation()
    {
        var original = Catalog.LoadEmbedded();
        var catalog = new ChangingCatalog(original);
        var actual = RuleQualificationRegistry.Nonqualified(catalog);
        Assert.Equal(original, actual);
    }

    /// <summary>Preset qualification cannot consult a different catalog after admission.</summary>
    [Fact]
    public void PresetUsesOnlyTheValidatedCatalogSnapshot()
    {
        var catalog = new ChangingCatalog(Catalog.LoadEmbedded());
        Assert.Empty(RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, 26300));
        Assert.Equal(1, catalog.EnumerationCount);
    }

    private sealed class ChangingCatalog(IReadOnlyList<CatalogEntry> original) : IReadOnlyList<CatalogEntry>
    {
        public int EnumerationCount { get; private set; }

        public int Count => original.Count;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator()
        {
            this.EnumerationCount++;
            return (this.EnumerationCount == 1 ? original : [original[0] with { Id = "X999" }]).GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
