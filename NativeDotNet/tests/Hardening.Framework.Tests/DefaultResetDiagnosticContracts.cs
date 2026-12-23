// <copyright file="DefaultResetDiagnosticContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Mutation-driven diagnostics for fail-closed selected Windows-default reset planning.</summary>
public sealed class DefaultResetDiagnosticContracts
{
    /// <summary>Missing individual records are rejected at the declared API boundary.</summary>
    [Fact]
    public void MissingControlHasExactParameterDiagnostic()
    {
        var failure = Assert.Throws<ArgumentNullException>(() => DefaultResetMapping.Inspect(null!));
        Assert.Equal("row", failure.ParamName);
    }

    /// <summary>A verified original row remains unapproved with a precise pending explanation.</summary>
    [Fact]
    public void CanonicalControlRetainsPendingStatusAndExplanation()
    {
        var result = DefaultResetMapping.Inspect(Catalog.LoadEmbedded()[0]);
        Assert.Equal("Default reset pending independent review", result.Status);
        Assert.Equal("No independently documented and Windows-verified policy-specific reset mapping has been admitted.", result.Reason);
        Assert.False(result.CanReset);
    }

    /// <summary>A changed row is visibly unadmitted with its own precise explanation.</summary>
    [Fact]
    public void ForgedControlHasExactUnadmittedExplanation()
    {
        var original = Catalog.LoadEmbedded()[0];
        var result = DefaultResetMapping.Inspect(original with { Value = "FORGED" });
        Assert.Equal("Unadmitted control identity", result.Status);
        Assert.Equal("The supplied control is not an exact canonical catalog record.", result.Reason);
        Assert.False(result.CanReset);
    }

    /// <summary>A missing canonical identity is unadmitted rather than causing a dictionary lookup exception.</summary>
    [Fact]
    public void MissingControlIdentityDoesNotEscapeTheInspector()
    {
        var original = Catalog.LoadEmbedded()[0];
        var result = DefaultResetMapping.Inspect(original with { Id = null! });
        Assert.Equal("Unadmitted control identity", result.Status);
        Assert.False(result.CanReset);
    }

    /// <summary>An entirely absent managed set is rejected at the correct API boundary.</summary>
    [Fact]
    public void MissingManagedSetReportsItsOwnParameter()
    {
        var failure = Assert.Throws<ArgumentNullException>(
            () => DefaultResetMapping.ForManaged(Catalog.LoadEmbedded(), null!));
        Assert.Equal("managedIds", failure.ParamName);
    }

    /// <summary>A single valid ID cannot conceal a second noncanonical managed identity.</summary>
    [Fact]
    public void MixedValidAndUnknownManagedIdsAreRejected()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id, "X999" };
        var failure = Assert.Throws<InvalidDataException>(
            () => DefaultResetMapping.ForManaged(catalog, managed));
        Assert.Equal("Reset scope includes a noncanonical managed policy identity.", failure.Message);
    }

    /// <summary>An empty or missing selected set never expands to all managed IDs.</summary>
    [Fact]
    public void MissingSelectionReportsItsOwnParameter()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var failure = Assert.Throws<ArgumentNullException>(
            () => DefaultResetMapping.ForManagedSelection(catalog, managed, null!));
        Assert.Equal("selectedIds", failure.ParamName);
    }

    /// <summary>An unmanaged but valid catalog identity produces a bounded explicit diagnostic.</summary>
    [Fact]
    public void SelectingAnUnmanagedIdentityHasStableErrorText()
    {
        var catalog = Catalog.LoadEmbedded();
        var managed = new HashSet<string>(StringComparer.Ordinal) { catalog[0].Id };
        var selected = new HashSet<string>(StringComparer.Ordinal) { catalog[1].Id };
        var failure = Assert.Throws<InvalidDataException>(
            () => DefaultResetMapping.ForManagedSelection(catalog, managed, selected));
        Assert.Equal("Selected reset scope includes an unknown or unmanaged policy identity.", failure.Message);
    }

    /// <summary>A custom catalog cannot expose an unhandled enumerator exception at the reset trust boundary.</summary>
    [Fact]
    public void ThrowingCatalogEnumeratorIsRejectedWithAStableFailClosedDiagnostic()
    {
        var catalog = new RejectingCatalog(Catalog.LoadEmbedded(), failDuringCount: false);
        var rejection = Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForCatalog(catalog));
        Assert.Equal("Reset mapping requires the exact immutable original catalog.", rejection.Message);
        Assert.IsType<InvalidOperationException>(rejection.InnerException);
    }

    /// <summary>A custom catalog cannot expose an unhandled Count failure at the reset trust boundary.</summary>
    [Fact]
    public void ThrowingCatalogCountIsRejectedWithAStableFailClosedDiagnostic()
    {
        var catalog = new RejectingCatalog(Catalog.LoadEmbedded(), failDuringCount: true);
        var rejection = Assert.Throws<InvalidDataException>(() => DefaultResetMapping.ForCatalog(catalog));
        Assert.Equal("Reset mapping requires the exact immutable original catalog.", rejection.Message);
        Assert.IsType<NotSupportedException>(rejection.InnerException);
    }

    /// <summary>Missing source catalogs must be rejected as missing inputs, not dereferenced.</summary>
    [Fact]
    public void MissingCatalogReportsItsOwnParameter()
    {
        var failure = Assert.Throws<ArgumentNullException>(
            () => DefaultResetMapping.ForCatalog(null!));
        Assert.Equal("catalog", failure.ParamName);
    }

    /// <summary>Unqualified altered catalog bytes cannot silently become a reset plan.</summary>
    [Fact]
    public void AlteredCatalogHasStableErrorText()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = catalog[0] with { Value = "FORGED" };
        var failure = Assert.Throws<InvalidDataException>(
            () => DefaultResetMapping.ForCatalog(catalog));
        Assert.Equal("Reset mapping requires the exact immutable original catalog.", failure.Message);
    }

    private sealed class RejectingCatalog(IReadOnlyList<CatalogEntry> original, bool failDuringCount) : IReadOnlyList<CatalogEntry>
    {
        public int Count => failDuringCount ? throw new NotSupportedException("Untrusted count failed.") : original.Count;

        public CatalogEntry this[int index] => original[index];

        public IEnumerator<CatalogEntry> GetEnumerator() => throw new InvalidOperationException("Untrusted enumerator failed.");

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
