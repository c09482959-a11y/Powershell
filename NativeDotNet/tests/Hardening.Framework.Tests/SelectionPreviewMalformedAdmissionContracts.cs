// <copyright file="SelectionPreviewMalformedAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Xunit;

/// <summary>Proves exact argument and malformed identity checks in the non-authorizing preview.</summary>
public sealed class SelectionPreviewMalformedAdmissionContracts
{
    /// <summary>Ensures missing catalog input is rejected by its own public contract.</summary>
    [Fact]
    public void NullCatalogParameterIsIdentifiedExactly()
    {
        IReadOnlySet<string> selected = new HashSet<string>(StringComparer.Ordinal);
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observations = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);

        var error = Assert.Throws<ArgumentNullException>(
            () => SelectionPreview.Build(null!, selected, 26300, observations));
        Assert.Equal("catalog", error.ParamName);
    }

    /// <summary>Ensures a missing selection cannot silently become an empty selection.</summary>
    [Fact]
    public void NullSelectedSetIsIdentifiedExactly()
    {
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observations = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);

        var error = Assert.Throws<ArgumentNullException>(
            () => SelectionPreview.Build(Catalog.LoadEmbedded(), null!, 26300, observations));
        Assert.Equal("selected", error.ParamName);
    }

    /// <summary>Ensures missing observation input cannot be interpreted as an independent scan.</summary>
    [Fact]
    public void NullObservationMapIsIdentifiedExactly()
    {
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };

        var error = Assert.Throws<ArgumentNullException>(
            () => SelectionPreview.Build(Catalog.LoadEmbedded(), selected, 26300, null!));
        Assert.Equal("observed", error.ParamName);
    }

    /// <summary>Rejects a null catalog row before a partial preview may be reported.</summary>
    [Fact]
    public void NullCatalogRowFailsWithCanonicalInputDiagnostic()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = null!;
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observations = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);

        var failure = Assert.Throws<InvalidDataException>(
            () => SelectionPreview.Build(catalog, selected, 26300, observations));
        Assert.Equal("Missing catalog control identity.", failure.Message);
    }

    /// <summary>Rejects a whitespace identity among otherwise valid catalog rows.</summary>
    [Fact]
    public void WhitespaceCatalogIdentityIsNeverAdmitted()
    {
        var catalog = Catalog.LoadEmbedded().ToArray();
        catalog[0] = catalog[0] with { Id = " " };
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observations = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);

        var failure = Assert.Throws<InvalidDataException>(
            () => SelectionPreview.Build(catalog, selected, 26300, observations));
        Assert.Equal("Missing catalog control identity.", failure.Message);
    }

    /// <summary>A normal preview must not invent a pending operation when none was recorded.</summary>
    [Fact]
    public void ReadOnlyPreviewNeverInventsPendingRecovery()
    {
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal)
        {
            ["R001"] = ("DWORD:1", true, "DWORD:1", true),
        };
        var preview = SelectionPreview.Build(Catalog.LoadEmbedded(), selected, 26300, observed);

        Assert.DoesNotContain(preview.Blockers, reason =>
            reason.StartsWith("Pending policy operation", StringComparison.Ordinal));
        Assert.Contains(preview.Blockers, reason =>
            reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }
}
