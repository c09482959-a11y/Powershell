// <copyright file="SelectionPreviewAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Xunit;

/// <summary>Tests read-only preflight with incomplete, conflicting or malformed observations.</summary>
public sealed class SelectionPreviewAdversarialContracts
{
    /// <summary>Rejects duplicate catalog identities with the preview-specific admission diagnostic.</summary>
    [Fact]
    public void DuplicateIdentityIsRejectedBeforePartialPreviewClassification()
    {
        var catalog = Catalog.LoadEmbedded();
        var duplicate = catalog.Append(catalog[0]).ToArray();
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);

        var failure = Assert.Throws<InvalidDataException>(() =>
            SelectionPreview.Build(duplicate, selected, 26300, observed));
        Assert.Equal("Unknown or duplicate preview control identity.", failure.Message);
    }

    /// <summary>An empty selection remains a non-authorizing empty preview.</summary>
    [Fact]
    public void EmptySelectionIsNotMisclassifiedAsAnInvalidIdentity()
    {
        var catalog = Catalog.LoadEmbedded();
        IReadOnlySet<string> selected = new HashSet<string>(StringComparer.Ordinal);
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);

        var preview = SelectionPreview.Build(catalog, selected, 26300, observed);
        Assert.Empty(preview.Items);
        Assert.Contains(preview.Blockers, reason =>
            reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Missing observations must not invent a current policy or successful security status.</summary>
    [Fact]
    public void MissingObservationKeepsCurrentAndSecurityStatusUnknown()
    {
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal);
        var preview = SelectionPreview.Build(Catalog.LoadEmbedded(), selected, 26300, observed);

        var item = Assert.Single(preview.Items);
        Assert.Equal("Not scanned", item.Current);
        Assert.Equal("Unknown / unreadable", item.Status);
    }

    /// <summary>Propagates policy/readback confidence without claiming policy enforcement.</summary>
    /// <param name="policy">The observed policy value.</param>
    /// <param name="policyKnown">Whether the policy value is trusted as readable.</param>
    /// <param name="live">The independent live observation.</param>
    /// <param name="liveKnown">Whether the live observation is readable.</param>
    /// <param name="expected">The exact non-authorizing status.</param>
    [Theory]
    [InlineData("DWORD:1", false, "DWORD:1", true, "Unknown / unreadable")]
    [InlineData("DWORD:1", true, "DWORD:1", false, "Policy matches; live unknown")]
    [InlineData("DWORD:1", true, "DWORD:0", true, "Policy matches; live differs")]
    [InlineData("DWORD:1", true, "DWORD:1", true, "Configuration matches; effect not verified")]
    [InlineData("DWORD:0", true, "DWORD:1", true, "Change needed")]
    [InlineData("", false, "", false, "Unknown / unreadable")]
    public void ObservedPolicyAndLiveConfidenceRemainIndependent(
        string policy,
        bool policyKnown,
        string live,
        bool liveKnown,
        string expected)
    {
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal)
        {
            ["R001"] = (policy, policyKnown, live, liveKnown),
        };

        var preview = SelectionPreview.Build(Catalog.LoadEmbedded(), selected, 26300, observed);
        var item = Assert.Single(preview.Items);
        Assert.Equal(policy, item.Current);
        Assert.Equal(expected, item.Status);
        Assert.Contains(preview.Blockers, reason =>
            reason.Contains("No mutation authorized.", StringComparison.Ordinal));
    }

    /// <summary>Rejects inference of support when the Windows build is unverified.</summary>
    [Fact]
    public void UnknownWindowsBuildOverridesOtherwiseMatchingObservations()
    {
        var selected = new HashSet<string>(StringComparer.Ordinal) { "R001" };
        var observed = new Dictionary<string, (string Current, bool Known, string Live, bool LiveKnown)>(StringComparer.Ordinal)
        {
            ["R001"] = ("DWORD:1", true, "DWORD:1", true),
        };

        var preview = SelectionPreview.Build(Catalog.LoadEmbedded(), selected, 0, observed);
        Assert.Equal("Unsupported build", Assert.Single(preview.Items).Status);
    }
}
