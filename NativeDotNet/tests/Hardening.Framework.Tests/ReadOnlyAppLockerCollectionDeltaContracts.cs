// <copyright file="ReadOnlyAppLockerCollectionDeltaContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Strict copied AppLocker collection differences remain bounded, deterministic and non-authorizing.</summary>
public sealed class ReadOnlyAppLockerCollectionDeltaContracts
{
    private const string A = "11111111-1111-4111-8111-111111111111";
    private const string B = "22222222-2222-4222-8222-222222222222";

    /// <summary>Requested mode changes are visible without establishing effective enforcement.</summary>
    [Fact]
    public void RequestedModeChangeIsOnlySourceMetadata()
    {
        var before = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var after = Parse(Group("Exe", "AuditOnly", Rule(A, "Allow")));
        var result = ReadOnlyAppLockerCollectionDelta.Compare(before, after);
        var row = Assert.Single(result.Rows);
        Assert.Equal("Exe", row.Type);
        Assert.True(row.RequestedModeChanged);
        Assert.False(row.RuleCountsChanged);
        Assert.False(row.OpaqueExtensionCountChanged);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
        Assert.False(result.SourceIndependentlyVerified);
        Assert.False(result.RuleSemanticsCompared);
    }

    /// <summary>Added copied collections cannot be mistaken for an observed host policy transition.</summary>
    [Fact]
    public void AddedSourceCollectionHasAbsentPrevious()
    {
        var before = Parse(string.Empty);
        var after = Parse(Group("Dll", "NotConfigured", Rule(A, "Deny")));
        var row = Assert.Single(ReadOnlyAppLockerCollectionDelta.Compare(before, after).Rows);
        Assert.Null(row.Previous);
        Assert.NotNull(row.Next);
        Assert.False(row.RequestedModeChanged);
        Assert.False(row.RuleCountsChanged);
    }

    /// <summary>Removed copied collections cannot be mistaken for deployed policy removal.</summary>
    [Fact]
    public void RemovedSourceCollectionHasAbsentNext()
    {
        var before = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var after = Parse(string.Empty);
        var row = Assert.Single(ReadOnlyAppLockerCollectionDelta.Compare(before, after).Rows);
        Assert.NotNull(row.Previous);
        Assert.Null(row.Next);
        Assert.False(row.RequestedModeChanged);
    }

    /// <summary>Allow and Deny count changes are independently represented.</summary>
    [Fact]
    public void SourceRuleCountChangesAreDistinctFromRequestedModes()
    {
        var before = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var after = Parse(Group("Exe", "Enabled", Rule(A, "Deny") + Rule(B, "Allow")));
        var row = Assert.Single(ReadOnlyAppLockerCollectionDelta.Compare(before, after).Rows);
        Assert.True(row.RuleCountsChanged);
        Assert.False(row.RequestedModeChanged);
        Assert.Equal(1, row.Previous!.AllowRuleCount);
        Assert.Equal(1, row.Next!.DenyRuleCount);
    }

    /// <summary>Opaque XML extension changes cannot be conflated with interpreted rule conditions.</summary>
    [Fact]
    public void OpaqueExtensionChangeIsExplicitlyUnreviewed()
    {
        var before = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var after = before with { Collections = [before.Collections[0] with { UnreviewedExtensions = 1 }] };
        var result = ReadOnlyAppLockerCollectionDelta.Compare(before, after);
        Assert.True(Assert.Single(result.Rows).OpaqueExtensionCountChanged);
        Assert.False(result.RuleSemanticsCompared);
        Assert.False(result.MayApply);
    }

    /// <summary>Unchanged copied metadata never proves unchanged rule conditions.</summary>
    [Fact]
    public void EqualMetadataNeverProvesConditionEquivalence()
    {
        var before = Parse(Group("Exe", "Enabled", Rule(A, "Allow", "Old")));
        var after = Parse(Group("Exe", "Enabled", Rule(A, "Allow", "New")));
        var result = ReadOnlyAppLockerCollectionDelta.Compare(before, after);
        var row = Assert.Single(result.Rows);
        Assert.False(row.RequestedModeChanged);
        Assert.False(row.RuleCountsChanged);
        Assert.False(row.OpaqueExtensionCountChanged);
        Assert.False(result.RuleSemanticsCompared);
    }

    /// <summary>Forged counts are rejected even when only a collection summary is requested.</summary>
    [Fact]
    public void ForgedSourceRuleCountsFailClosed()
    {
        var good = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var forged = good with { Collections = [new("Exe", "Enabled", 3, 0, 0)] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerCollectionDelta.Compare(good, forged));
    }

    /// <summary>Reused copied source rule identities cannot bypass the collection comparison gate.</summary>
    [Fact]
    public void DuplicateCopiedRuleIdentityFailsClosed()
    {
        var good = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var forged = good with { SourceRules = [good.SourceRules[0], good.SourceRules[0]] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerCollectionDelta.Compare(forged, good));
    }

    /// <summary>Missing inputs and malformed collections cannot fabricate a host enforcement comparison.</summary>
    [Fact]
    public void NullAndMissingCollectionsFailClosed()
    {
        var good = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyAppLockerCollectionDelta.Compare(null!, good));
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerCollectionDelta.Compare(
            good with { Collections = null! }, good));
    }

    /// <summary>Independent bounded callers receive identical copied source comparisons.</summary>
    [Fact]
    public void ParallelCopiedMetadataComparisonsRemainDeterministic()
    {
        var first = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var next = Parse(Group("Exe", "AuditOnly", Rule(A, "Deny")));
        Parallel.For(0, 32, _ =>
        {
            var result = ReadOnlyAppLockerCollectionDelta.Compare(first, next);
            var row = Assert.Single(result.Rows);
            Assert.True(row.RequestedModeChanged);
            Assert.False(result.EffectiveEnforcementKnown);
        });
    }

    /// <summary>No copied collections still cannot support compliance or authorization assertions.</summary>
    [Fact]
    public void EmptyCopiedSourcesNeverAuthorizePolicyChanges()
    {
        var empty = Parse(string.Empty);
        var result = ReadOnlyAppLockerCollectionDelta.Compare(empty, empty);
        Assert.Empty(result.Rows);
        Assert.False(result.MayApply);
        Assert.False(result.EffectiveEnforcementKnown);
    }

    private static string Rule(string id, string action, string note = "") =>
        "<FilePathRule Id=\"" + id + "\" Action=\"" + action + "\" Description=\"" + note + "\" />";

    private static string Group(string type, string mode, string rules) =>
        "<RuleCollection Type=\"" + type + "\" EnforcementMode=\"" + mode + "\">" +
        rules + "</RuleCollection>";

    private static AppLockerXmlPreview Parse(string xml) =>
        ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            "<AppLockerPolicy Version=\"1\">" + xml + "</AppLockerPolicy>"));
}
