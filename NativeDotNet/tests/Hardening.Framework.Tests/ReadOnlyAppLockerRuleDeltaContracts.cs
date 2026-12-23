// <copyright file="ReadOnlyAppLockerRuleDeltaContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Copied AppLocker policy comparisons remain read-only and deny forged source evidence.</summary>
public sealed class ReadOnlyAppLockerRuleDeltaContracts
{
    private const string A = "11111111-1111-4111-8111-111111111111";
    private const string B = "22222222-2222-4222-8222-222222222222";
    private const string C = "33333333-3333-4333-8333-333333333333";

    /// <summary>Added and removed source rules preserve source identity without claiming enforcement.</summary>
    [Fact]
    public void SourceRulesAddedRemovedAndUnchangedAreDistinct()
    {
        var previous = Parse(Group("Exe", "Enabled", Rule(A, "Allow") + Rule(B, "Deny")));
        var next = Parse(Group("Exe", "Enabled", Rule(A, "Allow") + Rule(C, "Allow")));
        var delta = ReadOnlyAppLockerRuleDelta.Compare(previous, next);
        Assert.Equal(3, delta.Rows.Count);
        Assert.Equal("Added", delta.Rows.Single(x => string.Equals(x.RuleId, C, StringComparison.Ordinal)).Disposition);
        Assert.Equal("Removed", delta.Rows.Single(x => string.Equals(x.RuleId, B, StringComparison.Ordinal)).Disposition);
        Assert.Equal("SameIndexedMetadataConditionsUnreviewed", delta.Rows.Single(x => string.Equals(x.RuleId, A, StringComparison.Ordinal)).Disposition);
        Assert.False(delta.MayApply);
        Assert.False(delta.EffectiveEnforcementKnown);
        Assert.False(delta.SourceIndependentlyVerified);
        Assert.False(delta.RuleSemanticsFullyCompared);
    }

    /// <summary>Action changes in copied source do not imply effective policy changes.</summary>
    [Fact]
    public void RequestedAllowToDenyIsVisibleButNonAuthorizing()
    {
        var prior = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var newer = Parse(Group("Exe", "Enabled", Rule(A, "Deny")));
        var row = Assert.Single(ReadOnlyAppLockerRuleDelta.Compare(prior, newer).Rows);
        Assert.Equal("RequestedActionChanged", row.Disposition);
        Assert.Equal("Allow", row.PreviousAction);
        Assert.Equal("Deny", row.NextAction);
    }

    /// <summary>Copied rule kind and collection changes remain distinct from deployed policy.</summary>
    [Fact]
    public void KindAndCollectionChangesAreExplicit()
    {
        var old = Parse(Group("Exe", "Enabled", Rule(A, "Allow") + Rule(B, "Deny")));
        var newer = Parse(Group("Exe", "Enabled", Rule(A, "Allow", "FileHashRule")) +
            Group("Dll", "AuditOnly", Rule(B, "Deny")));
        var delta = ReadOnlyAppLockerRuleDelta.Compare(old, newer);
        Assert.Equal("KindChanged", delta.Rows.Single(x => string.Equals(x.RuleId, A, StringComparison.Ordinal)).Disposition);
        Assert.Equal("CollectionChanged", delta.Rows.Single(x => string.Equals(x.RuleId, B, StringComparison.Ordinal)).Disposition);
        Assert.True(delta.CollectionModesChanged);
        Assert.False(delta.MayApply);
    }

    /// <summary>Source mode changes are copied requests, not effective enforcement.</summary>
    [Fact]
    public void RequestedModesAreComparedWithoutEnforcementClaims()
    {
        var old = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var newer = Parse(Group("Exe", "AuditOnly", Rule(A, "Allow")));
        var delta = ReadOnlyAppLockerRuleDelta.Compare(old, newer);
        Assert.True(delta.CollectionModesChanged);
        Assert.Equal("SameIndexedMetadataConditionsUnreviewed", Assert.Single(delta.Rows).Disposition);
        Assert.False(delta.EffectiveEnforcementKnown);
    }

    /// <summary>Opaque rule conditions remain unreviewed even for the same ID and metadata.</summary>
    [Fact]
    public void MatchingRuleMetadataDoesNotClaimConditionEquivalence()
    {
        var old = Parse(Group("Exe", "Enabled", Rule(A, "Allow", "FilePathRule", "Old")));
        var newer = Parse(Group("Exe", "Enabled", Rule(A, "Allow", "FilePathRule", "New")));
        var delta = ReadOnlyAppLockerRuleDelta.Compare(old, newer);
        Assert.Equal("SameIndexedMetadataConditionsUnreviewed", Assert.Single(delta.Rows).Disposition);
        Assert.False(delta.RuleSemanticsFullyCompared);
    }

    /// <summary>Forged count or duplicate source GUIDs cannot bypass strict inventory checks.</summary>
    [Fact]
    public void ForgedCountsAndDuplicateIdsFailClosed()
    {
        var valid = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var count = valid with { Collections = [new("Exe", "Enabled", 2, 0, 0)] };
        var duplicated = valid with { SourceRules = [valid.SourceRules[0], valid.SourceRules[0]] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerRuleDelta.Compare(valid, count));
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerRuleDelta.Compare(duplicated, valid));
    }

    /// <summary>Unrecognized copied input cannot be accepted by the comparison gate.</summary>
    [Fact]
    public void ForgedRuleMetadataAndAbsentCollectionsAreRejected()
    {
        var valid = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var invalid = valid with { SourceRules = [new("Exe", "FilePathRule", A, "Run")] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerRuleDelta.Compare(invalid, valid));
        Assert.Throws<InvalidDataException>(() => ReadOnlyAppLockerRuleDelta.Compare(
            valid with { Collections = null! }, valid));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyAppLockerRuleDelta.Compare(null!, valid));
    }

    /// <summary>Empty copied source inventories cannot fabricate observed host policy.</summary>
    [Fact]
    public void EmptyCopiedSourcesRemainUnqualified()
    {
        var empty = Parse(string.Empty);
        var delta = ReadOnlyAppLockerRuleDelta.Compare(empty, empty);
        Assert.Empty(delta.Rows);
        Assert.False(delta.CollectionModesChanged);
        Assert.False(delta.MayApply);
        Assert.False(delta.EffectiveEnforcementKnown);
    }

    /// <summary>Bounded concurrent comparisons return identical source-only results.</summary>
    [Fact]
    public void ConcurrentComparisonsRemainDeterministic()
    {
        var old = Parse(Group("Exe", "Enabled", Rule(A, "Allow")));
        var newer = Parse(Group("Exe", "Enabled", Rule(A, "Deny")));
        Parallel.For(0, 32, _ =>
        {
            var delta = ReadOnlyAppLockerRuleDelta.Compare(old, newer);
            Assert.Equal("RequestedActionChanged", Assert.Single(delta.Rows).Disposition);
            Assert.False(delta.MayApply);
        });
    }

    private static string Rule(string id, string action, string kind = "FilePathRule", string note = "") =>
        "<" + kind + " Id=\"" + id + "\" Action=\"" + action + "\" Description=\"" + note + "\" />";

    private static string Group(string type, string mode, string rules) =>
        "<RuleCollection Type=\"" + type + "\" EnforcementMode=\"" + mode + "\">" +
        rules + "</RuleCollection>";

    private static AppLockerXmlPreview Parse(string xml) =>
        ReadOnlyAppLockerXmlPreview.Parse(Encoding.UTF8.GetBytes(
            "<AppLockerPolicy Version=\"1\">" + xml + "</AppLockerPolicy>"));
}
