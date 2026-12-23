// <copyright file="ReadOnlyWdacSourceDeltaContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Copied WDAC XML version diffs never establish effective policy or approve deployment.</summary>
public sealed class ReadOnlyWdacSourceDeltaContracts
{
    private const string Head = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\">";
    private const string End = "</SiPolicy>";

    /// <summary>Copied source additions, removals and action-kind changes remain independently visible.</summary>
    [Fact]
    public void AddedRemovedAndDenyAllowChangesAreDistinct()
    {
        ReadOnlyWdacXmlCandidate a = Parse(
            "<FileRules><Allow ID=\"SAME\"/><Deny ID=\"FLIP\"/><FileAttrib ID=\"REMOVED\"/></FileRules>");
        ReadOnlyWdacXmlCandidate b = Parse(
            "<FileRules><Allow ID=\"SAME\"/><Allow ID=\"FLIP\"/><Deny ID=\"ADDED\"/></FileRules>");
        WdacSourceDeltaPreview result = ReadOnlyWdacSourceDelta.Compare(a, b);
        Assert.Equal(4, result.Rows.Count);
        Assert.Equal("Added", result.Rows.Single(x => string.Equals(x.RuleId, "ADDED", StringComparison.Ordinal)).Disposition);
        Assert.Null(result.Rows.Single(x => string.Equals(x.RuleId, "ADDED", StringComparison.Ordinal)).PreviousKind);
        Assert.Equal("Removed", result.Rows.Single(x => string.Equals(x.RuleId, "REMOVED", StringComparison.Ordinal)).Disposition);
        Assert.Null(result.Rows.Single(x => string.Equals(x.RuleId, "REMOVED", StringComparison.Ordinal)).NextKind);
        Assert.Equal("KindChanged", result.Rows.Single(x => string.Equals(x.RuleId, "FLIP", StringComparison.Ordinal)).Disposition);
        Assert.Equal("Deny", result.Rows.Single(x => string.Equals(x.RuleId, "FLIP", StringComparison.Ordinal)).PreviousKind);
        Assert.Equal("Allow", result.Rows.Single(x => string.Equals(x.RuleId, "FLIP", StringComparison.Ordinal)).NextKind);
        Assert.Equal("SameSourceKind", result.Rows.Single(x => string.Equals(x.RuleId, "SAME", StringComparison.Ordinal)).Disposition);
        Assert.False(result.MayApply);
        Assert.False(result.SourceIndependentlyVerified);
        Assert.False(result.EffectiveEnforcementKnown);
        Assert.False(result.RuleSemanticsFullyCompared);
    }

    /// <summary>Identity and source version differences never imply local effective policy changes.</summary>
    [Fact]
    public void CopiedPolicyIdsAndVersionsAreReportedAsSourceChangesOnly()
    {
        var a = Parse("<PolicyID>{11111111-1111-4111-8111-111111111111}</PolicyID>" +
            "<BasePolicyID>{33333333-3333-4333-8333-333333333333}</BasePolicyID>" +
            "<VersionEx>1.0.0.0</VersionEx>");
        var b = Parse("<PolicyID>{22222222-2222-4222-8222-222222222222}</PolicyID>" +
            "<BasePolicyID>{44444444-4444-4444-8444-444444444444}</BasePolicyID>" +
            "<VersionEx>1.1.0.0</VersionEx>");
        var delta = ReadOnlyWdacSourceDelta.Compare(a, b);
        Assert.Empty(delta.Rows);
        Assert.True(delta.PolicyIdChanged);
        Assert.True(delta.BasePolicyIdChanged);
        Assert.True(delta.VersionChanged);
        Assert.False(delta.MayApply);
    }

    /// <summary>A case-only source GUID difference does not create fictitious added/removed rules.</summary>
    [Fact]
    public void SourceIdsCompareCaseInsensitively()
    {
        var first = Parse("<FileRules><Allow ID=\"Rule_A\"/></FileRules>");
        var second = Parse("<FileRules><Allow ID=\"rule_a\"/></FileRules>");
        Assert.Equal("SameSourceKind", Assert.Single(ReadOnlyWdacSourceDelta.Compare(first, second).Rows).Disposition);
    }

    /// <summary>Malformed or duplicated in-memory evidence cannot bypass the parser's strict unique-ID contract.</summary>
    [Fact]
    public void SyntheticDuplicateAndInvalidRuleEvidenceFailClosed()
    {
        var p = Parse("<FileRules><Allow ID=\"A\"/></FileRules>");
        var duplicate = p with
        {
            AllowRules = 2,
            SourceFileRules = [new("Allow", "A"), new("Allow", "a")],
        };
        var unsafeId = p with { SourceFileRules = [new("Allow", "A/B")] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(p, duplicate));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(unsafeId, p));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(
            p with { SourceFileRules = [new("PotentiallyApplied", "A")] }, p));
    }

    /// <summary>Missing candidates and source count mismatches must not be treated as approved data.</summary>
    [Fact]
    public void MissingOrInconsistentCandidatesAreRejected()
    {
        var p = Parse("<FileRules><Deny ID=\"DENIED\"/></FileRules>");
        Assert.Throws<ArgumentNullException>(() => ReadOnlyWdacSourceDelta.Compare(null!, p));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyWdacSourceDelta.Compare(p, null!));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(
            p with { DenyRules = 2 }, p));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(
            p with { SourceFileRules = null! }, p));
    }

    /// <summary>Same ID and Allow kind with changed source rule attributes must not be called unchanged.</summary>
    [Fact]
    public void SameKindChangedCopiedRuleAttributesAreReportedAsSourceXmlChanged()
    {
        var prior = Parse("<FileRules><Allow ID=\"RULE_A\" FileName=\"first.exe\"/></FileRules>");
        var newer = Parse("<FileRules><Allow ID=\"RULE_A\" FileName=\"second.exe\"/></FileRules>");
        var difference = ReadOnlyWdacSourceDelta.Compare(prior, newer);
        Assert.Equal("SourceXmlChanged", Assert.Single(difference.Rows).Disposition);
        Assert.Equal("Allow", difference.Rows[0].PreviousKind);
        Assert.Equal("Allow", difference.Rows[0].NextKind);
        Assert.False(difference.RuleSemanticsFullyCompared);
        Assert.False(difference.MayApply);
    }

    /// <summary>Nested copied source XML changes produce a distinct lexical source hash.</summary>
    [Fact]
    public void SameFileAttributeIdAndKindWithChangedNestedSourceIsVisible()
    {
        var prior = Parse("<FileRules><FileAttrib ID=\"F_A\"><Marker Value=\"Old\"/></FileAttrib></FileRules>");
        var newer = Parse("<FileRules><FileAttrib ID=\"F_A\"><Marker Value=\"New\"/></FileAttrib></FileRules>");
        Assert.Equal("SourceXmlChanged", Assert.Single(ReadOnlyWdacSourceDelta.Compare(prior, newer).Rows).Disposition);
    }

    /// <summary>Repeated parsing is stable and copied rule hashes cannot authenticate their origin.</summary>
    [Fact]
    public void RepeatedCopiedSourceFingerprintStableAndNonAuthorizing()
    {
        var first = Parse("<FileRules><Deny ID=\"BLOCK_A\" FileName=\"bad.exe\"/></FileRules>");
        var again = Parse("<FileRules><Deny ID=\"BLOCK_A\" FileName=\"bad.exe\"/></FileRules>");
        string fingerprint = Assert.Single(first.SourceFileRules).SourceXmlSha256;
        Assert.Equal(64, fingerprint.Length);
        Assert.Equal(fingerprint, Assert.Single(again.SourceFileRules).SourceXmlSha256);
        Assert.Equal("SameSourceKind", Assert.Single(ReadOnlyWdacSourceDelta.Compare(first, again).Rows).Disposition);
        Assert.False(first.SourceIndependentlyVerified);
        Assert.False(ReadOnlyWdacSourceDelta.Compare(first, again).MayApply);
    }

    /// <summary>Absent or malformed in-memory fingerprints cannot be labeled unchanged.</summary>
    [Fact]
    public void ForgedOrMissingCopiedRuleFingerprintsFailClosed()
    {
        var source = Parse("<FileRules><Allow ID=\"A\"/></FileRules>");
        var missing = source with { SourceFileRules = [new("Allow", "A")] };
        var malformed = source with
        {
            SourceFileRules = [new("Allow", "A") { SourceXmlSha256 = "not-a-valid-hash" }],
        };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(source, missing));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacSourceDelta.Compare(malformed, source));
    }

    /// <summary>Empty source rule sets remain empty rather than falsely reporting host policy Allow.</summary>
    [Fact]
    public void EmptySourcesNeverInventRulesOrAuthority()
    {
        var empty = Parse(string.Empty);
        var delta = ReadOnlyWdacSourceDelta.Compare(empty, empty);
        Assert.Empty(delta.Rows);
        Assert.False(delta.MayApply);
        Assert.False(delta.RuleSemanticsFullyCompared);
    }

    private static ReadOnlyWdacXmlCandidate Parse(string content) =>
        ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(Head + content + End));
}
