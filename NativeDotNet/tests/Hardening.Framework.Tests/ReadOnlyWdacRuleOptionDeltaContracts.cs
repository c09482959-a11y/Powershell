// <copyright file="ReadOnlyWdacRuleOptionDeltaContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Source-only copied WDAC Rule Option comparisons preserve ambiguity and deny Apply.</summary>
public sealed class ReadOnlyWdacRuleOptionDeltaContracts
{
    private const string Head = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\"><Rules>";
    private const string End = "</Rules></SiPolicy>";

    /// <summary>Disjoint copied option strings produce explicit added and removed rows.</summary>
    [Fact]
    public void AddedAndRemovedOptionsRemainDistinct()
    {
        var earlier = Parse("Enabled:UMCI", "Enabled:Audit Mode");
        var later = Parse("Enabled:UMCI", "Enabled:Unsigned System Integrity Policy");
        var delta = ReadOnlyWdacRuleOptionDelta.Compare(earlier, later);
        Assert.Equal(3, delta.Rows.Count);
        Assert.Equal("Removed", delta.Rows.Single(x => string.Equals(x.CopiedText, "Enabled:Audit Mode", StringComparison.Ordinal)).Disposition);
        Assert.Equal("Added", delta.Rows.Single(x => string.Equals(x.CopiedText, "Enabled:Unsigned System Integrity Policy", StringComparison.Ordinal)).Disposition);
        Assert.Equal("SameCopiedCount", delta.Rows.Single(x => string.Equals(x.CopiedText, "Enabled:UMCI", StringComparison.Ordinal)).Disposition);
        Assert.False(delta.MayApply);
        Assert.False(delta.SourceIndependentlyVerified);
        Assert.False(delta.EffectiveEnforcementKnown);
        Assert.False(delta.RuleSemanticsFullyCompared);
    }

    /// <summary>Repeated copied strings are counted without treating duplicate text as valid settings.</summary>
    [Fact]
    public void DuplicateOccurrencesAreReportedAsCountChanges()
    {
        var earlier = Parse("Enabled:UMCI");
        var later = Parse("Enabled:UMCI", "enabled:umci", "ENABLED:UMCI");
        WdacRuleOptionDeltaRow row = Assert.Single(ReadOnlyWdacRuleOptionDelta.Compare(earlier, later).Rows);
        Assert.Equal("CountChanged", row.Disposition);
        Assert.Equal(1, row.PreviousOccurrences);
        Assert.Equal(3, row.NextOccurrences);
    }

    /// <summary>Source ordering and ASCII case alone do not create an invented effective policy change.</summary>
    [Fact]
    public void CopyOrderAndCaseAreLexicallyGrouped()
    {
        var earlier = Parse("Enabled:UMCI", "Enabled:Audit Mode");
        var later = Parse("enabled:audit mode", "enabled:umci");
        var rows = ReadOnlyWdacRuleOptionDelta.Compare(earlier, later).Rows;
        Assert.Equal(2, rows.Count);
        Assert.All(rows, x => Assert.Equal("SameCopiedCount", x.Disposition));
    }

    /// <summary>Empty copied option sets do not invent policy selections.</summary>
    [Fact]
    public void BothEmptyCopiesReturnNoRows()
    {
        var empty = Parse();
        Assert.Empty(ReadOnlyWdacRuleOptionDelta.Compare(empty, empty).Rows);
    }

    /// <summary>Null and inconsistent candidates cannot be admitted as authentic rule options.</summary>
    [Fact]
    public void NullAndWrongCountCandidatesAreRejected()
    {
        var valid = Parse("Enabled:UMCI");
        Assert.Throws<ArgumentNullException>(() => ReadOnlyWdacRuleOptionDelta.Compare(null!, valid));
        Assert.Throws<ArgumentNullException>(() => ReadOnlyWdacRuleOptionDelta.Compare(valid, null!));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(
            valid with { RuleOptions = 2 }, valid));
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(
            valid with { SourceRuleOptions = null! }, valid));
    }

    /// <summary>A forged ordinal cannot be silently treated as the original XML ordering.</summary>
    [Fact]
    public void ForgedOrdinalFailsClosed()
    {
        var valid = Parse("Enabled:UMCI");
        var forged = valid with { SourceRuleOptions = [new("Enabled:UMCI", 2, false)] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>Source duplicate flags must agree with prior observed case-insensitive text.</summary>
    [Fact]
    public void ForgedDuplicateFlagFailsClosed()
    {
        var valid = Parse("Enabled:UMCI", "enabled:umci");
        var forged = valid with
        {
            SourceRuleOptions = [new("Enabled:UMCI", 1, false), new("enabled:umci", 2, false)],
        };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>A false duplicate on the first occurrence is also invalid evidence.</summary>
    [Fact]
    public void FirstOccurrenceCannotClaimDuplicate()
    {
        var valid = Parse("Enabled:UMCI");
        var forged = valid with { SourceRuleOptions = [new("Enabled:UMCI", 1, true)] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>Copied source text remains bounded and cannot contain hidden controls.</summary>
    /// <param name="text">Untrusted copied source option text to reject.</param>
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(" Enabled:UMCI")]
    [InlineData("Enabled:UMCI ")]
    [InlineData("Enabled:\u0000UMCI")]
    public void SyntheticMalformedOptionTextFailsClosed(string text)
    {
        var valid = Parse("Enabled:UMCI");
        var forged = valid with { SourceRuleOptions = [new(text, 1, false)] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>More than 1024 purported copied option records remain inadmissible.</summary>
    [Fact]
    public void UnboundedOptionCountIsRejected()
    {
        var valid = Parse("Enabled:UMCI");
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(
            valid with { RuleOptions = 1025 }, valid));
    }

    /// <summary>The copied text is evidence, not a validated Windows policy rule definition.</summary>
    [Fact]
    public void InventedOptionRemainsSourceOnly()
    {
        var p = Parse("NotReal:NoSuchOption");
        var delta = ReadOnlyWdacRuleOptionDelta.Compare(Parse(), p);
        Assert.Equal("Added", Assert.Single(delta.Rows).Disposition);
        Assert.False(delta.MayApply);
        Assert.False(delta.EffectiveEnforcementKnown);
    }

    private static ReadOnlyWdacXmlCandidate Parse(params string[] options)
    {
        string body = string.Concat(options.Select(x => "<Rule><Option>" + x + "</Option></Rule>"));
        return ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(Head + body + End));
    }
}
