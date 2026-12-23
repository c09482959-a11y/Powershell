// <copyright file="ReadOnlyWdacRuleOptionDeltaBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using Xunit;

/// <summary>Additional fail-closed copied WDAC option-delta boundary and concurrency checks.</summary>
public sealed class ReadOnlyWdacRuleOptionDeltaBoundaryContracts
{
    private const string Prefix = "<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\"><Rules>";
    private const string Suffix = "</Rules></SiPolicy>";

    /// <summary>The maximum admitted copied source count remains bounded and never authorizes deployment.</summary>
    [Fact]
    public void UpperBoundCopyNeverGrantsAuthority()
    {
        string[] maximum = Enumerable.Repeat("Enabled:UMCI", 1024).ToArray();
        var candidate = Parse(maximum);
        WdacRuleOptionDeltaRow row = Assert.Single(ReadOnlyWdacRuleOptionDelta.Compare(Parse(), candidate).Rows);
        Assert.Equal(1024, row.NextOccurrences);
        Assert.Equal("Added", row.Disposition);
        Assert.False(ReadOnlyWdacRuleOptionDelta.Compare(Parse(), candidate).MayApply);
    }

    /// <summary>Forged negative count fails closed independently of the source-list count.</summary>
    [Fact]
    public void NegativeDeclaredSourceCountIsRejected()
    {
        var valid = Parse("Enabled:UMCI");
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(
            valid with { RuleOptions = -1 }, valid));
    }

    /// <summary>Forged overlong text remains inadmissible even if the source reports one entry.</summary>
    [Fact]
    public void OversizedCopiedOptionTextIsRejected()
    {
        var valid = Parse("Enabled:UMCI");
        var forged = valid with { SourceRuleOptions = [new(new string('A', 257), 1, false)] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>Null entry injection cannot produce an apparently empty comparison row.</summary>
    [Fact]
    public void NullSourceEntryIsRejected()
    {
        var valid = Parse("Enabled:UMCI");
        var forged = valid with { SourceRuleOptions = [null!] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>Every embedded control character is rejected on revalidation.</summary>
    /// <param name="text">Injected copied-source option text.</param>
    [Theory]
    [InlineData("Enabled:\nUMCI")]
    [InlineData("Enabled:\rUMCI")]
    [InlineData("Enabled:\tUMCI")]
    public void SourceControlCharactersAreRejected(string text)
    {
        var valid = Parse("Enabled:UMCI");
        var forged = valid with { SourceRuleOptions = [new(text, 1, false)] };
        Assert.Throws<InvalidDataException>(() => ReadOnlyWdacRuleOptionDelta.Compare(forged, valid));
    }

    /// <summary>A source-only comparison cannot mistake a single copy for enforced policy.</summary>
    [Fact]
    public void OneSidedCopyPreservesUncertainty()
    {
        var delta = ReadOnlyWdacRuleOptionDelta.Compare(Parse("Enabled:Audit Mode"), Parse());
        Assert.Equal("Removed", Assert.Single(delta.Rows).Disposition);
        Assert.False(delta.MayApply);
        Assert.False(delta.SourceIndependentlyVerified);
        Assert.False(delta.EffectiveEnforcementKnown);
        Assert.False(delta.RuleSemanticsFullyCompared);
    }

    /// <summary>Repeated independent calls remain deterministic under bounded parallel execution.</summary>
    [Fact]
    public void ConcurrentReadOnlyComparisonsStayDeterministic()
    {
        var before = Parse("Enabled:UMCI", "Enabled:Audit Mode");
        var after = Parse("enabled:umci", "Enabled:UMCI", "Enabled:Unsigned System Integrity Policy");
        string expected = string.Join("|", ReadOnlyWdacRuleOptionDelta.Compare(before, after).Rows
            .Select(row => row.CopiedText + ":" + row.Disposition + ":" + row.NextOccurrences));
        Parallel.For(0, 32, _ =>
        {
            string actual = string.Join("|", ReadOnlyWdacRuleOptionDelta.Compare(before, after).Rows
                .Select(row => row.CopiedText + ":" + row.Disposition + ":" + row.NextOccurrences));
            Assert.Equal(expected, actual);
        });
    }

    /// <summary>Case-only changes do not manufacture policy-semantic assertions.</summary>
    [Fact]
    public void CaseOnlySourceChangesStayLexical()
    {
        var previous = Parse("Enabled:UMCI");
        var next = Parse("enabled:umci");
        WdacRuleOptionDeltaPreview delta = ReadOnlyWdacRuleOptionDelta.Compare(previous, next);
        Assert.Equal("SameCopiedCount", Assert.Single(delta.Rows).Disposition);
        Assert.False(delta.RuleSemanticsFullyCompared);
    }

    private static ReadOnlyWdacXmlCandidate Parse(params string[] options)
    {
        string body = string.Concat(options.Select(option => "<Rule><Option>" + option + "</Option></Rule>"));
        return ReadOnlyWdacXmlPreview.Parse(Encoding.UTF8.GetBytes(Prefix + body + Suffix));
    }
}
