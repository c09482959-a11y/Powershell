// <copyright file="SecurityRightsIteratorBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Ensures untrusted read-only security-right evidence is bounded and fails closed.</summary>
public sealed class SecurityRightsIteratorBoundaryContracts
{
    private static readonly string?[] DisposalSidFixture = ["S-1-5-19"];

    /// <summary>A recoverable iterator error cannot escape as a failure of the entire security report.</summary>
    /// <param name="stage">The injected provider failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void ProviderIteratorFailureReturnsUnknown(string stage)
    {
        var observed = SecurityPolicyReader.FormatRights(BrokenSids(stage));
        Assert.False(observed.Known);
        Assert.StartsWith("Unknown - ", observed.Display, StringComparison.Ordinal);
    }

    /// <summary>Untrusted population beyond the hard admission limit must remain unknown.</summary>
    [Fact]
    public void MoreThanMaximumSidPopulationDoesNotProduceKnownRights()
    {
        var values = Enumerable.Range(0, 4097).Select(ValidSid);
        var observed = SecurityPolicyReader.FormatRights(values);
        Assert.False(observed.Known);
    }

    /// <summary>A moderate input population must not create an oversized known report.</summary>
    [Fact]
    public void OversizedResultDoesNotProduceKnownRights()
    {
        var values = Enumerable.Range(0, 3000).Select(ValidSid);
        var observed = SecurityPolicyReader.FormatRights(values);
        Assert.False(observed.Known);
    }

    /// <summary>The existing sorted and starred SID representation remains unchanged.</summary>
    [Fact]
    public void TwoValidSidsRemainCanonicalAndSorted()
    {
        var observed = SecurityPolicyReader.FormatRights(["S-1-5-32-544", "S-1-5-19"]);
        Assert.True(observed.Known);
        Assert.Equal("*S-1-5-19,*S-1-5-32-544", observed.Display);
    }

    /// <summary>An empty privilege assignment retains the original known-empty interpretation.</summary>
    [Fact]
    public void EmptyRightsRemainKnownEmpty()
    {
        var observed = SecurityPolicyReader.FormatRights(Array.Empty<string>());
        Assert.True(observed.Known);
        Assert.Equal(string.Empty, observed.Display);
    }

    /// <summary>Duplicate identities remain invalid even under the bounded enumerator.</summary>
    [Fact]
    public void DuplicateSidsRemainUnknown()
    {
        var observed = SecurityPolicyReader.FormatRights(["S-1-5-19", "S-1-5-19"]);
        Assert.False(observed.Known);
    }

    /// <summary>A null principal never becomes an effective assignment.</summary>
    [Fact]
    public void NullSidRemainsUnknown()
    {
        var observed = SecurityPolicyReader.FormatRights([null]);
        Assert.False(observed.Known);
    }

    private static string ValidSid(int index) => "S-1-5-21-100-200-300-" +
        (index + 100).ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static IEnumerable<string?> BrokenSids(string stage) => stage switch
    {
        "acquire" => new ThrowOnAcquire(),
        "advance" => ThrowOnAdvance(),
        "dispose" => new FaultingDisposalSequence<string?>(DisposalSidFixture),
        _ => throw new InvalidOperationException("Unexpected iterator failure mode."),
    };

    private static IEnumerable<string?> ThrowOnAdvance()
    {
        yield return "S-1-5-19";
        throw new InvalidOperationException("Synthetic MoveNext failure.");
    }

    private sealed class ThrowOnAcquire : IEnumerable<string?>
    {
        public IEnumerator<string?> GetEnumerator() =>
            throw new UnauthorizedAccessException("Synthetic GetEnumerator failure.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
