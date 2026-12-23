// <copyright file="ReadOnlyDefenderAsrProviderBoundsContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Globalization;
using Xunit;

/// <summary>Native Defender ASR provider arrays are bounded before conversion and never grant policy authority.</summary>
public sealed class ReadOnlyDefenderAsrProviderBoundsContracts
{
    private static readonly int[] OneConfiguredBlock = [1];
    private static readonly string First = Guid.Parse("11111111-1111-1111-1111-111111111111").ToString("D", CultureInfo.InvariantCulture);

    /// <summary>All supported WMI numeric array forms produce the same safe native read-only configured-action report.</summary>
    /// <param name="kind">One supported provider array type.</param>
    [Theory]
    [InlineData("int")]
    [InlineData("byte")]
    [InlineData("ushort")]
    [InlineData("uint")]
    public void AcceptedProviderArrayTypesShowConfiguredActionsWithoutIds(string kind)
    {
        object actions = kind switch
        {
            "int" => new int[] { 1 },
            "byte" => new byte[] { 1 },
            "ushort" => new ushort[] { 1 },
            "uint" => new uint[] { 1 },
            _ => throw new InvalidOperationException("Unknown test action array."),
        };
        string result = ReadOnlyDefenderAsrObservations.DecodeRawRules(new[] { First }, actions);
        Assert.Contains("raw rule pairs=1", result, StringComparison.Ordinal);
        Assert.Contains("raw action 1=1", result, StringComparison.Ordinal);
        Assert.Contains("configured Block=1", result, StringComparison.Ordinal);
        Assert.Contains("configured Disabled=0", result, StringComparison.Ordinal);
        Assert.Contains("configured Audit=0", result, StringComparison.Ordinal);
        Assert.Contains("configured Warn=0", result, StringComparison.Ordinal);
        Assert.Contains("not an effective-enforcement or compliance verdict", result, StringComparison.Ordinal);
        Assert.DoesNotContain(First, result, StringComparison.Ordinal);
    }

    /// <summary>Provider arrays with 257 entries fail closed before any conversion of an excessive payload.</summary>
    /// <param name="kind">One supported type that must be bounded.</param>
    [Theory]
    [InlineData("int")]
    [InlineData("byte")]
    [InlineData("ushort")]
    [InlineData("uint")]
    public void ExcessiveProviderActionArrayAlwaysReturnsUnknown(string kind)
    {
        object values = kind switch
        {
            "int" => new int[257],
            "byte" => new byte[257],
            "ushort" => new ushort[257],
            "uint" => new uint[257],
            _ => throw new InvalidOperationException("Unknown test action array."),
        };
        string result = ReadOnlyDefenderAsrObservations.DecodeRawRules(new[] { First }, values);
        Assert.Contains("Unknown", result, StringComparison.Ordinal);
        Assert.DoesNotContain("configured Block=", result, StringComparison.Ordinal);
    }

    /// <summary>Missing, unsupported and overflowing provider action shapes are never interpreted.</summary>
    /// <param name="kind">Malformed or unsupported provider value.</param>
    [Theory]
    [InlineData("null")]
    [InlineData("string")]
    [InlineData("negative")]
    [InlineData("overflow")]
    [InlineData("mismatch")]
    [InlineData("duplicate")]
    public void MalformedProviderActionInputFailsClosed(string kind)
    {
        object? values = kind switch
        {
            "null" => null,
            "string" => new[] { "1" },
            "negative" => new int[] { -1 },
            "overflow" => new uint[] { uint.MaxValue },
            "mismatch" => new int[] { 1, 2 },
            "duplicate" => new int[] { 1, 1 },
            _ => throw new InvalidOperationException("Unknown test action shape."),
        };
        string[] ids = string.Equals(kind, "duplicate", StringComparison.Ordinal) ? [First, First] : [First];
        string result = ReadOnlyDefenderAsrObservations.DecodeRawRules(ids, values);
        Assert.Contains("Unknown", result, StringComparison.Ordinal);
        Assert.DoesNotContain(First, result, StringComparison.Ordinal);
    }

    /// <summary>Untrusted ID arrays outside the boundary are rejected even when action arrays are short.</summary>
    [Fact]
    public void OversizedRuleIdArrayIsNotAdmitted()
    {
        string[] ids = Enumerable.Repeat(First, 257).ToArray();
        string result = ReadOnlyDefenderAsrObservations.DecodeRawRules(ids, OneConfiguredBlock);
        Assert.Contains("Unknown", result, StringComparison.Ordinal);
        Assert.DoesNotContain("configured Block=", result, StringComparison.Ordinal);
    }

    /// <summary>All four documented configured action codes are visible without identifiers or enforcement claims.</summary>
    [Fact]
    public void ConfiguredActionCountsAreNotEffectiveEnforcement()
    {
        string[] ids =
        [
            First,
            "22222222-2222-2222-2222-222222222222",
            "33333333-3333-3333-3333-333333333333",
            "44444444-4444-4444-4444-444444444444",
        ];
        string report = ReadOnlyDefenderAsrObservations.DecodeRawRules(ids, new byte[] { 0, 1, 2, 6 });
        Assert.Contains("configured Disabled=1", report, StringComparison.Ordinal);
        Assert.Contains("configured Block=1", report, StringComparison.Ordinal);
        Assert.Contains("configured Audit=1", report, StringComparison.Ordinal);
        Assert.Contains("configured Warn=1", report, StringComparison.Ordinal);
        Assert.Contains("not an effective-enforcement or compliance verdict", report, StringComparison.Ordinal);
        foreach (string id in ids)
        {
            Assert.DoesNotContain(id, report, StringComparison.Ordinal);
        }
    }

    /// <summary>Exactly 256 unique native provider pairs are admitted without disclosing rule identifiers.</summary>
    [Fact]
    public void UpperBoundaryIsAcceptedButDoesNotClaimCompliance()
    {
        string[] ids = Enumerable.Range(1, 256)
            .Select(index => "00000000-0000-0000-0000-" + index.ToString("D12", CultureInfo.InvariantCulture))
            .ToArray();
        string report = ReadOnlyDefenderAsrObservations.DecodeRawRules(ids, Enumerable.Repeat((ushort)1, 256).ToArray());
        Assert.Contains("raw rule pairs=256", report, StringComparison.Ordinal);
        Assert.Contains("configured Block=256", report, StringComparison.Ordinal);
        Assert.Contains("not an effective-enforcement or compliance verdict", report, StringComparison.Ordinal);
    }

    /// <summary>Zero configured rules does not certify ASR absent or disabled.</summary>
    [Fact]
    public void EmptyProviderConfigurationRemainsNonAuthorizing()
    {
        string report = ReadOnlyDefenderAsrObservations.DecodeRawRules(Array.Empty<string>(), Array.Empty<uint>());
        Assert.Contains("raw rule pairs=0", report, StringComparison.Ordinal);
        Assert.Contains("configured Block=0", report, StringComparison.Ordinal);
        Assert.Contains("not an effective-enforcement or compliance verdict", report, StringComparison.Ordinal);
    }
}
