// <copyright file="CodeIntegrityLogCapacityContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Pure Code Integrity event-log DWORD parsing never enables policy mutation or claims enforcement.</summary>
public sealed class CodeIntegrityLogCapacityContracts
{
    /// <summary>Normal observed channel capacity remains a read-only configuration observation.</summary>
    [Fact]
    public void ValidLocalDwordHasExplicitUnknownEnforcement()
    {
        string summary = ReadOnlyCodeIntegrityLogCapacity.Summarize(1048576, null);
        Assert.Contains("1048576 bytes", summary, StringComparison.Ordinal);
        Assert.Contains("effective enforcement Unknown", summary, StringComparison.Ordinal);
        Assert.DoesNotContain("compliant", summary, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Two DWORDs are combined without signed low-word corruption.</summary>
    [Fact]
    public void SignedLowDwordWrapsButDoesNotInterpretAsNegativeCapacity()
    {
        string summary = ReadOnlyCodeIntegrityLogCapacity.Summarize(-1, 1);
        Assert.Contains("8589934591 bytes", summary, StringComparison.Ordinal);
        Assert.Contains("configuration only", summary, StringComparison.Ordinal);
    }

    /// <summary>Untrusted REG_QWORD/string substitutions and out-of-bounds high words are rejected.</summary>
    [Fact]
    public void InvalidNumericTypesAreUnknown()
    {
        foreach (var (low, high) in new (object?, object?)[]
        {
            (null, null),
            (0, null),
            (0, 0),
            ("1048576", 0),
            (1048576L, 0),
            (1048576, "1"),
            (1048576, -1),
        })
        {
            string status = ReadOnlyCodeIntegrityLogCapacity.Summarize(low, high);
            Assert.Contains("Unknown (missing, inaccessible or invalid", status, StringComparison.Ordinal);
        }
    }

    /// <summary>Valid combinations must never assert enforcement or make a policy change.</summary>
    [Fact]
    public void HighDwordAndUpperBoundAreCombinedPrecisely()
    {
        string status = ReadOnlyCodeIntegrityLogCapacity.Summarize(uint.MaxValue, int.MaxValue);
        Assert.Contains(long.MaxValue.ToString(System.Globalization.CultureInfo.InvariantCulture), status, StringComparison.Ordinal);
        Assert.Contains("effective enforcement Unknown", status, StringComparison.Ordinal);
    }

    /// <summary>The raw on-disk size is never an indication of effective enforcement.</summary>
    [Fact]
    public void ExactSingleDwordSummaryRetainsNonAuthorizingProvenance()
    {
        Assert.Equal(
            "Code Integrity Operational event-log capacity: 1048576 bytes (registry configuration only; actual retention and effective enforcement Unknown).",
            ReadOnlyCodeIntegrityLogCapacity.Summarize(1048576, null));
    }

    /// <summary>Every representable split DWORD must retain its full 64-bit byte count.</summary>
    /// <param name="low">Untrusted low DWORD.</param>
    /// <param name="high">Untrusted high DWORD.</param>
    /// <param name="expected">Exact expected number of bytes.</param>
    [Theory]
    [InlineData(0, 1, "4294967296")]
    [InlineData(1, 1, "4294967297")]
    [InlineData(-1, 1, "8589934591")]
    [InlineData(1, 0, "1")]
    public void SplitDwordBoundaryReportsExactUnqualifiedByteCount(int low, int high, string expected)
    {
        Assert.Equal(
            "Code Integrity Operational event-log capacity: " + expected +
            " bytes (registry configuration only; actual retention and effective enforcement Unknown).",
            ReadOnlyCodeIntegrityLogCapacity.Summarize(low, high));
    }

    /// <summary>Invalid registry value types never become certified capacity or enforcement.</summary>
    [Fact]
    public void MoreMalformedDwordValuesMustPreserveExactUnknownState()
    {
        const string unknown =
            "Code Integrity Operational event-log capacity: Unknown (missing, inaccessible or invalid registry configuration); effective enforcement Unknown.";
        foreach (var (low, high) in new (object?, object?)[]
        {
            (null, 1),
            (1, -1),
            (1, uint.MaxValue),
            (1, "0"),
            (1, 1L),
            (1, true),
            (true, null),
            (new object(), null),
        })
        {
            Assert.Equal(unknown, ReadOnlyCodeIntegrityLogCapacity.Summarize(low, high));
        }
    }
}
