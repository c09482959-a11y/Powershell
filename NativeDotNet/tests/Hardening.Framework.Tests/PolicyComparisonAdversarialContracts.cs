// <copyright file="PolicyComparisonAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Checks policy comparison against conflicting typed values and unverified live observations.</summary>
public sealed class PolicyComparisonAdversarialContracts
{
    /// <summary>Both operands must have matching typed DWORD prefixes and represent valid 32-bit unsigned numbers.</summary>
    /// <param name="actual">The untrusted observed registry value.</param>
    /// <param name="desired">The configured registry target.</param>
    /// <param name="expected">Whether an exact typed match is valid.</param>
    [Theory]
    [InlineData("DWORD:1", "DWORD:0x1", true)]
    [InlineData("DWORD:0x1", "DWORD:1", true)]
    [InlineData("DWORD:1", "DWORD:2", false)]
    [InlineData("DWORD:4294967296", "DWORD:4294967296", false)]
    [InlineData("DWORD:-1", "DWORD:-1", false)]
    [InlineData("DWORD:0x", "DWORD:0x", false)]
    [InlineData("DWORD:1", "QWORD:1", false)]
    [InlineData("QWORD:1", "DWORD:1", false)]
    [InlineData("SZ:1", "DWORD:1", false)]
    [InlineData("DWORD:1", "SZ:1", false)]
    public void RegistryDwordTypedComparisonRejectsAmbiguousOrMismatchedValues(string actual, string desired, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>QWORD comparisons must match exact width, reject overflow and reject DWORD/QWORD aliasing.</summary>
    /// <param name="actual">The untrusted observed registry value.</param>
    /// <param name="desired">The configured registry target.</param>
    /// <param name="expected">Whether the values are typed-equivalent.</param>
    [Theory]
    [InlineData("QWORD:1", "QWORD:0x1", true)]
    [InlineData("QWORD:18446744073709551615", "QWORD:0xFFFFFFFFFFFFFFFF", true)]
    [InlineData("QWORD:18446744073709551616", "QWORD:18446744073709551616", false)]
    [InlineData("QWORD:-1", "QWORD:-1", false)]
    [InlineData("DWORD:1", "QWORD:1", false)]
    [InlineData("QWORD:1", "DWORD:1", false)]
    public void RegistryQwordTypedComparisonCannotSubstituteOtherRegistryKinds(string actual, string desired, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal)) with { Value = "QWORD:1" };
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>SMB1 local control accepts exactly the documented disabled, removed or absent observation states.</summary>
    /// <param name="actual">The independent current observation.</param>
    /// <param name="desired">The configured comparison target.</param>
    /// <param name="expected">Whether the comparison is a supported exact match.</param>
    [Theory]
    [InlineData("Disabled", "Disabled", true)]
    [InlineData("DisabledWithPayloadRemoved", "Disabled", true)]
    [InlineData("Absent", "Disabled", true)]
    [InlineData("Enabled", "Disabled", false)]
    [InlineData("disabled", "Disabled", false)]
    [InlineData("Absent", "Enabled", false)]
    [InlineData("DisabledWithPayloadRemoved", "Enabled", false)]
    public void Smb1LocalObservationsAreContextSensitive(string actual, string desired, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "L001", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>NetBIOS over TCP/IP observations must report at least one adapter in the canonical bounded form.</summary>
    /// <param name="actual">The independent current observation.</param>
    /// <param name="expected">Whether a local NetBIOS-disabled match is supported.</param>
    [Theory]
    [InlineData("Disabled (1 adapters)", true)]
    [InlineData("Disabled (2 adapters)", true)]
    [InlineData("Disabled (0 adapters)", false)]
    [InlineData("Disabled (-1 adapters)", false)]
    [InlineData("Disabled (x adapters)", false)]
    [InlineData("Disabled (1 adapter)", false)]
    [InlineData("Disabled adapters", false)]
    [InlineData("disabled (1 adapters)", false)]
    public void NetbiosLocalObservationCannotInventDisabledAdapterState(string actual, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "L002", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, "Disabled on adapters"));
    }

    /// <summary>Missing policy or live confidence never qualifies a selected registry control as enforced.</summary>
    /// <param name="applicable">Whether build support was independently checked.</param>
    /// <param name="selected">Whether the control was explicitly targeted.</param>
    /// <param name="policyKnown">Whether the current policy was observed.</param>
    /// <param name="policy">The untrusted observed policy string.</param>
    /// <param name="liveKnown">Whether the current live state was observed.</param>
    /// <param name="live">The untrusted live state string.</param>
    /// <param name="expected">The exact non-authorizing status.</param>
    [Theory]
    [InlineData(false, true, true, "DWORD:1", true, "DWORD:1", "Unsupported build")]
    [InlineData(true, false, true, "DWORD:1", true, "DWORD:1", "Not targeted")]
    [InlineData(true, true, false, "DWORD:1", true, "DWORD:1", "Unknown / unreadable")]
    [InlineData(true, true, true, "DWORD:0", true, "DWORD:1", "Change needed")]
    [InlineData(true, true, true, "DWORD:1", false, "", "Policy matches; live unknown")]
    [InlineData(true, true, true, "DWORD:1", true, "DWORD:0", "Policy matches; live differs")]
    [InlineData(true, true, true, "DWORD:1", true, "DWORD:1", "Configuration matches; effect not verified")]
    public void RegistryStatusKeepsApplicabilitySelectionAndObservationConfidenceDistinct(
        bool applicable, bool selected, bool policyKnown, string policy, bool liveKnown, string live, string expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Status(row, applicable, selected, policyKnown, policy, liveKnown, live));
    }

    /// <summary>A matching per-user policy requires a separate logon check, regardless of the live observer.</summary>
    [Fact]
    public void UserPolicyMatchNeverClaimsImmediateEnforcement()
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal)) with { Scope = "User" };
        var actual = PolicyComparison.Status(
            row,
            applicable: true,
            selected: true,
            policyKnown: true,
            policy: "DWORD:1",
            liveKnown: true,
            live: "DWORD:1");
        Assert.Equal("Policy matches; user logon check", actual);
    }

    /// <summary>Security rights must match canonical distinct ordinal SID sets, never raw string ordering.</summary>
    /// <param name="actual">The observed rights assignment.</param>
    /// <param name="desired">The target rights assignment.</param>
    /// <param name="expected">Whether the observed canonical set equals the target set.</param>
    [Theory]
    [InlineData("*S-1-5-18,*S-1-5-19", "*S-1-5-19,*S-1-5-18", true)]
    [InlineData("*S-1-5-18", "*S-1-5-19", false)]
    [InlineData("*S-1-5-18,*S-1-5-18", "*S-1-5-18", false)]
    [InlineData("S-1-5-18", "S-1-5-18", false)]
    public void UserRightsIdentityComparisonRejectsAliasAndDuplicates(string actual, string desired, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "S011", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>Null equality operands must be rejected at the exact public argument boundary.</summary>
    [Fact]
    public void NullRegistryOperandsCannotBypassNamedPreconditionChecks()
    {
        var entry = Catalog.LoadEmbedded().Single(row => string.Equals(row.Id, "R001", StringComparison.Ordinal));
        var nullEntry = Assert.Throws<ArgumentNullException>(() => PolicyComparison.Equal(null!, "DWORD:1", "DWORD:1"));
        var nullActual = Assert.Throws<ArgumentNullException>(() => PolicyComparison.Equal(entry, null!, "DWORD:1"));
        var nullDesired = Assert.Throws<ArgumentNullException>(() => PolicyComparison.Equal(entry, "DWORD:1", null!));
        Assert.Equal("entry", nullEntry.ParamName);
        Assert.Equal("actual", nullActual.ParamName);
        Assert.Equal("desired", nullDesired.ParamName);
    }

    /// <summary>A null control cannot silently be classified as unsupported rather than rejected.</summary>
    [Fact]
    public void NullStatusEntryCannotBeClassifiedAsUnsupported()
    {
        var failure = Assert.Throws<ArgumentNullException>(() =>
            PolicyComparison.Status(null!, false, false, false, string.Empty, false, string.Empty));
        Assert.Equal("entry", failure.ParamName);
    }

    /// <summary>Malformed truncated registry observations cannot cause slicing errors or typed aliasing.</summary>
    /// <param name="actual">The observed untrusted value.</param>
    /// <param name="desired">The required typed value.</param>
    [Theory]
    [InlineData("x", "QWORD:1")]
    [InlineData("QWORD:1", "x")]
    [InlineData("x", "DWORD:1")]
    [InlineData("DWORD:1", "x")]
    public void TruncatedTypedRegistryValuesAreRejectedWithoutThrowing(string actual, string desired)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        Assert.False(PolicyComparison.Equal(row, actual, desired));
    }

    /// <summary>Local adapter classification requires the matching control identity and exact target.</summary>
    [Fact]
    public void NetbiosAdapterObservationCannotMatchUnrelatedPolicyOrTarget()
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "L002", StringComparison.Ordinal));
        Assert.False(PolicyComparison.Equal(row with { Id = "L999" }, "Disabled (1 adapters)", "Disabled on adapters"));
        Assert.False(PolicyComparison.Equal(row, "Disabled (1 adapters)", "Other"));
    }

    /// <summary>Security rights parsing is gated by both the Security kind and exact Privilege Rights key.</summary>
    [Fact]
    public void PrivilegeRightsIdentityMatchingIsForbiddenForUnrelatedAdapterKinds()
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "S011", StringComparison.Ordinal));
        const string actual = "*S-1-5-18,*S-1-5-19";
        const string desired = "*S-1-5-19,*S-1-5-18";
        Assert.True(PolicyComparison.Equal(row, actual, desired));
        Assert.False(PolicyComparison.Equal(row with { Kind = "Local" }, actual, desired));
        Assert.False(PolicyComparison.Equal(row with { Key = "Unrelated" }, actual, desired));
    }

    /// <summary>SID authority and subauthority maxima are valid inclusive boundaries, not overflows.</summary>
    /// <param name="actual">The tested exact canonical SID assignment.</param>
    /// <param name="expected">Whether all SID numeric fields are within their respective inclusive maxima.</param>
    [Theory]
    [InlineData("*S-1-281474976710655-4294967295", true)]
    [InlineData("*S-1-281474976710656-4294967295", false)]
    [InlineData("*S-1-281474976710655-4294967296", false)]
    [InlineData("*S-1-0-0", true)]
    public void CanonicalSidAuthorityAndSubauthorityLimitsAreInclusive(string actual, bool expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "S011", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, actual));
    }

    /// <summary>Exactly sixteen canonical SID numeric elements are permitted; seventeen are rejected.</summary>
    /// <param name="numberOfSegments">Total authority and subauthority numeric components.</param>
    /// <param name="expected">Whether the canonical SID falls inside the accepted component bound.</param>
    [Theory]
    [InlineData(16, true)]
    [InlineData(17, false)]
    [InlineData(1, false)]
    public void SidComponentCountBoundaryIsInclusiveAtSixteen(int numberOfSegments, bool expected)
    {
        var actual = "*S-1-" + string.Join("-", Enumerable.Repeat("1", numberOfSegments));
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "S011", StringComparison.Ordinal));
        Assert.Equal(expected, PolicyComparison.Equal(row, actual, actual));
    }

    /// <summary>Long, otherwise canonical identity sets must fail closed at the 64KiB parser boundary.</summary>
    [Fact]
    public void OversizedCanonicalSidSetIsRejectedBeforeItsContentCanMatch()
    {
        var suffix = string.Join("-", Enumerable.Repeat("4294967295", 10));
        var actual = string.Join(",", Enumerable.Range(1, 700)
            .Select(index => string.Create(System.Globalization.CultureInfo.InvariantCulture, $"*S-1-281474976710655-{index}-{suffix}")));
        Assert.True(actual.Length > 65_536);
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "S011", StringComparison.Ordinal));
        Assert.False(PolicyComparison.Equal(row, actual, actual));
    }

    /// <summary>Malformed NetBIOS status text must not be accepted when only the prefix and number match.</summary>
    [Fact]
    public void NetbiosMalformedTenCharacterSuffixCannotPassTheDisabledAdapterGate()
    {
        const string malformed = "Disabled (1 xxxxxxxx)";
        Assert.Equal(21, malformed.Length);
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "L002", StringComparison.Ordinal));
        Assert.False(PolicyComparison.Equal(row, malformed, "Disabled on adapters"));
    }

    /// <summary>Exactly 65,536 canonical SID characters remain an accepted inclusive boundary.</summary>
    [Fact]
    public void ExactlySixtyFourKiBCanonicalSidSetRemainsAcceptable()
    {
        var first = Enumerable.Range(1, 5_545)
            .Select(i => "*S-1-5-" + i.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var finalSid = "*S-1-281474976710655-" + string.Join("-", Enumerable.Repeat("4294967295", 7)) + "-12345";
        var bounded = string.Join(",", first.Append(finalSid));
        Assert.Equal(65_536, bounded.Length);
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "S011", StringComparison.Ordinal));
        Assert.True(PolicyComparison.Equal(row, bounded, bounded));
    }
}
