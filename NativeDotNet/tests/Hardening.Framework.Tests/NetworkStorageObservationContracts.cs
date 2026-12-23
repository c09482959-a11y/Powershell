// <copyright file="NetworkStorageObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Globalization;
using Xunit;

/// <summary>Proves raw native firewall and volume observations cannot silently become compliance verdicts.</summary>
public sealed class NetworkStorageObservationContracts
{
    /// <summary>Valid raw firewall values remain explicitly non-authorizing.</summary>
    [Fact]
    public void FirewallProfileFormatsWithoutGrantingPolicyAuthority()
    {
        string profile = ReadOnlyNetworkStorageObservations.DecodeFirewallProfile("Domain", true, 2, 1);
        Assert.Contains("Enabled=True", profile, StringComparison.Ordinal);
        Assert.Contains("raw inbound=2", profile, StringComparison.Ordinal);
        Assert.Contains("not a compliance or effective-enforcement verdict", profile, StringComparison.Ordinal);
    }

    /// <summary>Unknown, invalid, and absent profile data cannot become known status.</summary>
    /// <param name="name">The candidate profile identifier.</param>
    /// <param name="enabled">The reported enabled flag, when available.</param>
    /// <param name="inbound">Raw inbound action, when available.</param>
    /// <param name="outbound">Raw outbound action, when available.</param>
    [Theory]
    [InlineData("Guest", true, 1U, 2U)]
    [InlineData("Public", null, 1U, 2U)]
    [InlineData("Private", true, 9U, 2U)]
    [InlineData("Domain", true, 1U, null)]
    public void FirewallUnknownCasesFailClosed(string? name, bool? enabled, uint? inbound, uint? outbound)
    {
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.DecodeFirewallProfile(name, enabled, inbound, outbound), StringComparison.Ordinal);
    }

    /// <summary>Bounded BitLocker aggregates contain no per-volume identifiers.</summary>
    [Fact]
    public void BitLockerAggregateNeverExposesVolumeIdentityOrCompliance()
    {
        string report = ReadOnlyNetworkStorageObservations.SummarizeBitLocker([
            (1U, 1U),
            (0U, 0U),
            (2U, 2U),
        ]);
        Assert.Contains("raw protection-code 1=1", report, StringComparison.Ordinal);
        Assert.Contains("raw protection-code 0=1", report, StringComparison.Ordinal);
        Assert.Contains("raw protection-code 2=1", report, StringComparison.Ordinal);
        Assert.Contains("not used as compliance proof", report, StringComparison.Ordinal);
    }

    /// <summary>Each raw provider conversion code is counted without creating a compliance verdict.</summary>
    /// <param name="conversion">One source-defined raw conversion-state code.</param>
    [Theory]
    [InlineData(0U)]
    [InlineData(1U)]
    [InlineData(2U)]
    [InlineData(3U)]
    [InlineData(4U)]
    [InlineData(5U)]
    public void BitLockerEachConversionCodeRemainsAnUnqualifiedCount(uint conversion)
    {
        string report = ReadOnlyNetworkStorageObservations.SummarizeBitLocker([(1U, conversion)]);
        Assert.Contains(
            "raw conversion-code " + conversion.ToString(CultureInfo.InvariantCulture) + "=1",
            report,
            StringComparison.Ordinal);
        Assert.Contains("not used as compliance proof", report, StringComparison.Ordinal);
        Assert.DoesNotContain("compliant", report, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Invalid, missing, empty and oversized volume sets are non-authorizing.</summary>
    [Fact]
    public void BitLockerIncompleteAndExcessiveVolumePopulationFailsClosed()
    {
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.SummarizeBitLocker([]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.SummarizeBitLocker([(null, 1U)]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.SummarizeBitLocker([(1U, 8U)]), StringComparison.Ordinal);
        Assert.Contains(
            "Unknown",
            ReadOnlyNetworkStorageObservations.SummarizeBitLocker(
            Enumerable.Repeat<(uint? Protection, uint? Conversion)>((1U, 1U), 65)),
            StringComparison.Ordinal);
    }

    /// <summary>Each documented WMI volume role is only a raw non-authorizing count.</summary>
    /// <param name="code">One official volume type code.</param>
    [Theory]
    [InlineData(0U)]
    [InlineData(1U)]
    [InlineData(2U)]
    public void BitLockerVolumeRoleRawCodesDoNotGrantComplianceAuthority(uint code)
    {
        string report = ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes([code]);
        Assert.Contains(
            "raw type-code " + code.ToString(CultureInfo.InvariantCulture) + "=1",
            report,
            StringComparison.Ordinal);
        Assert.Contains("not encryption or compliance proof", report, StringComparison.Ordinal);
    }

    /// <summary>Empty, malformed and excessive volume role observations fail closed.</summary>
    [Fact]
    public void BitLockerVolumeRoleInvalidInputsFailClosed()
    {
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes([]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes([null]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes([3U]), StringComparison.Ordinal);
        Assert.Contains(
            "Unknown",
            ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes(Enumerable.Repeat<uint?>(0U, 65)),
            StringComparison.Ordinal);
    }

    /// <summary>Every documented volume role is counted without per-volume IDs.</summary>
    [Fact]
    public void BitLockerVolumeRolesAggregateWithoutIdentifiers()
    {
        string report = ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes([0U, 1U, 2U]);
        Assert.Contains("raw type-code 0=1", report, StringComparison.Ordinal);
        Assert.Contains("raw type-code 1=1", report, StringComparison.Ordinal);
        Assert.Contains("raw type-code 2=1", report, StringComparison.Ordinal);
        Assert.DoesNotContain("DeviceID", report, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Skewed volume populations must not duplicate an unrelated raw type count.</summary>
    [Fact]
    public void BitLockerVolumeRoleSkewedCountsDoNotReuseTheWrongType()
    {
        string report = ReadOnlyNetworkStorageObservations.SummarizeBitLockerVolumeTypes([1U, 1U, 2U]);
        Assert.Contains("raw type-code 0=0", report, StringComparison.Ordinal);
        Assert.Contains("raw type-code 1=2", report, StringComparison.Ordinal);
        Assert.Contains("raw type-code 2=1", report, StringComparison.Ordinal);
        Assert.Contains("not encryption or compliance proof", report, StringComparison.Ordinal);
    }

    /// <summary>Host-dependent WMI results always disclose the missing effective-rule and custody evidence.</summary>
    [Fact]
    public void NativeFirewallAndBitLockerReadingsAreExplicitlyNonAuthorizing()
    {
        var firewall = ReadOnlyNetworkStorageObservations.ReadFirewall();
        var volumes = ReadOnlyNetworkStorageObservations.ReadBitLocker();
        Assert.Equal(5, firewall.Count);
        Assert.Equal(4, volumes.Count);
        Assert.Contains("Unknown", firewall[4], StringComparison.Ordinal);
        Assert.Contains("Volume-type indicators:", volumes[2], StringComparison.Ordinal);
        Assert.Contains("Unknown", volumes[3], StringComparison.Ordinal);
        Assert.StartsWith("Firewall:", firewall[0], StringComparison.Ordinal);
        Assert.StartsWith("BitLocker:", volumes[0], StringComparison.Ordinal);
    }
}
