// <copyright file="NativeObservationNullContractTests.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Ensures absent native observation identities and SIDs remain explicitly unknown.</summary>
public sealed class NativeObservationNullContractTests
{
    /// <summary>Malformed registry observation identities cannot become known policy evidence.</summary>
    /// <param name="key">The nullable observed registry key.</param>
    /// <param name="name">The nullable observed registry value name.</param>
    [Theory]
    [InlineData(null, "Item")]
    [InlineData("Software\\Example", null)]
    [InlineData(null, null)]
    public void MissingRegistryIdentityRemainsUnknown(string? key, string? name)
    {
        byte[] empty = [0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00];
        var observed = RegistryPolicy.Parse(empty).Observe(key, name);
        Assert.False(observed.Known);
        Assert.Contains("malformed registry policy identity", observed.Display, StringComparison.Ordinal);
    }

    /// <summary>Null SIDs from the native rights reader must never produce a known assignment.</summary>
    [Fact]
    public void MissingSidInNativeRightsResponseRemainsUnknown()
    {
        string?[] reported = ["S-1-5-18", null];
        var observed = SecurityPolicyReader.FormatRights(reported);
        Assert.False(observed.Known);
        Assert.Contains("invalid SID", observed.Display, StringComparison.Ordinal);
    }
}
