// <copyright file="CatalogEntryAdversarialContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Checks exact catalog policy value, adapter, and Windows build boundaries.</summary>
public sealed class CatalogEntryAdversarialContracts
{
    /// <summary>Local policies have exact observation targets distinct from stored values.</summary>
    /// <param name="controlId">Original local control ID.</param>
    /// <param name="expected">Required target observation.</param>
    [Theory]
    [InlineData("L001", "Disabled")]
    [InlineData("L002", "Disabled on adapters")]
    [InlineData("L003", "WPAD entry present")]
    public void LocalControlEffectiveDesiredIsExact(string controlId, string expected)
    {
        var item = Catalog.LoadEmbedded().Single(row => string.Equals(row.Id, controlId, StringComparison.Ordinal));
        Assert.Equal(expected, item.EffectiveDesired);
    }

    /// <summary>Unknown and non-local IDs must preserve the source value without local remapping.</summary>
    [Fact]
    public void NonLocalControlReturnsOriginalDesiredValue()
    {
        var item = Catalog.LoadEmbedded().Single(row => string.Equals(row.Id, "R001", StringComparison.Ordinal));
        Assert.Equal(item.Value, item.EffectiveDesired);
        var changed = item with { Id = "R999", Value = "Unmodified original desired observation" };
        Assert.Equal("Unmodified original desired observation", changed.EffectiveDesired);
    }

    /// <summary>Registry DWORD decoding includes unsigned zero and maximum.</summary>
    /// <param name="raw">Original DWORD representation.</param>
    /// <param name="expected">Decoded exact unsigned value.</param>
    [Theory]
    [InlineData("DWORD:0", 0U)]
    [InlineData("DWORD:1", 1U)]
    [InlineData("DWORD:4294967295", 4294967295U)]
    public void TypedRegistryDwordAcceptsUnsignedBoundary(string raw, uint expected)
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        Assert.Equal(expected, (row with { Value = raw }).RegistryDword);
    }

    /// <summary>Wrong adapter kind or typed value fails closed with its exact diagnostic.</summary>
    /// <param name="kind">Claimed adapter kind.</param>
    /// <param name="raw">Claimed typed value.</param>
    [Theory]
    [InlineData("Local", "DWORD:1")]
    [InlineData("Security", "DWORD:1")]
    [InlineData("Registry", "QWORD:1")]
    [InlineData("Registry", "1")]
    [InlineData("Registry", "enabled")]
    public void WrongAdapterOrValueCannotBeDecodedAsRegistryDword(string kind, string raw)
    {
        var original = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        var changed = original with { Kind = kind, Value = raw };
        var error = Assert.Throws<InvalidOperationException>(() => changed.RegistryDword);
        Assert.Equal("Not a registry DWORD.", error.Message);
    }

    /// <summary>A DWORD prefix never legitimizes invalid numeric content.</summary>
    [Fact]
    public void MalformedDwordNumberThrowsFormatException()
    {
        var row = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        Assert.Throws<FormatException>(() => (row with { Value = "DWORD:not-a-number" }).RegistryDword);
    }

    /// <summary>Windows minimum build is inclusive and requires a positive target build.</summary>
    /// <param name="build">Simulated target Windows build.</param>
    /// <param name="expected">Expected threshold result.</param>
    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, false)]
    [InlineData(22620, false)]
    [InlineData(22621, true)]
    [InlineData(22622, true)]
    [InlineData(int.MaxValue, true)]
    public void MinimumWindowsBuildBoundaryIsInclusive(int build, bool expected)
    {
        var original = Catalog.LoadEmbedded().Single(item => string.Equals(item.Id, "R001", StringComparison.Ordinal));
        var row = original with { MinBuild = 22621 };
        Assert.Equal(expected, row.Applicable(build));
    }

    /// <summary>Unspecified minimum build still rejects invalid target OS builds.</summary>
    [Fact]
    public void UnspecifiedMinimumBuildStillRequiresPositiveOsBuild()
    {
        var row = Catalog.LoadEmbedded()[0] with { MinBuild = null };
        Assert.False(row.Applicable(0));
        Assert.False(row.Applicable(-1));
        Assert.True(row.Applicable(1));
    }
}
