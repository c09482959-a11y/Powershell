// <copyright file="ReadOnlySecureBootFirmwareObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Rejects ambiguous or malformed native UEFI values without certifying Secure Boot.</summary>
public sealed class ReadOnlySecureBootFirmwareObservationContracts
{
    /// <summary>Known firmware bits must be displayed as raw and not certified.</summary>
    /// <param name="value">Test input for the documented contract.</param>
    [Theory]
    [InlineData((byte)0)]
    [InlineData((byte)1)]
    public void OneByteValuesRemainNonAuthorizing(byte value)
    {
        string text = ReadOnlySecureBootFirmwareObservation.Decode(1, value);
        Assert.Contains("raw SecureBoot=" + value, text, StringComparison.Ordinal);
        Assert.Contains("not independently verified enforcement or compliance", text, StringComparison.Ordinal);
    }

    /// <summary>Missing bytes, invalid bits, zero-byte reads and oversized reads fail closed.</summary>
    /// <param name="bytesRead">The bytesRead input provided to MalformedNativeResultsAreUnknown for isolated contract validation.</param>
    /// <param name="raw">The raw input provided to MalformedNativeResultsAreUnknown for isolated contract validation.</param>
    [Theory]
    [InlineData(0u, null)]
    [InlineData(0u, (byte)0)]
    [InlineData(1u, null)]
    [InlineData(1u, (byte)2)]
    [InlineData(2u, (byte)1)]
    [InlineData(uint.MaxValue, (byte)0)]
    public void MalformedNativeResultsAreUnknown(uint bytesRead, byte? raw)
    {
        string text = ReadOnlySecureBootFirmwareObservation.Decode(bytesRead, raw);
        Assert.StartsWith("Secure Boot firmware flag: Unknown", text, StringComparison.Ordinal);
        Assert.DoesNotContain("raw SecureBoot=0", text, StringComparison.Ordinal);
    }

    /// <summary>Raw indicator and enforcement must remain distinct in the complete hardware report.</summary>
    [Fact]
    public void HardwareReportDoesNotClaimSecureBootEnforcement()
    {
        var report = ReadinessProbes.ReadHardwareSecurity();
        Assert.Equal(5, report.Count);
        Assert.StartsWith("Secure Boot firmware flag:", report[3], StringComparison.Ordinal);
        Assert.Equal("Secure Boot enforcement: Unknown (not independently inspected).", report[4]);
    }
}
