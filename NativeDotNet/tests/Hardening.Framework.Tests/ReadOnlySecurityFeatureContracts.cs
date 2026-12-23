// <copyright file="ReadOnlySecurityFeatureContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Contracts for non-authorizing native Application Control and Hardware Security observations.</summary>
public sealed class ReadOnlySecurityFeatureContracts
{
    /// <summary>Code-integrity observations never certify uninspected WDAC or AppLocker enforcement.</summary>
    [Fact]
    public void ApplicationControlObservationsRemainNonAuthorizing()
    {
        var report = ReadinessProbes.ReadApplicationControl();
        Assert.Equal(4, report.Count);
        Assert.StartsWith("Application Control: raw read-only indicators", report[0], StringComparison.Ordinal);
        Assert.StartsWith("Device Guard code integrity indicators: ", report[1], StringComparison.Ordinal);
        Assert.Equal("AppLocker rules and enforcement: Unknown (not independently inspected).", report[2]);
        Assert.Equal("WDAC effective policy coverage: Unknown (not independently inspected).", report[3]);
    }

    /// <summary>TPM and VBS indicators do not become Secure Boot or compliance certifications.</summary>
    [Fact]
    public void HardwareSecurityObservationsPreserveUninspectedSecureBoot()
    {
        var report = ReadinessProbes.ReadHardwareSecurity();
        Assert.Equal(5, report.Count);
        Assert.StartsWith("Hardware Security: raw read-only indicators", report[0], StringComparison.Ordinal);
        Assert.StartsWith("TPM initial state: ", report[1], StringComparison.Ordinal);
        Assert.StartsWith("Virtualization-based security indicators: ", report[2], StringComparison.Ordinal);
        Assert.StartsWith("Secure Boot firmware flag:", report[3], StringComparison.Ordinal);
        Assert.Equal("Secure Boot enforcement: Unknown (not independently inspected).", report[4]);
    }
}
