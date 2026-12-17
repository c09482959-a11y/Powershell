// <copyright file="BrokerAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Verifies that the service-free native broker foundation never grants a policy write.</summary>
public sealed class BrokerAdmissionContracts
{
    /// <summary>Even exact Apply intent remains blocked without privileged trust admission.</summary>
    [Fact]
    public void StructurallyValidApplyCannotAuthorize()
    {
        BrokerAdmissionResult result = BrokerAdmissionGate.Assess(Intent("Apply"));
        Assert.True(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.Contains(result.Blockers, blocker => blocker.Contains("no mutation may execute", StringComparison.Ordinal));
    }

    /// <summary>The approved Reset action is structural only, never a reset capability.</summary>
    [Fact]
    public void StructurallyValidResetCannotAuthorize()
    {
        BrokerAdmissionResult result = BrokerAdmissionGate.Assess(Intent("Reset"));
        Assert.True(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.Contains(result.Blockers, blocker => blocker.Contains("managed-ID journal", StringComparison.Ordinal));
    }

    /// <summary>Null and retired Restore inputs also fail closed.</summary>
    [Fact]
    public void MissingAndRetiredIntentNeverAuthorize()
    {
        Assert.False(BrokerAdmissionGate.Assess(null).Permitted);
        BrokerAdmissionResult retired = BrokerAdmissionGate.Assess(Intent("Restore"));
        Assert.False(retired.StructurallyValid);
        Assert.False(retired.Permitted);
    }

    private static MutationEnvelope Intent(string action) => new(
        Guid.NewGuid(),
        action,
        Catalog.ExpectedHash,
        [Catalog.LoadEmbedded()[0].Id]);
}
