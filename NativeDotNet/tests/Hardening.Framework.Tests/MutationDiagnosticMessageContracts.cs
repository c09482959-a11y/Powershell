// <copyright file="MutationDiagnosticMessageContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Stable fail-closed diagnostics for missing and unsupported broker intent.</summary>
public sealed class MutationDiagnosticMessageContracts
{
    /// <summary>Missing caller intent yields the exact diagnostic and still denies authorization.</summary>
    [Fact]
    public void NullEnvelopeHasExplicitMissingOperationDiagnostic()
    {
        var inspected = MutationEnvelopeInspector.Inspect(null);
        Assert.False(inspected.StructurallyValid);
        Assert.Equal("Missing operation request.", inspected.Blockers[0]);
        Assert.Contains(inspected.Blockers, blocker => blocker.Contains("no operation may execute", StringComparison.Ordinal));
        Assert.False(BrokerAdmissionGate.Assess(null).Permitted);
    }

    /// <summary>Unknown actions are rejected using a precise, non-executable allowlist diagnostic.</summary>
    [Fact]
    public void UnsupportedActionHasExactAllowlistDiagnostic()
    {
        var request = new MutationEnvelope(
            Guid.NewGuid(), "Restore", Catalog.ExpectedHash, [Catalog.LoadEmbedded()[0].Id]);
        var inspected = MutationEnvelopeInspector.Inspect(request);
        Assert.False(inspected.StructurallyValid);
        Assert.Equal("Unsupported operation. Only Apply or Reset are declared.", inspected.Blockers[0]);
        Assert.False(BrokerAdmissionGate.Assess(request).Permitted);
    }
}
