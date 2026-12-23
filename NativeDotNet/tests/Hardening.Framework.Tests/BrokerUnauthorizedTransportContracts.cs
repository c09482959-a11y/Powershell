// <copyright file="BrokerUnauthorizedTransportContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Untrusted stream security faults must produce a denial, not escape ingress.</summary>
public sealed class BrokerUnauthorizedTransportContracts
{
    /// <summary>Security and access-denied transports cannot bypass denial handling.</summary>
    /// <param name="securityException">Test input for the documented contract.</param>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeniesAccessAndSecurityFaults(bool securityException)
    {
        Exception failure = securityException
            ? new System.Security.SecurityException("Injected untrusted transport fault.")
            : new UnauthorizedAccessException("Injected untrusted transport fault.");
        using var source = new SecurityFaultStream(failure);
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(source, CancellationToken.None);
        Assert.False(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.NotEmpty(result.Blockers);
    }

    private sealed class SecurityFaultStream(Exception failure) : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(failure);
    }
}
