// <copyright file="BrokerUntrustedTimeoutFaultContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Untrusted transport timeout and invalid-state faults never grant authority or leak diagnostics.</summary>
public sealed class BrokerUntrustedTimeoutFaultContracts
{
    /// <summary>Synchronous or asynchronous native transport faults become a stable deny-only diagnostic.</summary>
    /// <param name="kind">Which untrusted transport fault occurred.</param>
    /// <param name="synchronous">Whether the stream throws before returning its async operation.</param>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Theory]
    [InlineData("timeout", true)]
    [InlineData("timeout", false)]
    [InlineData("invalid-operation", true)]
    [InlineData("invalid-operation", false)]
    public async Task UntrustedTransportFaultCannotEscapeOrAuthorize(string kind, bool synchronous)
    {
        Exception fault = kind switch
        {
            "timeout" => new TimeoutException("synthetic-secret-timeout"),
            "invalid-operation" => new InvalidOperationException("synthetic-secret-invalid-state"),
            _ => throw new ArgumentException("Unknown synthetic fault.", nameof(kind)),
        };
        using var source = new ThrowingTransport(fault, synchronous);

        BrokerAdmissionResult outcome = await BrokerRequestIngress
            .InspectAsync(source, CancellationToken.None);

        Assert.False(outcome.Permitted);
        Assert.False(outcome.StructurallyValid);
        Assert.Equal("Missing operation request.", outcome.Blockers[0]);
        Assert.Contains(outcome.Blockers, blocker =>
            blocker.Contains("no mutation may execute", StringComparison.Ordinal));
        Assert.DoesNotContain(outcome.Blockers, blocker =>
            blocker.Contains("synthetic-secret", StringComparison.Ordinal));
        Assert.True(source.CanRead);
    }

    private sealed class ThrowingTransport(Exception fault, bool synchronous) : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (synchronous)
            {
                throw fault;
            }

            return ValueTask.FromException<int>(fault);
        }
    }
}
