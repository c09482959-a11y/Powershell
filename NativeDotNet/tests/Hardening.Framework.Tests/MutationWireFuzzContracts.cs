// <copyright file="MutationWireFuzzContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text.Json;
using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Deterministic adversarial checks of untrusted operation inputs without policy writes.</summary>
public sealed class MutationWireFuzzContracts
{
    private static readonly string[] TwoPolicyIds = ["R001", "R002"];

    /// <summary>Mutations of a well-formed request can never become authorization or crash the parser.</summary>
    [Fact]
    public void MutatedWireRequestsAlwaysFailClosed()
    {
        var source = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = "11111111-1111-4111-8111-111111111111",
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = TwoPolicyIds,
        });
        uint state = 0x9e3779b9;
        for (int sample = 0; sample < 768; sample++)
        {
            var candidate = (byte[])source.Clone();
            uint next = Next(ref state);
            int edits = 1 + (int)(next % 4);
            for (int i = 0; i < edits; i++)
            {
                int at = (int)(Next(ref state) % (uint)candidate.Length);
                candidate[at] = unchecked((byte)Next(ref state));
            }

            if (sample % 7 == 0)
            {
                Array.Resize(ref candidate, (int)(Next(ref state) % (uint)candidate.Length));
            }

            try
            {
                var parsed = MutationEnvelopeWireParser.Parse(candidate);
                Assert.False(BrokerAdmissionGate.Assess(parsed).Permitted);
                Assert.True(MutationEnvelopeInspector.Inspect(parsed).StructurallyValid);
            }
            catch (InvalidDataException)
            {
                // Malformed or unadmitted intent is the expected fail-closed outcome.
            }
        }
    }

    /// <summary>Fragmented asynchronous request parsing cannot turn corrupted bytes into authority.</summary>
    /// <returns>Completion of the bounded, deterministic read-only parser exercise.</returns>
    [Fact]
    public async Task MutatedStreamsNeverAuthorize()
    {
        var original = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = "11111111-1111-4111-8111-111111111111",
            Action = "Reset",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = TwoPolicyIds,
        });
        uint state = 0x85ebca6b;
        for (int sample = 0; sample < 256; sample++)
        {
            var candidate = (byte[])original.Clone();
            int at = (int)(Next(ref state) % (uint)candidate.Length);
            candidate[at] = unchecked((byte)Next(ref state));
            using var source = new MemoryStream(candidate, writable: false);
            try
            {
                var parsed = await MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
                Assert.False(BrokerAdmissionGate.Assess(parsed).Permitted);
                Assert.Equal(source.Length, source.Position);
            }
            catch (InvalidDataException)
            {
                // Invalid input must be rejected rather than interpreted as privileged intent.
            }
        }
    }

    private static uint Next(ref uint state)
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        return state;
    }
}
