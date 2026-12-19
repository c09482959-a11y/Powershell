// <copyright file="MutationWireDiagnosticContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Ensures bounded untrusted input fails with stable and non-leaking diagnostics.</summary>
public sealed class MutationWireDiagnosticContracts
{
    private const string OperationId = "11111111-1111-4111-8111-111111111111";
    private static readonly string[] SinglePolicyIds = ["R001"];

    /// <summary>More than four nested JSON levels are rejected before schema inspection.</summary>
    [Fact]
    public void ExcessJsonDepthIsRejectedBeforeUnknownFieldInspection()
    {
        var valid = Encoding.UTF8.GetString(Valid(["R001"]));
        var nested = valid[..^1] + ",\"Nested\":{\"a\":{\"b\":{\"c\":{\"d\":1}}}}}";
        var failure = Assert.Throws<InvalidDataException>(
            () => MutationEnvelopeWireParser.Parse(Encoding.UTF8.GetBytes(nested)));
        Assert.Equal("Malformed operation envelope.", failure.Message);
    }

    /// <summary>Corrupted UTF-8 in a valid operation string receives a bounded failure.</summary>
    [Fact]
    public void InvalidUtf8StringCannotEscapeAsRuntimeException()
    {
        var bytes = Valid(["R001"]);
        var ascii = Encoding.UTF8.GetString(bytes);
        int at = ascii.IndexOf("\"Apply\"", StringComparison.Ordinal);
        Assert.True(at >= 0);
        bytes[at + 1] = 255;
        var failure = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(bytes));
        Assert.Equal("Malformed operation envelope.", failure.Message);
    }

    /// <summary>A full-size read must reject the first excess byte with the overflow diagnostic.</summary>
    /// <returns>Completion of the bounded streaming check.</returns>
    [Fact]
    public async Task ExactFirstExcessByteIsStreamOverflowNotBadReadCount()
    {
        var valid = Valid(["R001"]);
        var bytes = Enumerable.Repeat((byte)' ', 8193).ToArray();
        valid.CopyTo(bytes, 0);
        using var input = new MemoryStream(bytes, writable: false);
        var failure = await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(input, CancellationToken.None));
        Assert.Equal("Operation envelope exceeds its permitted length.", failure.Message);
        Assert.Equal(bytes.Length, input.Position);
    }

    /// <summary>Byte counts larger than the remaining span must be rejected before updating offsets.</summary>
    /// <returns>Completion of the malformed read rejection.</returns>
    [Fact]
    public async Task MaliciousSecondReadCannotOverreportRemainingBuffer()
    {
        var valid = Valid(["R001"]);
        var bytes = Enumerable.Repeat((byte)' ', 8193).ToArray();
        valid.CopyTo(bytes, 0);
        var input = new OverreportingTailStream(bytes);
        await using var inputDisposal = input.ConfigureAwait(false);
        var failure = await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(input, CancellationToken.None));
        Assert.Equal("Untrusted request stream reported an invalid byte count.", failure.Message);
        Assert.Equal(2, input.ReadCalls);
    }

    /// <summary>Empty canonical control sets never become structural approval.</summary>
    [Fact]
    public void EmptyControlSetHasStableBoundsFailure()
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId,
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = Array.Empty<string>(),
        });
        var failure = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
        Assert.Equal("Invalid operation field types or bounds.", failure.Message);
    }

    /// <summary>Unrecognized but well-formed identities cannot pass the canonical catalog check.</summary>
    [Fact]
    public void UnknownIdentityHasStableStructuralRejection()
    {
        var failure = Assert.Throws<InvalidDataException>(
            () => MutationEnvelopeWireParser.Parse(Valid(["X999"])));
        Assert.Equal("Untrusted operation envelope failed structural validation.", failure.Message);
    }

    /// <summary>Invalid operation identifiers are rejected without echoing arbitrary input.</summary>
    [Fact]
    public void InvalidGuidHasStableBoundsFailure()
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = "arbitrary caller content",
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = SinglePolicyIds,
        });
        var failure = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
        Assert.Equal("Invalid operation field types or bounds.", failure.Message);
        Assert.DoesNotContain("arbitrary caller content", failure.Message, StringComparison.Ordinal);
    }

    /// <summary>Non-string identities are rejected independently of subsequent broker authority.</summary>
    [Fact]
    public void NullIdentityHasStableTypeFailure()
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId,
            Action = "Reset",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = new[] { "R001", null },
        });
        var failure = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
        Assert.Equal("Invalid control identity field.", failure.Message);
    }

    private static byte[] Valid(string[] ids) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId,
        Action = "Apply",
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = ids,
    });

    private sealed class OverreportingTailStream(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public int ReadCalls { get; private set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            this.ReadCalls++;
            return this.ReadCalls == 1
                ? base.ReadAsync(buffer[..Math.Min(8192, buffer.Length)], cancellationToken)
                : ValueTask.FromResult(2);
        }
    }
}
