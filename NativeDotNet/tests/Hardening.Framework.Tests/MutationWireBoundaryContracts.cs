// <copyright file="MutationWireBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text.Json;
using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Mutation-driven edge cases for the non-authorizing broker envelope parser.</summary>
public sealed class MutationWireBoundaryContracts
{
    private const string ExampleOperation = "11111111-1111-4111-8111-111111111111";
    private static readonly string[] SinglePolicyIds = ["R001"];

    /// <summary>Null caller bytes fail before any JSON decoder is invoked.</summary>
    [Fact]
    public void NullRequestIsRejectedBeforeJsonParsing()
    {
        Assert.Throws<ArgumentNullException>(() => MutationEnvelopeWireParser.Parse(null!));
    }

    /// <summary>A syntactically valid request beyond the byte limit is still rejected.</summary>
    [Fact]
    public void ValidButOversizedRequestIsRejectedBeforeDeserialization()
    {
        var original = Valid(["R001"]);
        var oversized = new byte[8193];
        Array.Fill(oversized, (byte)' ');
        original.CopyTo(oversized, 0);
        var failure = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(oversized));
        Assert.Equal("Operation envelope has an invalid length.", failure.Message);
    }

    /// <summary>Root JSON arrays cannot be interpreted as operation objects.</summary>
    [Fact]
    public void JsonArrayRootIsRejectedWithUnambiguousReason()
    {
        var failure = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse("[]"u8.ToArray()));
        Assert.Equal("Expected an operation object.", failure.Message);
    }

    /// <summary>All 342 original identities fit within the reviewed structural limit, but grant no rights.</summary>
    [Fact]
    public void FullCanonicalControlSetRemainsStructurallyValidWithoutAuthority()
    {
        var ids = Catalog.LoadEmbedded().Select(x => x.Id).ToArray();
        Assert.Equal(342, ids.Length);
        var encoded = Valid(ids);
        Assert.InRange(encoded.Length, 1, 8192);
        var request = MutationEnvelopeWireParser.Parse(encoded);
        Assert.Equal(342, Assert.IsAssignableFrom<IReadOnlyList<string>>(request.ControlIds).Count);
        Assert.True(MutationEnvelopeInspector.Inspect(request).StructurallyValid);
        Assert.False(BrokerAdmissionGate.Assess(request).Permitted);
    }

    /// <summary>A pre-cancelled caller must prevent transport activity even when the stream ignores cancellation.</summary>
    /// <returns>The completed cancellation check.</returns>
    [Fact]
    public async Task AlreadyCancelledNoncooperativeStreamIsNotRead()
    {
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        var stream = new TrackingReadStream(Valid(["R001"]));
        await using var streamDisposal = stream.ConfigureAwait(false);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => MutationEnvelopeWireParser.ParseAsync(stream, stop.Token));
        Assert.Equal(0, stream.ReadCalls);
    }

    /// <summary>Unexpected JSON fields are rejected with a bounded diagnostic independent of caller text.</summary>
    [Fact]
    public void UnknownFieldIsRejectedWithoutReflectingCallerData()
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = ExampleOperation,
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = SinglePolicyIds,
            Extra = "untrusted user secret",
        });
        var ex = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
        Assert.Equal("Duplicate or unsupported operation field.", ex.Message);
    }

    /// <summary>Invalid control JSON element types cannot become admitted identifiers.</summary>
    [Fact]
    public void NumericControlIdentityIsRejectedWithStableReason()
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = ExampleOperation,
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = new object[] { "R001", 42 },
        });
        var ex = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
        Assert.Equal("Invalid control identity field.", ex.Message);
    }

    /// <summary>Missing required operation fields fail before a caller identity can be considered.</summary>
    [Fact]
    public void MissingActionIsRejectedWithStableReason()
    {
        var encoded = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = ExampleOperation,
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = SinglePolicyIds,
        });
        var ex = Assert.Throws<InvalidDataException>(() => MutationEnvelopeWireParser.Parse(encoded));
        Assert.Equal("Missing required operation field.", ex.Message);
    }

    private static byte[] Valid(string[] ids) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId = ExampleOperation,
        Action = "Apply",
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = ids,
    });

    private sealed class TrackingReadStream(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public int ReadCalls { get; private set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            this.ReadCalls++;
            return base.ReadAsync(buffer, CancellationToken.None);
        }
    }
}
