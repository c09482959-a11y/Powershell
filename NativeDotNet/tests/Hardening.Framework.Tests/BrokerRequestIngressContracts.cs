// <copyright file="BrokerRequestIngressContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Qualifies the deliberately non-authorizing native broker ingress.</summary>
public sealed class BrokerRequestIngressContracts
{
    private static readonly string[] OriginalTwo = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();

    /// <summary>Valid wire intent is only a structural diagnostic and can never execute.</summary>
    /// <param name="action">Test input for the documented contract.</param>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Theory]
    [InlineData("Apply")]
    [InlineData("Reset")]
    public async Task CanonicalInputIsStructurallyValidButAlwaysDenied(string action)
    {
        using var source = new MemoryStream(Valid(action));
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(source, CancellationToken.None);
        Assert.True(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.NotEmpty(result.Blockers);
        Assert.Contains("remain unavailable", result.Blockers[^1], StringComparison.Ordinal);
    }

    /// <summary>Null ingress must never be converted into an approved operation.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task NullStreamReturnsDeniedAndInvalid()
    {
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(null, CancellationToken.None);
        Assert.False(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.NotEmpty(result.Blockers);
    }

    /// <summary>Empty, malformed, oversized, unsupported and privileged command fields fail closed.</summary>
    /// <param name="json">Test input for the documented contract.</param>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("null")]
    [InlineData("{\"Action\":\"Apply\",\"Command\":\"cmd.exe\"}")]
    [InlineData("{\"Action\":\"Restore\"}")]
    public async Task BadEnvelopeCannotGrantAuthority(string json)
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(stream, CancellationToken.None);
        Assert.False(result.StructurallyValid);
        Assert.False(result.Permitted);
        Assert.NotEmpty(result.Blockers);
    }

    /// <summary>Exact transport bound is enforced before untrusted content is interpreted.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task OversizedInputIsDenied()
    {
        using var stream = new MemoryStream(new byte[8193]);
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(stream, CancellationToken.None);
        Assert.False(result.Permitted);
        Assert.False(result.StructurallyValid);
    }

    /// <summary>Already-cancelled requests never become executable intent.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task PreCancelledIngressFailsClosed()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        using var stream = new MemoryStream(Valid());
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(stream, cancellation.Token);
        Assert.False(result.Permitted);
        Assert.False(result.StructurallyValid);
    }

    /// <summary>Even a transport that ignores cancellation is bounded by WaitAsync.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task NonCooperativeStreamDoesNotBypassCancellation()
    {
        using var source = new NonCooperativeStream();
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(80));
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(source, cancel.Token);
        Assert.False(result.Permitted);
        Assert.False(result.StructurallyValid);
    }

    /// <summary>A read error cannot get translated to an authorization decision.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task IoFailureFailsClosed()
    {
        using var stream = new ThrowingStream();
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(stream, CancellationToken.None);
        Assert.False(result.Permitted);
        Assert.False(result.StructurallyValid);
    }

    /// <summary>Valid fragmented input is still a non-authorizing diagnostic.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task FragmentedStreamParsesButCannotAuthorize()
    {
        using var stream = new OneByteStream(Valid());
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(stream, CancellationToken.None);
        Assert.True(result.StructurallyValid);
        Assert.False(result.Permitted);
    }

    /// <summary>Repeated calls cannot consume, reuse, or manufacture an execution permit.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task IndependentReplayOfSameValidBytesNeverPermitsExecution()
    {
        byte[] original = Valid();
        for (int i = 0; i < 3; i++)
        {
            using var stream = new MemoryStream(original);
            BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(stream, CancellationToken.None);
            Assert.False(result.Permitted);
            Assert.True(result.StructurallyValid);
        }
    }

    /// <summary>Untrusted transport argument failures become denial results, not uncaught exceptions.</summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task InvalidArgumentTransportCannotEscapeDenialBoundary()
    {
        using var source = new ArgumentThrowingStream();
        BrokerAdmissionResult result = await BrokerRequestIngress.InspectAsync(source, CancellationToken.None);
        Assert.False(result.Permitted);
        Assert.False(result.StructurallyValid);
        Assert.NotEmpty(result.Blockers);
    }

    private static byte[] Valid(string action = "Apply") => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId = "11111111-1111-4111-8111-111111111111",
        Action = action,
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = OriginalTwo,
    });

    private sealed class ArgumentThrowingStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new ArgumentException("Injected untrusted stream read failure.", nameof(buffer)));
    }

    private sealed class NonCooperativeStream : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var pending = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            return new(pending.Task);
        }

        public override void Flush() => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class ThrowingStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new IOException("injected transport failure"));
    }

    private sealed class OneByteStream(byte[] data) : MemoryStream(data)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, 1)], cancellationToken);
    }
}
