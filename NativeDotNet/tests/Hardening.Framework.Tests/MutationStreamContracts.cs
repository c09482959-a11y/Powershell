// <copyright file="MutationStreamContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Adversarial bounded stream-read tests for inspection-only privileged intent.</summary>
public sealed class MutationStreamContracts
{
    private static readonly string[] ExampleIds = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();

    /// <summary>Valid stream syntax does not grant authority to Apply.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task ValidApplyStreamRemainsUnprivileged()
    {
        using var source = new MemoryStream(Valid("Apply"));
        var request = await MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
        Assert.Equal("Apply", request.Action);
        Assert.Equal(source.Length, source.Position);
        Assert.Contains("no operation may execute", MutationEnvelopeInspector.Inspect(request).Blockers[^1], StringComparison.Ordinal);
    }

    /// <summary>Valid Reset stream syntax cannot bypass the privileged authority blocker.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task ValidResetStreamRemainsUnprivileged()
    {
        using var source = new MemoryStream(Valid("Reset"));
        var request = await MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
        Assert.Equal("Reset", request.Action);
        Assert.Single(MutationEnvelopeInspector.Inspect(request).Blockers);
    }

    /// <summary>The retired Restore stream action is structurally invalid under REV009.</summary>
    /// <returns>A task that completes when this rejection contract finishes.</returns>
    [Fact]
    public async Task RetiredRestoreStreamIsRejected()
    {
        using var source = new MemoryStream(Valid("Restore"));
        await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None));
    }

    /// <summary>Fragmented reads cannot drop a byte or bypass exact-schema validation.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task FragmentedReadPreservesExactIntent()
    {
        var source = new FragmentedReadStream(Valid("Apply"));
        await using var disposeSource = source.ConfigureAwait(false);
        var parsed = await MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
        Assert.Equal(ExampleIds, parsed.ControlIds);
        Assert.Equal(source.Length, source.Position);
    }

    /// <summary>Accepts a valid request padded up to the exact byte limit.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task ExactMaximumLengthRemainsValid()
    {
        var request = Valid("Apply");
        var bytes = Enumerable.Repeat((byte)' ', 8192).ToArray();
        request.CopyTo(bytes, 0);
        using var source = new MemoryStream(bytes);
        var parsed = await MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
        Assert.Equal("Apply", parsed.Action);
    }

    /// <summary>The first excess byte must fail even after a well-formed prefix.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task OversizedStreamIsRejectedBeforeParsing()
    {
        var request = Valid("Apply");
        var bytes = Enumerable.Repeat((byte)' ', 8193).ToArray();
        request.CopyTo(bytes, 0);
        using var source = new MemoryStream(bytes);
        await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None));
        Assert.Equal(8193, source.Position);
    }

    /// <summary>Empty input is never interpreted as a valid request.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task EmptyStreamCannotAuthorize()
    {
        using var source = new MemoryStream();
        await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None));
    }

    /// <summary>Truncated JSON cannot be accepted when the peer ends the stream early.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task TruncatedStreamCannotAuthorize()
    {
        var source = new FragmentedReadStream(Encoding.UTF8.GetBytes("{\"Action\":"));
        await using var disposeSource = source.ConfigureAwait(false);
        await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None));
    }

    /// <summary>Duplicated fields remain forbidden when input arrives over a stream.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task DuplicateFieldCannotAuthorize()
    {
        var original = Encoding.UTF8.GetString(Valid("Apply"));
        var forged = original.Replace(
            "\"Action\":\"Apply\"",
            "\"Action\":\"Apply\",\"Action\":\"Restore\"",
            StringComparison.Ordinal);
        using var source = new MemoryStream(Encoding.UTF8.GetBytes(forged));
        await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None));
    }

    /// <summary>Pre-cancelled transport reads are rejected before consuming input.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task CancellationBeforeReadDoesNotConsumeRequest()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        using var source = new MemoryStream(Valid("Apply"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, cancellation.Token));
        Assert.Equal(0, source.Position);
    }

    /// <summary>A stream that ignores the caller cancellation signal cannot supply a valid request.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task NonCooperativeReadAfterCancellationFailsClosed()
    {
        using var stop = new CancellationTokenSource();
        var source = new CancelAfterReadStream(Valid("Apply"), stop);
        await using var disposeSource = source.ConfigureAwait(false);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, stop.Token));
        Assert.True(source.CanRead);
    }

    /// <summary>Caller cancellation ends a read when an untrusted transport ignores the cancellation token.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task UnresponsiveTransportCannotHoldCanceledRequestOpen()
    {
        var stop = new CancellationTokenSource();
        var source = new UnresponsiveReadStream();
        try
        {
            var parsing = MutationEnvelopeWireParser.ParseAsync(source, stop.Token);
            try
            {
                await source.Started.WaitAsync(TimeSpan.FromSeconds(5));
                await stop.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => parsing.WaitAsync(TimeSpan.FromSeconds(5)));
            }
            finally
            {
                source.Complete();
                try
                {
                    await parsing.ConfigureAwait(true);
                }
                catch (OperationCanceledException)
                {
                    Assert.True(parsing.IsCanceled);
                }
            }
        }
        finally
        {
            // The parser's completion precedes disposal, including on cancellation or assertion failure.
            await source.DisposeAsync().ConfigureAwait(true);
            stop.Dispose();
        }
    }

    /// <summary>A request without a caller-provided deadline must not remain pending indefinitely.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task UnresponsiveTransportWithoutCallerDeadlineFailsClosed()
    {
        var source = new UnresponsiveReadStream();
        try
        {
            var parsing = MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
            try
            {
                await source.Started.WaitAsync(TimeSpan.FromSeconds(5));
                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => parsing.WaitAsync(TimeSpan.FromSeconds(8)));
            }
            finally
            {
                source.Complete();
                try
                {
                    await parsing.ConfigureAwait(true);
                }
                catch (OperationCanceledException)
                {
                    Assert.True(parsing.IsCanceled);
                }
            }
        }
        finally
        {
            await source.DisposeAsync().ConfigureAwait(true);
        }
    }

    /// <summary>Rejects untrusted stream implementations that misreport their read byte counts.</summary>
    /// <param name="count">The hostile stream's fabricated byte count.</param>
    /// <returns>The asynchronous test operation.</returns>
    [Theory]
    [InlineData(-1)]
    [InlineData(8194)]
    public async Task InvalidStreamByteCountFailsClosed(int count)
    {
        var source = new InvalidCountReadStream(count);
        await using var disposeSource = source.ConfigureAwait(false);
        await Assert.ThrowsAsync<InvalidDataException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None));
        Assert.True(source.CanRead);
    }

    /// <summary>Caller-owned streams are not disposed by the parser.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task CallerRetainsStreamOwnership()
    {
        using var source = new MemoryStream(Valid("Apply"));
        _ = await MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
        Assert.True(source.CanRead);
    }

    /// <summary>A null stream fails before an accidental authorization path.</summary>
    /// <returns>A task that completes when this inspection contract finishes.</returns>
    [Fact]
    public async Task MissingStreamIsRejected()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => MutationEnvelopeWireParser.ParseAsync(null!, CancellationToken.None));
    }

    private static byte[] Valid(string action) => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId = "11111111-1111-4111-8111-111111111111",
        Action = action,
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = ExampleIds,
    });

    /// <summary>A malicious transport reporting an impossible byte count.</summary>
    private sealed class InvalidCountReadStream : MemoryStream
    {
        private readonly int reportedCount;

        public InvalidCountReadStream(int reportedCount) => this.reportedCount = reportedCount;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(this.reportedCount);
    }

    /// <summary>A pending read that deliberately disregards cancellation.</summary>
    private sealed class UnresponsiveReadStream : MemoryStream
    {
        private readonly TaskCompletionSource<int> pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> started = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Started => this.started.Task;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            this.started.TrySetResult(true);
            return new(this.pending.Task);
        }

        public void Complete() => this.pending.TrySetResult(0);
    }

    /// <summary>Simulates a reader that returns data despite cancellation during the read.</summary>
    private sealed class CancelAfterReadStream : MemoryStream
    {
        private readonly CancellationTokenSource cancellation;

        public CancelAfterReadStream(byte[] data, CancellationTokenSource cancellation)
            : base(data, writable: false)
        {
            this.cancellation = cancellation;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var result = await base.ReadAsync(buffer, CancellationToken.None).ConfigureAwait(false);
            await this.cancellation.CancelAsync().ConfigureAwait(false);
            return result;
        }
    }

    /// <summary>Simulates a transport that delivers only three bytes per read.</summary>
    private sealed class FragmentedReadStream : MemoryStream
    {
        public FragmentedReadStream(byte[] content)
            : base(content, writable: false)
        {
        }

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            return base.ReadAsync(buffer[..Math.Min(3, buffer.Length)], cancellationToken);
        }
    }
}
