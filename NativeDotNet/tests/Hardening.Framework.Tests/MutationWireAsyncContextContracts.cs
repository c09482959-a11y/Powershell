// <copyright file="MutationWireAsyncContextContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text.Json;
using Hardening.Domain;
using Hardening.Privileged;
using Xunit;

/// <summary>Tests native untrusted stream continuation isolation and immediate cancellation.</summary>
public sealed class MutationWireAsyncContextContracts
{
    private static readonly string[] SinglePolicyIds = ["R001"];

    /// <summary>The parser never dispatches a continuation through a caller-provided synchronization context.</summary>
    /// <returns>Completion of the asynchronous continuation-isolation check.</returns>
    [Fact]
    public async Task IncompleteReadDoesNotCaptureAnUntrustedCallerContext()
    {
        int posts = await Task.Run(VerifyUntrustedContextIsolationAsync).ConfigureAwait(true);
        Assert.Equal(0, posts);
    }

    /// <summary>Synchronous successful transport completion after cancellation cannot admit an operation.</summary>
    /// <returns>The result of the cancellation boundary check.</returns>
    [Fact]
    public async Task CancellationDuringCompletedReadInvalidatesOtherwiseValidIntent()
    {
        using var stop = new CancellationTokenSource();
        var source = new SynchronousCancelStream(Valid(), stop);
        await using var sourceDisposal = source.ConfigureAwait(false);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, stop.Token));
        Assert.True(source.CancelledDuringRead);
    }

    private static async Task<int> VerifyUntrustedContextIsolationAsync()
    {
        var previous = SynchronizationContext.Current;
        var counting = new CountingContext();
        var source = new DeferredReadStream(Valid());
        await using var sourceDisposal = source.ConfigureAwait(false);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            SynchronizationContext.SetSynchronizationContext(counting);
            var parsed = await MutationEnvelopeWireParser.ParseAsync(source, timeout.Token).ConfigureAwait(false);
            Assert.True(source.FirstReadWasAsynchronous);
            Assert.True(MutationEnvelopeInspector.Inspect(parsed).StructurallyValid);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }

        return counting.PostCount;
    }

    private static byte[] Valid() => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId = "11111111-1111-4111-8111-111111111111",
        Action = "Apply",
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = SinglePolicyIds,
    });

    private sealed class CountingContext : SynchronizationContext
    {
        private int posts;

        public int PostCount => Volatile.Read(ref this.posts);

        public override void Post(SendOrPostCallback d, object? state)
        {
            Interlocked.Increment(ref this.posts);
            ThreadPool.QueueUserWorkItem(_ => d(state));
        }
    }

    private sealed class DeferredReadStream(byte[] input) : MemoryStream(input, writable: false)
    {
        private bool deferred;

        public bool FirstReadWasAsynchronous { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!this.deferred)
            {
                this.deferred = true;
                this.FirstReadWasAsynchronous = true;
                await Task.Delay(10, cancellationToken).ConfigureAwait(false);
            }

            return await base.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class SynchronousCancelStream(byte[] input, CancellationTokenSource cancellation)
        : MemoryStream(input, writable: false)
    {
        private bool cancelled;

        public bool CancelledDuringRead => this.cancelled;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = base.ReadAsync(buffer, CancellationToken.None);
            if (!this.cancelled)
            {
                this.cancelled = true;
                await cancellation.CancelAsync().ConfigureAwait(false);
            }

            return await read.ConfigureAwait(false);
        }
    }
}
