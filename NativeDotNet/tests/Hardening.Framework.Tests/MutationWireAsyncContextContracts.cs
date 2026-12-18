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
    /// <summary>The parser never dispatches a continuation through a caller-provided synchronization context.</summary>
    /// <returns>Completion of the asynchronous continuation-isolation check.</returns>
    [Fact]
    public async Task IncompleteReadDoesNotCaptureAnUntrustedCallerContext()
    {
        var previous = SynchronizationContext.Current;
        var counting = new CountingContext();
        using var source = new DeferredReadStream(Valid());
        Task<MutationEnvelope> operation;
        try
        {
            SynchronizationContext.SetSynchronizationContext(counting);
            operation = MutationEnvelopeWireParser.ParseAsync(source, CancellationToken.None);
            Assert.False(operation.IsCompleted);
            source.CompleteFirstRead();
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }

        var parsed = await operation.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(MutationEnvelopeInspector.Inspect(parsed).StructurallyValid);
        Assert.Equal(0, counting.PostCount);
    }

    /// <summary>Synchronous successful transport completion after cancellation cannot admit an operation.</summary>
    /// <returns>The result of the cancellation boundary check.</returns>
    [Fact]
    public async Task CancellationDuringCompletedReadInvalidatesOtherwiseValidIntent()
    {
        using var stop = new CancellationTokenSource();
        using var source = new SynchronousCancelStream(Valid(), stop);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => MutationEnvelopeWireParser.ParseAsync(source, stop.Token));
        Assert.True(source.CancelledDuringRead);
    }

    private static byte[] Valid() => JsonSerializer.SerializeToUtf8Bytes(new
    {
        OperationId = "11111111-1111-4111-8111-111111111111",
        Action = "Apply",
        CatalogHash = Catalog.ExpectedHash,
        ControlIds = new[] { "R001" },
    });

    private sealed class CountingContext : SynchronizationContext
    {
        private int posts;

        public int PostCount => Volatile.Read(ref this.posts);

        public override void Post(SendOrPostCallback callback, object? state)
        {
            Interlocked.Increment(ref this.posts);
            ThreadPool.QueueUserWorkItem(_ => callback(state));
        }
    }

    private sealed class DeferredReadStream(byte[] input) : MemoryStream(input, writable: false)
    {
        private readonly TaskCompletionSource<int> pending = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Memory<byte> firstBuffer;
        private bool deferred;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!this.deferred)
            {
                this.deferred = true;
                this.firstBuffer = buffer;
                return new(this.pending.Task);
            }

            return base.ReadAsync(buffer, cancellationToken);
        }

        public void CompleteFirstRead()
        {
            if (!this.deferred)
            {
                throw new InvalidOperationException("No pending read.");
            }

            int count = base.Read(this.firstBuffer.Span);
            this.pending.TrySetResult(count);
        }
    }

    private sealed class SynchronousCancelStream(byte[] input, CancellationTokenSource cancellation)
        : MemoryStream(input, writable: false)
    {
        private bool cancelled;

        public bool CancelledDuringRead => this.cancelled;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = base.ReadAsync(buffer, CancellationToken.None);
            if (!this.cancelled)
            {
                this.cancelled = true;
                cancellation.Cancel();
            }

            return read;
        }
    }
}
