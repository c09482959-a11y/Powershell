// <copyright file="BrokerRequestContextCaptureContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text.Json;
using Xunit;

/// <summary>
/// Ensures a broker ingress continuation does not capture an untrusted caller's
/// synchronization context. The mutable fake stream is used only in this test.
/// </summary>
public sealed class BrokerRequestContextCaptureContracts
{
    /// <summary>
    /// The caller's synchronization context cannot be used to schedule an
    /// ingress completion; neither completion nor cancellation grants authority.
    /// </summary>
    /// <returns>Task completing the read-only contract verification.</returns>
    [Fact]
    public async Task AsynchronousParseDoesNotPostToUntrustedCallerContext()
    {
        byte[] wire = JsonSerializer.SerializeToUtf8Bytes(new
        {
            OperationId = "11111111-1111-4111-8111-111111111111",
            Action = "Apply",
            CatalogHash = Catalog.ExpectedHash,
            ControlIds = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray(),
        });

        using var stream = new DeferredReadStream(wire);
        var untrusted = new CountingSynchronizationContext();

        // The task is awaited immediately while the caller owns the stream.
        // Only its synchronous start is exposed to the untrusted context.
        BrokerAdmissionResult inspected = await StartWithUntrustedContext(stream, untrusted)
            .ConfigureAwait(true);
        Assert.True(stream.FirstReadWasDeferred);
        Assert.True(inspected.StructurallyValid);
        Assert.False(inspected.Permitted);
        Assert.Equal(0, untrusted.PostCount);
    }

    private static Task<BrokerAdmissionResult> StartWithUntrustedContext(
        Stream source,
        CountingSynchronizationContext untrusted)
    {
        SynchronizationContext? original = SynchronizationContext.Current;
        try
        {
            SynchronizationContext.SetSynchronizationContext(untrusted);
            return BrokerRequestIngress.InspectAsync(source, CancellationToken.None);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(original);
        }
    }

    private sealed class CountingSynchronizationContext : SynchronizationContext
    {
        private int posts;

        public int PostCount => Volatile.Read(ref this.posts);

        public override void Post(SendOrPostCallback d, object? state)
        {
            Interlocked.Increment(ref this.posts);
            ThreadPool.QueueUserWorkItem(_ => d(state));
        }
    }

    private sealed class DeferredReadStream(byte[] bytes) : Stream
    {
        private int consumed;
        private bool firstReadWasDeferred;

        public bool FirstReadWasDeferred => this.firstReadWasDeferred;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            if (!this.firstReadWasDeferred)
            {
                this.firstReadWasDeferred = true;

                // A delayed provider response forces an actual asynchronous
                // continuation while the test fixture does not post to the
                // caller's synchronization context itself.
                await Task.Delay(15, cancellationToken).ConfigureAwait(false);
            }

            int count = Math.Min(buffer.Length, bytes.Length - this.consumed);
            if (count > 0)
            {
                bytes.AsMemory(this.consumed, count).CopyTo(buffer);
                this.consumed += count;
            }

            return count;
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();

        public override void Flush() => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) =>
            throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException();
    }
}
