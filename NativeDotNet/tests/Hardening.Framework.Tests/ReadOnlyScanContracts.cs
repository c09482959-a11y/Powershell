// <copyright file="ReadOnlyScanContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Verifies bounded native read-only scan orchestration using synthetic observations only.</summary>
public sealed class ReadOnlyScanContracts
{
    /// <summary>Ensures every admitted control is scanned exactly once and results preserve catalog order.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task BoundedScanPreservesEveryIdentityAndSeparateKnownFlags()
    {
        var catalog = Catalog.LoadEmbedded();
        int active = 0;
        int peak = 0;
        int calls = 0;
        var result = await ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            async (_, token) =>
            {
                int running = Interlocked.Increment(ref active);
                int observed;
                do
                {
                    observed = Volatile.Read(ref peak);
                    if (observed >= running)
                    {
                        break;
                    }
                }
                while (Interlocked.CompareExchange(ref peak, running, observed) != observed);

                try
                {
                    Interlocked.Increment(ref calls);
                    await Task.Delay(1, token).ConfigureAwait(false);
                    return (new PolicyObservation("Configured", Known: true), new RegistryObservation("Not inspected", Known: false));
                }
                finally
                {
                    Interlocked.Decrement(ref active);
                }
            },
            concurrency: 4);
        Assert.Equal(342, calls);
        Assert.InRange(peak, 2, 4);
        Assert.True(catalog.Select(r => r.Id).SequenceEqual(result.Items.Select(r => r.Id), StringComparer.Ordinal));
        Assert.Equal(342, result.PolicyKnownCount);
        Assert.Equal(0, result.LiveKnownCount);
        Assert.All(result.Items, item => Assert.False(item.Live.Known));
    }

    /// <summary>Confirms individual observation failures become unknown, without converting other rows into success.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task FailedReadRemainsUnknownAndOtherRowsContinue()
    {
        var catalog = Catalog.LoadEmbedded();
        var failed = catalog[1].Id;
        var readerTimedOut = catalog[2].Id;
        var independentlyCanceledRead = new CancellationToken(canceled: true);
        var scanned = await ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            (entry, _) =>
            {
                if (string.Equals(entry.Id, failed, StringComparison.Ordinal))
                {
                    return Task.FromException<(PolicyObservation, RegistryObservation)>(new UnauthorizedAccessException("secret detail"));
                }

                if (string.Equals(entry.Id, readerTimedOut, StringComparison.Ordinal))
                {
                    return Task.FromCanceled<(PolicyObservation, RegistryObservation)>(independentlyCanceledRead);
                }

                return Task.FromResult((new PolicyObservation("Applied", Known: true), new RegistryObservation("Effective", Known: true)));
            },
            concurrency: 2,
            cancellationToken: CancellationToken.None);
        Assert.Equal(340, scanned.PolicyKnownCount);
        Assert.Equal(340, scanned.LiveKnownCount);
        Assert.False(scanned.Items[1].Policy.Known);
        Assert.False(scanned.Items[1].Live.Known);
        Assert.False(scanned.Items[2].Policy.Known);
        Assert.False(scanned.Items[2].Live.Known);
        Assert.DoesNotContain("secret detail", scanned.Items[1].Policy.Display, StringComparison.Ordinal);
    }

    /// <summary>Rejects a forged catalog before calling any observer.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task ForgedCatalogCannotBeScannedAsAdmitted()
    {
        var changed = Catalog.LoadEmbedded().ToArray();
        changed[0] = changed[0] with { Value = "DWORD:999999" };
        int calls = 0;
        await Assert.ThrowsAsync<InvalidDataException>(
            () => ReadOnlyScanCoordinator.ScanAsync(
                changed,
                (_, _) =>
                {
                    Interlocked.Increment(ref calls);
                    return Task.FromResult((new PolicyObservation("Applied", Known: true), new RegistryObservation("Effective", Known: true)));
                },
                concurrency: 2));
        Assert.Equal(0, calls);
    }

    /// <summary>Restricts the read-only worker reservation to the reviewed range.</summary>
    /// <param name="workers">The unqualified concurrency.</param>
    /// <returns>The asynchronous test operation.</returns>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(9)]
    [InlineData(int.MaxValue)]
    public async Task InvalidConcurrencyIsRejected(int workers)
    {
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => ReadOnlyScanCoordinator.ScanAsync(
                Catalog.LoadEmbedded(),
                (_, _) => Task.FromResult((new PolicyObservation("Applied", Known: true), new RegistryObservation("Effective", Known: true))),
                workers));
    }

    /// <summary>Never returns an apparently complete result after caller cancellation.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task CancellationPropagatesWithoutPartialSuccess()
    {
        using var stop = new CancellationTokenSource();
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var scan = ReadOnlyScanCoordinator.ScanAsync(
            Catalog.LoadEmbedded(),
            async (_, token) =>
            {
                started.TrySetResult(true);
                await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
                return (new PolicyObservation("Unreachable", Known: true), new RegistryObservation("Unreachable", Known: true));
            },
            concurrency: 2,
            stop.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scan);
    }

    /// <summary>A final observer ignoring cancellation cannot publish apparently complete results.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task CancellationDuringFinalNonCooperativeObservationInvalidatesCompleteReport()
    {
        using var stop = new CancellationTokenSource();
        Func<Task> cancelFinalObservation = stop.CancelAsync;
        int visited = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => ReadOnlyScanCoordinator.ScanAsync(
                Catalog.LoadEmbedded(),
                async (_, _) =>
                {
                    if (Interlocked.Increment(ref visited) == 342)
                    {
                        await cancelFinalObservation().ConfigureAwait(true);
                    }

                    return (new PolicyObservation("Configured", Known: true), new RegistryObservation("Live", Known: true));
                },
                concurrency: 1,
                stop.Token));
        Assert.Equal(342, visited);
    }

    /// <summary>Cancellation terminates even if a native observation ignores its cancellation token.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task NonCooperativeObserverDoesNotKeepCanceledScanPending()
    {
        using var stop = new CancellationTokenSource();
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = new TaskCompletionSource<(PolicyObservation, RegistryObservation)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var scan = ReadOnlyScanCoordinator.ScanAsync(
            Catalog.LoadEmbedded(),
            (_, _) =>
            {
                started.TrySetResult(true);
                return pending.Task;
            },
            concurrency: 1,
            stop.Token);
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => scan.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None));
        }
        finally
        {
            pending.TrySetResult((new PolicyObservation("Stale", Known: true), new RegistryObservation("Stale", Known: true)));
        }
    }

    /// <summary>Keeps an invalid policy display unknown without discarding a valid separate live reading.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task InvalidDisplaysNeverBecomeTrusted()
    {
        var catalog = Catalog.LoadEmbedded();
        var result = await ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            (_, _) => Task.FromResult((new PolicyObservation("Trusted\u202E", Known: true), new RegistryObservation(string.Empty, Known: true))),
            concurrency: 8);
        Assert.Equal(0, result.PolicyKnownCount);
        Assert.Equal(342, result.LiveKnownCount);
        Assert.All(result.Items, item => Assert.False(item.Policy.Known));
    }

    /// <summary>Malformed UTF-16 cannot be marked as a reliable Windows observation.</summary>
    /// <param name="highSurrogate">True for an unpaired high surrogate; false for an unpaired low surrogate.</param>
    /// <returns>The asynchronous test operation.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnpairedSurrogateDisplaysRemainUnknown(bool highSurrogate)
    {
        string display = highSurrogate ? "\uD800" : "\uDC00";
        var report = await ReadOnlyScanCoordinator.ScanAsync(
            Catalog.LoadEmbedded(),
            (_, _) => Task.FromResult((
                new PolicyObservation(display, Known: true),
                new RegistryObservation("Valid separate reading", Known: true))),
            concurrency: 4);
        Assert.Equal(0, report.PolicyKnownCount);
        Assert.Equal(342, report.LiveKnownCount);
    }

    /// <summary>Well-formed supplementary characters remain valid observation text.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task ValidSurrogatePairRemainsKnown()
    {
        var report = await ReadOnlyScanCoordinator.ScanAsync(
            Catalog.LoadEmbedded(),
            (_, _) => Task.FromResult((
                new PolicyObservation("Label \uD83D\uDE00", Known: true),
                new RegistryObservation("Valid reading", Known: true))),
            concurrency: 4);
        Assert.Equal(342, report.PolicyKnownCount);
        Assert.Equal(342, report.LiveKnownCount);
    }

    /// <summary>Invisible supplementary Unicode formatting characters cannot certify a reading.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task SupplementaryFormattingCharactersRemainUnknown()
    {
        var report = await ReadOnlyScanCoordinator.ScanAsync(
            Catalog.LoadEmbedded(),
            (_, _) => Task.FromResult((
                new PolicyObservation("Forged \uDB40\uDC20state", Known: true),
                new RegistryObservation("Separate valid state", Known: true))),
            concurrency: 4);
        Assert.Equal(0, report.PolicyKnownCount);
        Assert.Equal(342, report.LiveKnownCount);
    }

    /// <summary>Ensures a canceled scan never starts read operations.</summary>
    /// <returns>The asynchronous test operation.</returns>
    [Fact]
    public async Task PrecanceledScanDoesNotInvokeObserver()
    {
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        int called = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => ReadOnlyScanCoordinator.ScanAsync(
                Catalog.LoadEmbedded(),
                (_, _) =>
                {
                    Interlocked.Increment(ref called);
                    return Task.FromResult((new PolicyObservation("Configured", Known: true), new RegistryObservation("Live", Known: true)));
                },
                concurrency: 2,
                stop.Token));
        Assert.Equal(0, called);
    }
}
