// <copyright file="DisposedReadOnlyReaderContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Rejects stale native readers as unknown without legitimizing an observation.</summary>
public sealed class DisposedReadOnlyReaderContracts
{
    /// <summary>A disposed reader cannot supply known live or configured security state.</summary>
    /// <param name="faultedTask">Whether reader disposal happens asynchronously instead of during delegate invocation.</param>
    /// <returns>The asynchronous read-only qualification.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisposedObserverIsUnknownAndUnrelatedRowsRemainKnown(bool faultedTask)
    {
        var catalog = Catalog.LoadEmbedded();
        var failedId = catalog[0].Id;
        var report = await ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            (entry, _) =>
            {
                if (string.Equals(entry.Id, failedId, StringComparison.Ordinal))
                {
                    if (!faultedTask)
                    {
                        ObjectDisposedException.ThrowIf(true, "sensitive native reader");
                    }

                    return Task.FromException<(PolicyObservation, RegistryObservation)>(
                        new ObjectDisposedException("sensitive native reader"));
                }

                return Task.FromResult((
                    new PolicyObservation("Configured", Known: true),
                    new RegistryObservation("Effective", Known: true)));
            },
            concurrency: 4);

        Assert.Equal(341, report.PolicyKnownCount);
        Assert.Equal(341, report.LiveKnownCount);
        Assert.False(report.Items[0].Policy.Known);
        Assert.False(report.Items[0].Live.Known);
        Assert.DoesNotContain("sensitive", report.Items[0].Policy.Display, StringComparison.Ordinal);
        Assert.DoesNotContain("sensitive", report.Items[0].Live.Display, StringComparison.Ordinal);
        Assert.All(report.Items.Skip(1), item => Assert.True(item.Policy.Known && item.Live.Known));
    }
}
