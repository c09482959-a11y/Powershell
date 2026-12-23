// <copyright file="MissingNativeApiReadOnlyContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Unavailable Windows native APIs must never become known read-only state.</summary>
public sealed class MissingNativeApiReadOnlyContracts
{
    /// <summary>An unavailable native DLL or entry point is isolated to the affected observation.</summary>
    /// <param name="missingDll">Whether the native library rather than its entry point is unavailable.</param>
    /// <returns>The complete read-only scan qualification.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnsupportedNativeApiIsUnknownWithoutLeakingNames(bool missingDll)
    {
        var catalog = Catalog.LoadEmbedded();
        string badId = catalog[0].Id;
        Exception unavailableApi = missingDll
            ? new DllNotFoundException("sensitive native library")
            : new EntryPointNotFoundException("sensitive native entry point");
        var report = await ReadOnlyScanCoordinator.ScanAsync(
            catalog,
            (entry, _) => string.Equals(entry.Id, badId, StringComparison.Ordinal)
                ? Task.FromException<(PolicyObservation, RegistryObservation)>(
                    unavailableApi)
                : Task.FromResult((
                    new PolicyObservation("Configured", Known: true),
                    new RegistryObservation("Effective", Known: true))),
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
