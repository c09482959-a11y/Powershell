// <copyright file="IncompatibleNativeImageReadOnlyContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>An incompatible native image is an unknown, not a trusted policy observation.</summary>
public sealed class IncompatibleNativeImageReadOnlyContracts
{
    /// <summary>Both synchronous and asynchronous native-image failure preserve the known neighbors.</summary>
    /// <param name="faultedTask">Whether the native loader fails asynchronously.</param>
    /// <returns>The read-only scan qualification.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task NativeImageFormatFailureIsIsolatedUnknown(bool faultedTask)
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
                        System.Reflection.Assembly.Load([0x00, 0x01, 0x02, 0x03]);
                    }

                    try
                    {
                        System.Reflection.Assembly.Load([0x00, 0x01, 0x02, 0x03]);
                    }
                    catch (BadImageFormatException ex)
                    {
                        return Task.FromException<(PolicyObservation, RegistryObservation)>(ex);
                    }

                    throw new InvalidDataException("The malformed assembly test fixture unexpectedly loaded.");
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
