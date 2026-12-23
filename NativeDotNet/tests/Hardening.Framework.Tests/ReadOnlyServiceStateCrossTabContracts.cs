// <copyright file="ReadOnlyServiceStateCrossTabContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Service-state cross-tab is bounded, non-identifying and never policy authority.</summary>
public sealed class ReadOnlyServiceStateCrossTabContracts
{
    /// <summary>Raw startup/state combinations have no compliance meaning.</summary>
    [Fact]
    public void CrossTabReportsAggregateCombinationsOnly()
    {
        string report = ReadOnlyEventServiceObservations.SummarizeServices(
        [
            ("Auto", "Running"), ("Auto", "Stopped"), ("Disabled", "Running"),
            ("Disabled", "Stopped"), ("Manual", "Start Pending"), ("Manual", "Paused"),
        ]);
        Assert.Contains("total=6", report, StringComparison.Ordinal);
        Assert.Contains("Auto=2", report, StringComparison.Ordinal);
        Assert.Contains("Manual=2", report, StringComparison.Ordinal);
        Assert.Contains("Disabled=2", report, StringComparison.Ordinal);
        Assert.Contains("Running=2", report, StringComparison.Ordinal);
        Assert.Contains("AutoStopped=1", report, StringComparison.Ordinal);
        Assert.Contains("DisabledRunning=1", report, StringComparison.Ordinal);
        Assert.Contains("PendingTransitions=1", report, StringComparison.Ordinal);
        Assert.Contains("not security certification", report, StringComparison.Ordinal);
        Assert.DoesNotContain("Compliant", report, StringComparison.Ordinal);
    }

    /// <summary>All four WMI pending states are transition observations only.</summary>
    /// <param name="pending">Fixed Windows pending state.</param>
    [Theory]
    [InlineData("Start Pending")]
    [InlineData("Stop Pending")]
    [InlineData("Continue Pending")]
    [InlineData("Pause Pending")]
    public void FourPendingStatesAreOnlyIndicators(string pending)
    {
        string report = ReadOnlyEventServiceObservations.SummarizeServices([("Manual", pending)]);
        Assert.Contains("PendingTransitions=1", report, StringComparison.Ordinal);
        Assert.Contains("AutoStopped=0", report, StringComparison.Ordinal);
        Assert.Contains("DisabledRunning=0", report, StringComparison.Ordinal);
        Assert.Contains("not security certification", report, StringComparison.Ordinal);
    }

    /// <summary>Unknown, malformed and missing startup or runtime state fails closed.</summary>
    /// <param name="mode">Raw startup mode.</param>
    /// <param name="state">Raw runtime state.</param>
    [Theory]
    [InlineData("Automatic", "Running")]
    [InlineData("Auto", "running")]
    [InlineData("Disabled", "Unknown")]
    [InlineData(null, "Running")]
    [InlineData("Auto", null)]
    [InlineData("Manual", "Stopping")]
    public void MalformedOrUnknownValuesFailClosed(string? mode, string? state)
    {
        string report = ReadOnlyEventServiceObservations.SummarizeServices([(mode, state)]);
        Assert.Contains("Unknown", report, StringComparison.Ordinal);
        Assert.DoesNotContain("AutoStopped=", report, StringComparison.Ordinal);
        Assert.DoesNotContain("DisabledRunning=", report, StringComparison.Ordinal);
    }

    /// <summary>Automatic-but-stopped is not automatically a failed security policy.</summary>
    [Fact]
    public void AutoStoppedDoesNotClaimAServiceError()
    {
        string report = ReadOnlyEventServiceObservations.SummarizeServices([("Auto", "Stopped")]);
        Assert.Contains("AutoStopped=1", report, StringComparison.Ordinal);
        Assert.Contains("DisabledRunning=0", report, StringComparison.Ordinal);
        Assert.Contains("PendingTransitions=0", report, StringComparison.Ordinal);
        Assert.Contains("not security certification", report, StringComparison.Ordinal);
    }

    /// <summary>A running disabled service remains observational rather than a stop request.</summary>
    [Fact]
    public void DisabledRunningNeverAuthorizesStoppingServices()
    {
        string report = ReadOnlyEventServiceObservations.SummarizeServices([("Disabled", "Running")]);
        Assert.Contains("DisabledRunning=1", report, StringComparison.Ordinal);
        Assert.Contains("AutoStopped=0", report, StringComparison.Ordinal);
        Assert.Contains("not security certification", report, StringComparison.Ordinal);
        Assert.DoesNotContain("StopService", report, StringComparison.Ordinal);
    }

    /// <summary>Capture is bounded at 1,024 service rows; larger providers are Unknown.</summary>
    [Fact]
    public void SourceBoundaryRejectsOversizeInventories()
    {
        var full = Enumerable.Repeat<(string? Mode, string? State)>(("Manual", "Stopped"), 1024);
        string report = ReadOnlyEventServiceObservations.SummarizeServices(full);
        Assert.Contains("total=1024", report, StringComparison.Ordinal);
        Assert.Contains("AutoStopped=0", report, StringComparison.Ordinal);
        Assert.Contains("PendingTransitions=0", report, StringComparison.Ordinal);
        string excessive = ReadOnlyEventServiceObservations.SummarizeServices(
            Enumerable.Repeat<(string? Mode, string? State)>(("Manual", "Stopped"), 1025));
        Assert.Contains("Unknown", excessive, StringComparison.Ordinal);
        Assert.DoesNotContain("PendingTransitions=", excessive, StringComparison.Ordinal);
    }
}
