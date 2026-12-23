// <copyright file="EventServiceObservationContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Native Event Logs and Service Security remain bounded, private and non-authorizing.</summary>
public sealed class EventServiceObservationContracts
{
    /// <summary>Known record counts omit all untrusted event details and unsupported assertions.</summary>
    [Fact]
    public void KnownClassicEventLogCountsStayNonAuthorizing()
    {
        string report = ReadOnlyEventServiceObservations.SummarizeEventLogs([
            ("System", 42UL), ("Application", 7U), ("Security", 0),
        ]);
        Assert.Contains("System=42", report, StringComparison.Ordinal);
        Assert.Contains("Application=7", report, StringComparison.Ordinal);
        Assert.Contains("Security=0", report, StringComparison.Ordinal);
        Assert.Contains("not compliance or audit coverage", report, StringComparison.Ordinal);
    }

    /// <summary>Invalid, ambiguous and excessive log results are rejected.</summary>
    [Fact]
    public void InvalidOrDuplicateEventLogsFailClosed()
    {
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeEventLogs(null), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeEventLogs([]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeEventLogs([("System", -1)]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeEventLogs([("Private", 3)]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeEventLogs([("System", 1), ("System", 2)]), StringComparison.Ordinal);
        Assert.Contains(
            "Unknown",
            ReadOnlyEventServiceObservations.SummarizeEventLogs([
                ("System", 1), ("Application", 2), ("Security", 3), ("System", 4),
            ]),
            StringComparison.Ordinal);
    }

    /// <summary>A missing standard log cannot be silently interpreted as zero records.</summary>
    [Fact]
    public void MissingClassicLogIsUnknown()
    {
        string result = ReadOnlyEventServiceObservations.SummarizeEventLogs([("System", 12U)]);
        Assert.Contains("System=12", result, StringComparison.Ordinal);
        Assert.Contains("Application=Unknown", result, StringComparison.Ordinal);
        Assert.Contains("Security=Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>Raw service counts never claim effective hardening.</summary>
    [Fact]
    public void AggregateServiceSettingsCannotCertifySecurity()
    {
        string result = ReadOnlyEventServiceObservations.SummarizeServices([
            ("Auto", "Running"), ("Manual", "Stopped"), ("Disabled", "Stopped"),
        ]);
        Assert.Contains("total=3", result, StringComparison.Ordinal);
        Assert.Contains("Auto=1", result, StringComparison.Ordinal);
        Assert.Contains("Manual=1", result, StringComparison.Ordinal);
        Assert.Contains("Disabled=1", result, StringComparison.Ordinal);
        Assert.Contains("Running=1", result, StringComparison.Ordinal);
        Assert.Contains("not security certification", result, StringComparison.Ordinal);
    }

    /// <summary>Missing, malformed and oversized raw service inventories fail closed.</summary>
    [Fact]
    public void InvalidServiceInventoryFailsClosed()
    {
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeServices(null), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeServices([]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeServices([("Guest", "Running")]), StringComparison.Ordinal);
        Assert.Contains("Unknown", ReadOnlyEventServiceObservations.SummarizeServices([("Auto", null)]), StringComparison.Ordinal);
        Assert.Contains(
            "Unknown",
            ReadOnlyEventServiceObservations.SummarizeServices(
                Enumerable.Repeat<(string? Mode, string? State)>(("Auto", "Running"), 1025)),
            StringComparison.Ordinal);
    }

    /// <summary>Host-native queries disclose no log contents or service identities.</summary>
    [Fact]
    public void HostEventAndServiceReadsRemainNonIdentifying()
    {
        var logs = ReadOnlyEventServiceObservations.ReadEventLogs();
        var services = ReadOnlyEventServiceObservations.ReadServiceSecurity();
        Assert.Equal(4, logs.Count);
        Assert.Equal(4, services.Count);
        Assert.StartsWith("Event Logs:", logs[0], StringComparison.Ordinal);
        Assert.StartsWith("Service Security:", services[0], StringComparison.Ordinal);
        Assert.Contains("Unknown", logs[2], StringComparison.Ordinal);
        Assert.Contains("Unknown", services[2], StringComparison.Ordinal);
        Assert.Contains("No event contents", logs[3], StringComparison.Ordinal);
        Assert.Contains("No service names", services[3], StringComparison.Ordinal);
    }
}
