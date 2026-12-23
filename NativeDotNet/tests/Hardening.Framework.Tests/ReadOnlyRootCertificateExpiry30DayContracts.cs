// <copyright file="ReadOnlyRootCertificateExpiry30DayContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using Xunit;

/// <summary>Read-only, non-identifying 30-day local-machine Root certificate expiry indicators.</summary>
public sealed class ReadOnlyRootCertificateExpiry30DayContracts
{
    private static readonly DateTimeOffset Moment = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

    private static readonly DateTimeOffset?[] OneMoment = [Moment];
    private static readonly DateTimeOffset?[] OneMissingExpiry = [null];

    /// <summary>Thirty-day time window includes the lower and upper boundaries but never expired timestamps.</summary>
    /// <param name="daysFromNow">Relative whole-day certificate expiry.</param>
    /// <param name="withinWindow">Whether the expiry is on the inclusive alert window.</param>
    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(30, true)]
    [InlineData(31, false)]
    public void InclusiveThirtyDayWindowRespectsExpiryBoundary(int daysFromNow, bool withinWindow)
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(
            [Moment.AddDays(daysFromNow)], Moment);
        Assert.Contains("total=1", summary, StringComparison.Ordinal);
        Assert.Contains(
            "expiring-within-30-days=" + (withinWindow ?"1" :"0" ),
            summary,
            StringComparison.Ordinal
        );
        Assert.Contains("expiry counts, not trust, revocation or compliance", summary, StringComparison.Ordinal);
    }

    /// <summary>Disjoint expiry categories account for all observations without implying trust.</summary>
    [Fact]
    public void MixedPopulationReportsNonOverlappingAggregateCounts()
    {
        string summary = ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(
            [Moment.AddDays(-2), Moment, Moment.AddDays(15), Moment.AddDays(30), Moment.AddDays(60)],
            Moment);
        Assert.Contains("total=5", summary, StringComparison.Ordinal);
        Assert.Contains("expired=1", summary, StringComparison.Ordinal);
        Assert.Contains("not-expired=4", summary, StringComparison.Ordinal);
        Assert.Contains("expiring-within-30-days=3", summary, StringComparison.Ordinal);
        Assert.Contains("beyond-30-days=1", summary, StringComparison.Ordinal);
        Assert.Contains("not trust, revocation or compliance", summary, StringComparison.Ordinal);
    }

    /// <summary>Comparisons must use absolute instants instead of local offset clock labels.</summary>
    [Fact]
    public void OffsetTimestampsAreComparedAtTheSameInstant()
    {
        DateTimeOffset prior = Moment.AddHours(-1).ToOffset(TimeSpan.FromHours(12));
        DateTimeOffset boundary = Moment.ToOffset(TimeSpan.FromHours(-10));
        string summary = ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(
            [prior, boundary], Moment);
        Assert.Contains("expired=1", summary, StringComparison.Ordinal);
        Assert.Contains("not-expired=1", summary, StringComparison.Ordinal);
        Assert.Contains("expiring-within-30-days=1", summary, StringComparison.Ordinal);
    }

    /// <summary>Extreme clocks and malformed dates fail closed instead of overflowing the horizon.</summary>
    [Fact]
    public void UnrepresentableReportingHorizonFailsClosed()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(OneMoment, DateTimeOffset.MaxValue),
            StringComparison.Ordinal
        );

        // UTC is still inside the prior horizon but local date + offset cannot add 30 days.
        DateTimeOffset offsetLimit = new(9999, 12, 2, 0, 0, 0, TimeSpan.FromHours(14));
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(OneMoment, offsetLimit),
            StringComparison.Ordinal
        );

        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries( OneMoment, DateTimeOffset.MaxValue.AddDays(-29)),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries( OneMoment, new DateTimeOffset(1899, 12, 31, 0, 0, 0, TimeSpan.Zero)),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries( [new DateTimeOffset(1899, 12, 31, 0, 0, 0, TimeSpan.Zero)], Moment),
            StringComparison.Ordinal
        );
    }

    /// <summary>Large but admitted, anonymous populations stay bounded and non-authorizing.</summary>
    [Fact]
    public void MaximumCertificatePopulationIsAcceptedAsAggregateOnly()
    {
        DateTimeOffset expiry = Moment.AddDays(7);
        string summary = ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(
            Enumerable.Repeat<DateTimeOffset?>(expiry, 4096), Moment);
        Assert.Contains("total=4096", summary, StringComparison.Ordinal);
        Assert.Contains("expiring-within-30-days=4096", summary, StringComparison.Ordinal);
        Assert.Contains("beyond-30-days=0", summary, StringComparison.Ordinal);
        Assert.Contains("not trust, revocation or compliance", summary, StringComparison.Ordinal);
    }

    /// <summary>Empty, null, oversized and missing expiry data never produce fabricated pass rates.</summary>
    [Fact]
    public void UnqualifiedCertificateSetsRemainUnknown()
    {
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(null, Moment),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries([], Moment),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(OneMissingExpiry, Moment),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "Unknown",
            ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries( Enumerable.Repeat<DateTimeOffset?>(Moment, 4097), Moment),
            StringComparison.Ordinal
        );
    }
}
