// <copyright file="ReadOnlyObservationIteratorFaultContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Malformed lazy provider enumerators cannot turn a read-only status report into an exception.</summary>
public sealed class ReadOnlyObservationIteratorFaultContracts
{
    private const string AdmittedGuid = "56a863a9-875e-4185-98a7-b882c64b5ce5";

    /// <summary>ASR rule IDs never confer enforcement when their enumeration fails.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void AsrRuleIdIteratorFaultReturnsUnknown(string stage)
    {
        string result = ReadOnlyDefenderAsrObservations.SummarizeRules(
            Fail(AdmittedGuid, stage), [1]);
        Assert.StartsWith("ASR preference indicators: Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>ASR action values require the same bounded safe enumeration as IDs.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void AsrActionIteratorFaultReturnsUnknown(string stage)
    {
        string result = ReadOnlyDefenderAsrObservations.SummarizeRules(
            [AdmittedGuid], Fail(1, stage));
        Assert.StartsWith("ASR preference indicators: Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>BitLocker raw volumes cannot escape an iterator exception or prove encryption.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void BitLockerVolumeIteratorFaultReturnsUnknown(string stage)
    {
        (uint? Protection, uint? Conversion) observation = (1U, 0U);
        string result = ReadOnlyNetworkStorageObservations.SummarizeBitLocker(Fail(observation, stage));
        Assert.StartsWith("Volume indicators: Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>Event-log record counts remain explicitly unknown if provider enumeration fails.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void EventLogIteratorFaultReturnsUnknown(string stage)
    {
        (string? LogName, object? Records) observation = ("System", 1U);
        string result = ReadOnlyEventServiceObservations.SummarizeEventLogs(Fail(observation, stage));
        Assert.StartsWith("Event log indicators: Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>Service account and runtime indicators cannot leak an iterator error.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void ServiceIteratorFaultReturnsUnknown(string stage)
    {
        (string? Mode, string? State) observation = ("Auto", "Running");
        string result = ReadOnlyEventServiceObservations.SummarizeServices(Fail(observation, stage));
        Assert.StartsWith("Service indicators: Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>Exploit Protection flags cannot be interpreted as present after an iterator failure.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void ExploitProtectionIteratorFaultReturnsUnknown(string stage)
    {
        (bool? Mitigation, bool? Audit) observation = (true, false);
        string result = ReadOnlyExploitCertificateObservations.SummarizeMitigationFlags(Fail(observation, stage));
        Assert.StartsWith("Exploit mitigation indicators: Unknown", result, StringComparison.Ordinal);
    }

    /// <summary>Root-certificate observation does not emit an invented expiry count on failure.</summary>
    /// <param name="stage">Synthetic provider iterator failure stage.</param>
    [Theory]
    [InlineData("acquire")]
    [InlineData("advance")]
    [InlineData("dispose")]
    public void RootCertificateIteratorFaultReturnsUnknown(string stage)
    {
        DateTimeOffset? observation = new DateTimeOffset(2032, 1, 1, 0, 0, 0, TimeSpan.Zero);
        string result = ReadOnlyExploitCertificateObservations.SummarizeCertificateExpiries(
            Fail(observation, stage), new DateTimeOffset(2026, 12, 21, 0, 0, 0, TimeSpan.Zero));
        Assert.StartsWith("Root certificate indicators: Unknown", result, StringComparison.Ordinal);
    }

    private static IEnumerable<T> Fail<T>(T value, string stage) => stage switch
    {
        "acquire" => new ThrowOnAcquire<T>(),
        "advance" => ThrowOnAdvance(value),
        "dispose" => new FaultingDisposalSequence<T>(new[] { value }),
        _ => throw new InvalidOperationException("Unsupported iterator failure mode."),
    };

    private static IEnumerable<T> ThrowOnAdvance<T>(T value)
    {
        yield return value;
        throw new InvalidOperationException("Synthetic source iterator advancement failure.");
    }

    private sealed class ThrowOnAcquire<T> : IEnumerable<T>
    {
        public IEnumerator<T> GetEnumerator() =>
            throw new UnauthorizedAccessException("Synthetic iterator acquisition failure.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
