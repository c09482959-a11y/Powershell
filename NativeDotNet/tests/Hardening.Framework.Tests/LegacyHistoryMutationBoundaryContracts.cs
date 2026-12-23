// <copyright file="LegacyHistoryMutationBoundaryContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using System.Globalization;
using System.Text.Json;
using Xunit;

/// <summary>
/// Source-derived W1076 root-cause tests: every rejected historical journal
/// history must fail with the stable fail-closed diagnostic, and untrusted
/// collection counts must be observed both before and after parsing.
/// </summary>
public sealed class LegacyHistoryMutationBoundaryContracts
{
    private const string OperationId = "7826cf5e-d922-40ae-9f31-9128603441b9";
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly string[] Ids = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();

    /// <summary>A nonexistent history is categorically invalid with the original count bound.</summary>
    [Fact]
    public void EmptyHistoryHasStablePopulationDiagnostic()
    {
        var failure = Fails();
        Assert.Equal("Legacy journal history has an invalid record count.", failure.Message);
    }

    /// <summary>The original maximum is exactly 346, independent of apparent JSON validity.</summary>
    [Fact]
    public void OversizedHistoryHasStablePopulationDiagnostic()
    {
        var records = new ReadOnlyMemory<byte>[347];
        var failure = Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryInspection.Inspect(records));
        Assert.Equal("Legacy journal history has an invalid record count.", failure.Message);
    }

    /// <summary>An Applying record cannot become a missing initial Prepared record.</summary>
    [Fact]
    public void InitialApplyingRecordIsRejectedBeforeProgress()
    {
        var error = Fails(Record("Applying"));
        Assert.Equal("Legacy journal history must begin with a prepared unwritten snapshot.", error.Message);
    }

    /// <summary>A Prepared record with a forged start sequence is not an original first record.</summary>
    [Fact]
    public void InitialSequenceTwoIsRejectedAsMissingOriginalStart()
    {
        var error = Fails(Record("Prepared", 2));
        Assert.Equal("Legacy journal history must begin with a prepared unwritten snapshot.", error.Message);
    }

    /// <summary>Even otherwise parseable histories cannot exceed policyCount+4 records.</summary>
    [Fact]
    public void PerPolicyBoundHasStableHistoryError()
    {
        var values = Enumerable.Range(1, 7)
            .Select(index => Record(index == 1 ? "Prepared" : "Applying", index)).ToArray();
        var error = Fails(values);
        Assert.Equal("Legacy journal history exceeds the bounded operation scope.", error.Message);
    }

    /// <summary>Concurrent or dishonest changes in a supplied IReadOnlyList count are rejected.</summary>
    [Fact]
    public void CountChangeDuringParsingIsRejectedAtTheFinalCheck()
    {
        var records = new ChangingCountList(Record(), Record("Applying", 2));
        var error = Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryInspection.Inspect(records));
        Assert.Equal("Legacy journal record count changed during inspection.", error.Message);
        Assert.Equal(2, records.Observations);
    }

    /// <summary>Changed operation identities must have a deterministic rejection diagnostic.</summary>
    [Fact]
    public void ChangedOperationIdHasStableIdentityError()
    {
        var error = Fails(Record(), Record("Applying", 2, operationId: "11111111-1111-4111-8111-111111111111"));
        Assert.Equal("Historical operation identity or approved scope changed.", error.Message);
    }

    /// <summary>Original ordered policy scope cannot be switched or reordered in progress.</summary>
    [Fact]
    public void ChangedOrderedSelectionHasStableIdentityError()
    {
        var error = Fails(Record(), Record("Applying", 2, ids: [Ids[1], Ids[0]]));
        Assert.Equal("Historical operation identity or approved scope changed.", error.Message);
    }

    /// <summary>Skipping an original sequence record must produce a nonreplayable progression failure.</summary>
    [Fact]
    public void SkippedSequenceHasStableProgressError()
    {
        var error = Fails(Record(), Record("Applying", 3));
        Assert.Equal("Historical journal progression is stale or contradictory.", error.Message);
    }

    /// <summary>A decline in recorded completed policies must never pass monotonicity.</summary>
    [Fact]
    public void RegressedPolicyCountHasStableProgressError()
    {
        var error = Fails(
            Record(),
            Record("Applying", 2),
            Record("Applying", 3, 1),
            Record("Applying", 4));
        Assert.Equal("Historical journal progression is stale or contradictory.", error.Message);
    }

    /// <summary>Disallowed phase jumps cannot be described as a completed write.</summary>
    [Fact]
    public void DirectCompletedJumpHasStablePhaseError()
    {
        var error = Fails(Record(), Record("Completed", 2, 2));
        Assert.Equal("Historical journal transition is not permitted.", error.Message);
    }

    /// <summary>No policy may be described as completed by the first Applying transition.</summary>
    [Fact]
    public void InitialApplyingWithUnwrittenMutationHasStableError()
    {
        var error = Fails(Record(), Record("Applying", 2, 1));
        Assert.Equal("Historical journal skips the applying stage.", error.Message);
    }

    /// <summary>A journal may advance at most one policy per durable historical record.</summary>
    [Fact]
    public void SkippedTwoPoliciesHaveStableUnrecordedWriteError()
    {
        var error = Fails(Record(), Record("Applying", 2), Record("Applying", 3, 2));
        Assert.Equal("Historical journal skips unrecorded policy changes.", error.Message);
    }

    private static byte[] Record(
        string phase = "Prepared",
        long sequence = 1,
        int completed = 0,
        string? operationId = null,
        string operation = "Apply",
        string[]? ids = null,
        string? hash = null,
        DateTimeOffset? when = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            operationId = operationId ?? OperationId,
            catalogSha256 = hash ?? Catalog.ExpectedHash,
            operation,
            phase,
            policyIds = ids ?? Ids,
            completedPolicyCount = completed,
            sequence,
            updatedUtc = (when ?? Now).ToString("O", CultureInfo.InvariantCulture),
        });

    private static InvalidDataException Fails(params byte[][] values) =>
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryInspection.Inspect(
                values.Select(static value => (ReadOnlyMemory<byte>)value).ToArray()));

    private sealed class ChangingCountList(byte[] first, byte[] second) : IReadOnlyList<ReadOnlyMemory<byte>>
    {
        private int observations;

        public int Observations => this.observations;

        public int Count => ++this.observations == 1 ? 2 : 3;

        public ReadOnlyMemory<byte> this[int index] => index switch
        {
            0 => first,
            1 => second,
            _ => throw new ArgumentOutOfRangeException(nameof(index)),
        };

        public IEnumerator<ReadOnlyMemory<byte>> GetEnumerator() =>
            throw new InvalidOperationException("Only indexed access is required for an untrusted history.");

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();
    }
}
