// <copyright file="LegacyOperationJournalInspectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Source-derived historical journal grammar and read-only recovery preservation contracts.</summary>
public sealed class LegacyOperationJournalInspectionContracts
{
    private static readonly DateTimeOffset Stamp = new(2026, 12, 18, 13, 0, 0, TimeSpan.Zero);
    private static readonly string[] Known = Catalog.LoadEmbedded().Take(2).Select(row => row.Id).ToArray();

    /// <summary>Historical prepared snapshot identity is read-only, with no completed policy.</summary>
    [Fact]
    public void PreparedLegacySnapshotIsReadOnlyMetadata()
    {
        var summary = LegacyOperationJournalInspection.Inspect(Wire());
        Assert.Equal("Prepared", summary.Phase);
        Assert.Equal("ResetToWindowsDefaults", summary.Operation);
        Assert.Equal(Known, summary.PolicyIds);
        Assert.Equal(0, summary.CompletedPolicyCount);
        Assert.Equal(1, summary.Sequence);
        Assert.Equal(Stamp, summary.UpdatedUtc);
        Assert.False(summary.ReportsCompletion);
        Assert.False(summary.RequiresLegacyRecoveryReview);
    }

    /// <summary>Completed is a reported snapshot status, not authenticated Windows state.</summary>
    [Fact]
    public void CompletedLegacySnapshotNeverBecomesResetAuthorization()
    {
        var summary = LegacyOperationJournalInspection.Inspect(
            Wire(action: "Apply", phase: "Completed", count: Known.Length, sequence: 6));
        Assert.True(summary.ReportsCompletion);
        Assert.False(summary.RequiresLegacyRecoveryReview);
        Assert.Equal(Known.Length, summary.CompletedPolicyCount);
    }

    /// <summary>Interrupted and blocked legacy operations are distinctly flagged for legacy review.</summary>
    /// <param name="phase">The phase input provided to UnfinishedLegacyPhasesAreRecoveryReviewOnly for isolated contract validation.</param>
    /// <param name="count">The count input provided to UnfinishedLegacyPhasesAreRecoveryReviewOnly for isolated contract validation.</param>
    [Theory]
    [InlineData("Applying", 1)]
    [InlineData("Verifying", 2)]
    [InlineData("Blocked", 1)]
    public void UnfinishedLegacyPhasesAreRecoveryReviewOnly(string phase, int count)
    {
        var summary = LegacyOperationJournalInspection.Inspect(Wire(phase: phase, count: count, sequence: 3));
        Assert.False(summary.ReportsCompletion);
        Assert.True(summary.RequiresLegacyRecoveryReview);
    }

    /// <summary>Original journal permitted reverse catalog order; read-only inspection preserves it.</summary>
    [Fact]
    public void PreservedHistoricalOrderingIsNotSilentlyRewritten()
    {
        var reversed = new[] { Known[1], Known[0] };
        var summary = LegacyOperationJournalInspection.Inspect(Wire(ids: reversed));
        Assert.Equal(reversed, summary.PolicyIds);
    }

    /// <summary>No arbitrary command path may be injected through historical journal fields.</summary>
    [Fact]
    public void UnknownJournalFieldsFailClosed()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(
                Change(Wire(), "\"schemaVersion\":1", "\"schemaVersion\":1,\"command\":\"cmd.exe\"")));
    }

    /// <summary>Duplicate JSON properties never use last-value-wins semantics.</summary>
    [Fact]
    public void DuplicateHistoricalJournalFieldsFailClosed()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(
                Change(Wire(), "\"schemaVersion\":1", "\"schemaVersion\":1,\"schemaVersion\":1")));
    }

    /// <summary>Old state is source-bound to the original embedded catalog identity.</summary>
    [Fact]
    public void ForgedCatalogIdentityIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(hash: new string('0', 64))));
    }

    /// <summary>Unknown and duplicated policy IDs cannot be reinterpreted as managed scope.</summary>
    [Fact]
    public void ForgedAndDuplicateIdsAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(ids: ["X999"])));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(ids: [Known[0], Known[0]])));
    }

    /// <summary>Invalid completion or unrecorded steps cannot be silently called successful.</summary>
    [Fact]
    public void ImpossiblePhaseAndCountAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(phase: "Completed", count: 0)));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(phase: "Prepared", count: 1)));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(phase: "Applying", count: 3)));
    }

    /// <summary>Old schema/operation/phase values are not mapped to unintended native operations.</summary>
    [Fact]
    public void UnknownOperationAndPhaseAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(action: "Execute")));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(phase: "Installed")));
    }

    /// <summary>Missing, empty and oversized historical material fails before use.</summary>
    [Fact]
    public void EmptyOrOversizedInputsFailClosed()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(ReadOnlyMemory<byte>.Empty));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(new byte[LegacyOperationJournalInspection.MaximumBytes + 1]));
    }

    /// <summary>Strict UTF-8 rejects ambiguous invalid encodings, not replacement characters.</summary>
    [Fact]
    public void InvalidUtf8IsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(new byte[] { 255, 254, 0 }));
    }

    /// <summary>Historical records must include UTC time but not falsely establish freshness.</summary>
    [Fact]
    public void NonUtcTimestampIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Wire(when: Stamp.ToOffset(TimeSpan.FromHours(1)))));
    }

    /// <summary>Trailing commas and truncated JSON are not silently admitted.</summary>
    [Fact]
    public void MalformedJsonAndTrailingCommaFailClosed()
    {
        var text = Encoding.UTF8.GetString(Wire());
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(Encoding.UTF8.GetBytes(text[..^1] + ",}")));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect("{"u8.ToArray()));
    }

    /// <summary>Typed numeric overflow and wrong scalar types cannot be accepted.</summary>
    [Fact]
    public void InvalidNumbersAndWrongTypesAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(
                Change(Wire(), "\"sequence\":1", "\"sequence\":9223372036854775808")));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalInspection.Inspect(
                Change(Wire(), "\"schemaVersion\":1", "\"schemaVersion\":\"1\"")));
    }

    /// <summary>All 342 catalog identities can be displayed without elevating policy authority.</summary>
    [Fact]
    public void MaximumOriginalCatalogSelectionIsInspectedWithoutMutation()
    {
        string[] ids = Catalog.LoadEmbedded().Select(row => row.Id).ToArray();
        Assert.Equal(342, ids.Length);
        var summary = LegacyOperationJournalInspection.Inspect(Wire(ids: ids));
        Assert.Equal(342, summary.PolicyIds.Count);
        Assert.False(summary.ReportsCompletion);
    }

    /// <summary>Caller-owned bytes cannot mutate an already inspected historical snapshot.</summary>
    [Fact]
    public void CallerBufferChangeCannotRewriteInspectedLegacyMetadata()
    {
        byte[] input = Wire();
        var summary = LegacyOperationJournalInspection.Inspect(input);
        Array.Fill(input, (byte)0);
        Assert.Equal("Prepared", summary.Phase);
        Assert.Equal(Known, summary.PolicyIds);
        Assert.Equal(1, summary.Sequence);
    }

    /// <summary>Historical record remains bounded even with JSON whitespace padding.</summary>
    [Fact]
    public void FullyPaddedOriginalJournalCanBeInspected()
    {
        byte[] encoded = Wire();
        var padded = Enumerable.Repeat((byte)' ', LegacyOperationJournalInspection.MaximumBytes).ToArray();
        Array.Copy(encoded, padded, encoded.Length);
        var summary = LegacyOperationJournalInspection.Inspect(padded);
        Assert.Equal(2, summary.PolicyIds.Count);
    }

    private static byte[] Wire(
        string action = "ResetToWindowsDefaults",
        string phase = "Prepared",
        string[]? ids = null,
        int count = 0,
        long sequence = 1,
        string? hash = null,
        DateTimeOffset? when = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            operationId = "187b84ad-aa91-4c48-b940-605f0871c333",
            catalogSha256 = hash ?? Catalog.ExpectedHash,
            operation = action,
            phase,
            policyIds = ids ?? Known,
            completedPolicyCount = count,
            sequence,
            updatedUtc = (when ?? Stamp).ToString("O", System.Globalization.CultureInfo.InvariantCulture),
        });

    private static byte[] Change(byte[] original, string old, string value) =>
        Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(original).Replace(old, value, StringComparison.Ordinal));
}
