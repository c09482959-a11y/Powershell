// <copyright file="LegacyOperationJournalHistoryInspectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Checks the source-derived historical state-machine rules without granting restoration authority.</summary>
public sealed class LegacyOperationJournalHistoryInspectionContracts
{
    private const string Id = "7826cf5e-d922-40ae-9f31-9128603441b9";
    private static readonly DateTimeOffset Time = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly string[] Two = Catalog.LoadEmbedded().Take(2).Select(x => x.Id).ToArray();

    /// <summary>Six historical transitions form a complete but unauthenticated record chain.</summary>
    [Fact]
    public void BoundedCompletedProgressionIsAcceptedAsUntrustedHistory()
    {
        var result = Inspect(
            Record(),
            Record("Applying", 2),
            Record("Applying", 3, 1),
            Record("Applying", 4, 2),
            Record("Verifying", 5, 2),
            Record("Completed", 6, 2));
        Assert.True(result.ReportsCompletion);
        Assert.False(result.ReportsBlocked);
        Assert.Equal(6, result.VerifiedRecordCount);
        Assert.Equal(2, result.Latest.CompletedPolicyCount);
    }

    /// <summary>A lone prepared snapshot is incomplete, not a completed policy effect.</summary>
    [Fact]
    public void IncompletePreparedHistoryNeverClaimsCompletion()
    {
        var result = Inspect(Record());
        Assert.False(result.ReportsCompletion);
        Assert.False(result.ReportsBlocked);
        Assert.Equal("Prepared", result.Latest.Phase);
    }

    /// <summary>Explicitly blocked history is terminal and can never continue.</summary>
    [Fact]
    public void BlockedIsTerminal()
    {
        var report = Inspect(Record(), Record("Blocked", 2));
        Assert.True(report.ReportsBlocked);
        Assert.False(report.ReportsCompletion);
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Blocked", 2), Record("Blocked", 3)));
    }

    /// <summary>Historical failure after exactly one completed policy is distinguishable from success.</summary>
    [Fact]
    public void OneVerifiedStepMayTransitionToBlocked()
    {
        var report = Inspect(Record(), Record("Applying", 2), Record("Blocked", 3, 1));
        Assert.True(report.ReportsBlocked);
        Assert.Equal(1, report.Latest.CompletedPolicyCount);
    }

    /// <summary>Historical Verifying may transition to Blocked without claiming completion.</summary>
    [Fact]
    public void VerifyingCanTransitionToBlockedAfterAllPriorProgress()
    {
        var report = Inspect(
            Record(),
            Record("Applying", 2),
            Record("Applying", 3, 1),
            Record("Applying", 4, 2),
            Record("Verifying", 5, 2),
            Record("Blocked", 6, 2));
        Assert.True(report.ReportsBlocked);
        Assert.False(report.ReportsCompletion);
        Assert.Equal(6, report.VerifiedRecordCount);
        Assert.Equal("Blocked", report.Latest.Phase);
    }

    /// <summary>Changing a policy count by two in one record is denied.</summary>
    [Fact]
    public void UnrecordedPolicyProgressIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2), Record("Blocked", 3, 2)));
    }

    /// <summary>Prepared cannot mutate even one policy before entering Applying.</summary>
    [Fact]
    public void PreparedToApplyingCannotSilentlyRecordPolicyMutation()
    {
        Assert.Throws<InvalidDataException>(() => Inspect(Record(), Record("Applying", 2, 1)));
    }

    /// <summary>Completed requires an earlier verified terminal-ready transition.</summary>
    [Fact]
    public void NoDirectJumpIntoCompleted()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(
                Record(),
                Record("Applying", 2),
                Record("Applying", 3, 1),
                Record("Applying", 4, 2),
                Record("Completed", 5, 2)));
    }

    /// <summary>A journal cannot claim Verifying until all steps are individually recorded.</summary>
    [Fact]
    public void EarlyVerifyingCannotBypassUnrecordedProgress()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2), Record("Verifying", 3, 2)));
    }

    /// <summary>Repeated, out-of-order and regressed record sequences are not accepted.</summary>
    /// <param name="sequence">Test input for the documented contract.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(0)]
    public void ReplayOrSkippedSequenceIsRejected(long sequence)
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", sequence), Record("Applying", 3)));
    }

    /// <summary>The historical request identity cannot change mid-operation.</summary>
    [Fact]
    public void DifferentOperationIdIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2, id: "11111111-1111-4111-8111-111111111111")));
    }

    /// <summary>Approved original operation type cannot change while applying.</summary>
    [Fact]
    public void OperationTypeCannotChangeMidHistory()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2, operation: "ResetToWindowsDefaults")));
    }

    /// <summary>Identity order is bound to the starting snapshot, not just an equivalent set.</summary>
    [Fact]
    public void ScopeReorderingIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2, ids: [Two[1], Two[0]])));
    }

    /// <summary>Legacy historical contract forbids changing digest casing across snapshots.</summary>
    [Fact]
    public void CatalogHashCasingChangeCannotForgeEquivalentHistory()
    {
        string upper = Catalog.ExpectedHash.ToUpperInvariant();
        Assert.False(string.Equals(upper, Catalog.ExpectedHash, StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2, hash: upper)));
    }

    /// <summary>Historical timestamps must not go backwards.</summary>
    [Fact]
    public void BackdatedProgressIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Record("Applying", 2, updated: Time.AddTicks(-1))));
    }

    /// <summary>Unknown or mutated contents cannot serve as historical progression evidence.</summary>
    [Fact]
    public void CorruptHistoryRecordIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record(), Encoding.UTF8.GetBytes("{")));
    }

    /// <summary>Missing or excessive populations fail closed at the original bound.</summary>
    [Fact]
    public void NoHistoryAndTooManyRecordsAreRejected()
    {
        Assert.Throws<InvalidDataException>(() => Inspect());
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryInspection.Inspect(new ReadOnlyMemory<byte>[347]));
        Assert.Throws<ArgumentNullException>(() =>
            LegacyOperationJournalHistoryInspection.Inspect(null!));
    }

    /// <summary>Even no-op steps cannot exceed the original per-scope record bound.</summary>
    [Fact]
    public void ExcessiveNoOpHistoryIsRejected()
    {
        byte[][] chain =
        [
            Record(),
            Record("Applying", 2),
            Record("Applying", 3),
            Record("Applying", 4),
            Record("Applying", 5),
            Record("Applying", 6),
            Record("Applying", 7),
        ];
        Assert.Throws<InvalidDataException>(() => Inspect(chain));
    }

    /// <summary>Large original 342-policy scope admits at most 346 exact original transition records.</summary>
    [Fact]
    public void MaximumLegacyCatalogScopeHasExactOriginalHistoryBound()
    {
        string[] full = Catalog.LoadEmbedded().Select(item => item.Id).ToArray();
        Assert.Equal(342, full.Length);
        var records = new List<byte[]> { Record(ids: full), Record("Applying", 2, ids: full) };
        for (int i = 1; i <= full.Length; i++)
        {
            records.Add(Record("Applying", 2 + i, i, full));
        }

        records.Add(Record("Verifying", 345, full.Length, full));
        records.Add(Record("Completed", 346, full.Length, full));
        Assert.Equal(346, records.Count);
        var result = Inspect(records.ToArray());
        Assert.Equal(346, result.VerifiedRecordCount);
        Assert.True(result.ReportsCompletion);
    }

    /// <summary>The terminal Completed state cannot be followed by a new Applying entry.</summary>
    [Fact]
    public void CompletedTerminalStateRejectsResume()
    {
        Assert.Throws<InvalidDataException>(() => Inspect(
            Record(),
            Record("Applying", 2),
            Record("Applying", 3, 1),
            Record("Applying", 4, 2),
            Record("Verifying", 5, 2),
            Record("Completed", 6, 2),
            Record("Applying", 7, 2)));
    }

    private static byte[] Record(
        string phase = "Prepared",
        long sequence = 1,
        int completed = 0,
        string[]? ids = null,
        string? id = null,
        string? operation = null,
        string? hash = null,
        DateTimeOffset? updated = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 1,
            operationId = id ?? Id,
            catalogSha256 = hash ?? Catalog.ExpectedHash,
            operation = operation ?? "Apply",
            phase,
            policyIds = ids ?? Two,
            completedPolicyCount = completed,
            sequence,
            updatedUtc = (updated ?? Time).ToString("O", System.Globalization.CultureInfo.InvariantCulture),
        });

    private static LegacyOperationJournalHistorySummary Inspect(params byte[][] snapshots) =>
        LegacyOperationJournalHistoryInspection.Inspect(
            snapshots.Select(static item => (ReadOnlyMemory<byte>)item).ToArray());
}
