// <copyright file="LegacyOperationJournalHistoryBundleInspectionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Text;
using System.Text.Json;
using Xunit;

/// <summary>Offline JSON-lines diagnostic boundaries are separate from original file storage trust.</summary>
public sealed class LegacyOperationJournalHistoryBundleInspectionContracts
{
    private static readonly DateTimeOffset RecordedAt = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly string[] Ids = Catalog.LoadEmbedded().Take(2).Select(item => item.Id).ToArray();

    /// <summary>Expected JSON-lines bundle reports the original complete read-only sequence.</summary>
    [Fact]
    public void ValidSixRecordBundleRemainsUntrusted()
    {
        var result = Inspect(
            Record("Prepared", 1),
            Record("Applying", 2),
            Record("Applying", 3, 1),
            Record("Applying", 4, 2),
            Record("Verifying", 5, 2),
            Record("Completed", 6, 2));
        Assert.True(result.ReportsCompletion);
        Assert.False(result.ReportsBlocked);
        Assert.Equal(6, result.VerifiedRecordCount);
    }

    /// <summary>A final LF or CRLF does not invent an empty historical record.</summary>
    /// <param name="ending">Test input for the documented contract.</param>
    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void SingleTrailingNewlineIsPermitted(string ending)
    {
        var record = Record("Prepared", 1);
        var source = Encoding.UTF8.GetBytes(record + ending);
        var output = LegacyOperationJournalHistoryBundleInspection.Inspect(source);
        Assert.Equal(1, output.VerifiedRecordCount);
        Assert.False(output.ReportsCompletion);
    }

    /// <summary>Empty records and interior blank lines are never accepted.</summary>
    [Fact]
    public void BlankInteriorRecordIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record("Prepared", 1), string.Empty, Record("Applying", 2)));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryBundleInspection.Inspect(ReadOnlyMemory<byte>.Empty));
    }

    /// <summary>Forgery of a terminal-state continuation fails at the state-machine boundary.</summary>
    [Fact]
    public void BlockedSequenceCannotBeResumedByExtraBundleLine()
    {
        Assert.Throws<InvalidDataException>(() =>
            Inspect(Record("Prepared", 1), Record("Blocked", 2), Record("Applying", 3)));
    }

    /// <summary>A line larger than the original individual 16KiB snapshot is rejected.</summary>
    [Fact]
    public void OversizedSingleRecordIsRejected()
    {
        string padded = Record("Prepared", 1) + new string(' ', 16_385);
        Assert.Throws<InvalidDataException>(() => Inspect(padded));
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryBundleInspection.Inspect(
                new byte[LegacyOperationJournalHistoryBundleInspection.MaximumBytes + 1]));
    }

    /// <summary>Bounded parsing is independent of the caller retaining the mutable bytes.</summary>
    [Fact]
    public void OriginalBufferMutationCannotRewriteSummary()
    {
        byte[] bundle = Encoding.UTF8.GetBytes(Record("Prepared", 1));
        var result = LegacyOperationJournalHistoryBundleInspection.Inspect(bundle);
        Array.Fill(bundle, (byte)0);
        Assert.Equal("Prepared", result.Latest.Phase);
        Assert.Equal(1, result.VerifiedRecordCount);
    }

    /// <summary>JSON-lines cannot turn malformed snapshot JSON into another valid record.</summary>
    [Fact]
    public void InvalidUtf8OrBrokenJsonIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            LegacyOperationJournalHistoryBundleInspection.Inspect(new byte[] { 255, 254, 0 }));
        Assert.Throws<InvalidDataException>(() => Inspect("{"));
    }

    private static string Record(string phase, long sequence, int completed = 0, string[]? ids = null) =>
        JsonSerializer.Serialize(new
        {
            schemaVersion = 1,
            operationId = "7826cf5e-d922-40ae-9f31-9128603441b9",
            catalogSha256 = Catalog.ExpectedHash,
            operation = "Apply",
            phase,
            policyIds = ids ?? Ids,
            completedPolicyCount = completed,
            sequence,
            updatedUtc = RecordedAt.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
        });

    private static LegacyOperationJournalHistorySummary Inspect(params string[] lines) =>
        LegacyOperationJournalHistoryBundleInspection.Inspect(
            Encoding.UTF8.GetBytes(string.Join("\n", lines)));
}
