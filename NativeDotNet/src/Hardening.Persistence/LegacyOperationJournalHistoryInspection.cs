// <copyright file="LegacyOperationJournalHistoryInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>
/// Validates ordered, untrusted legacy operation-journal snapshots for historical
/// inspection only. Source contract: original OperationJournalHistory and
/// OperationJournalContract; no protected checkpoint or write authority is inferred.
/// </summary>
public static class LegacyOperationJournalHistoryInspection
{
    private const int MaximumRecords = 346;

    /// <summary>Examines a bounded historical sequence without changing the OS or original files.</summary>
    /// <param name="records">One raw historical v1 snapshot per ordered record.</param>
    /// <returns>Metadata about the supplied snapshot sequence; never an authenticated history.</returns>
    public static LegacyOperationJournalHistorySummary Inspect(IReadOnlyList<ReadOnlyMemory<byte>> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        int count = records.Count;
        if (count is < 1 or > MaximumRecords)
        {
            throw new InvalidDataException("Legacy journal history has an invalid record count.");
        }

        LegacyOperationJournalSummary first = LegacyOperationJournalInspection.Inspect(records[0]);
        if (!string.Equals(first.Phase, "Prepared", StringComparison.Ordinal) || first.CompletedPolicyCount != 0 || first.Sequence != 1)
        {
            throw new InvalidDataException("Legacy journal history must begin with a prepared unwritten snapshot.");
        }

        if (count > first.PolicyIds.Count + 4)
        {
            throw new InvalidDataException("Legacy journal history exceeds the bounded operation scope.");
        }

        LegacyOperationJournalSummary previous = first;
        for (int i = 1; i < count; i++)
        {
            LegacyOperationJournalSummary current = LegacyOperationJournalInspection.Inspect(records[i]);
            ValidateTransition(previous, current);
            previous = current;
        }

        if (records.Count != count)
        {
            throw new InvalidDataException("Legacy journal record count changed during inspection.");
        }

        return new LegacyOperationJournalHistorySummary(
            previous,
            count,
            string.Equals(previous.Phase, "Completed", StringComparison.Ordinal),
            string.Equals(previous.Phase, "Blocked", StringComparison.Ordinal));
    }

    /// <summary>Checks only historical monotonic transition conditions; does not certify OS effects.</summary>
    private static void ValidateTransition(
        LegacyOperationJournalSummary previous,
        LegacyOperationJournalSummary successor)
    {
        if (previous.OperationId != successor.OperationId ||
            !string.Equals(previous.Operation, successor.Operation, StringComparison.Ordinal) ||
            !string.Equals(previous.CatalogHash, successor.CatalogHash, StringComparison.Ordinal) ||
            !previous.PolicyIds.SequenceEqual(successor.PolicyIds, StringComparer.Ordinal))
        {
            throw new InvalidDataException("Historical operation identity or approved scope changed.");
        }

        if (successor.Sequence != previous.Sequence + 1 ||
            successor.UpdatedUtc < previous.UpdatedUtc ||
            successor.CompletedPolicyCount < previous.CompletedPolicyCount)
        {
            throw new InvalidDataException("Historical journal progression is stale or contradictory.");
        }

        bool permitted = previous.Phase switch
        {
            "Prepared" => successor.Phase is "Applying" or "Blocked",
            "Applying" => successor.Phase is "Applying" or "Verifying" or "Blocked",
            "Verifying" => successor.Phase is "Completed" or "Blocked",
            _ => false,
        };

        if (!permitted)
        {
            throw new InvalidDataException("Historical journal transition is not permitted.");
        }

        if (string.Equals(previous.Phase, "Prepared", StringComparison.Ordinal) && successor.CompletedPolicyCount != 0)
        {
            throw new InvalidDataException("Historical journal skips the applying stage.");
        }

        if (successor.CompletedPolicyCount - previous.CompletedPolicyCount > 1)
        {
            throw new InvalidDataException("Historical journal skips unrecorded policy changes.");
        }
    }
}
