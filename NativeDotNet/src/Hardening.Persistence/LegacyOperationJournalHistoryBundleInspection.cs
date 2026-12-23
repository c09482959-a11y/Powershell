// <copyright file="LegacyOperationJournalHistoryBundleInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>
/// Inspects an untrusted offline UTF-8 JSON-lines bundle of copied historical
/// snapshots, one original complete snapshot per line, in original order.
/// This is an offline diagnostic interchange, NOT a claim that the original
/// on-disk journal used JSON-lines, and never grants operation authority.
/// </summary>
public static class LegacyOperationJournalHistoryBundleInspection
{
    /// <summary>Bounds 346 original records, each no larger than the original 16 KiB limit.</summary>
    public const int MaximumBytes = (LegacyOperationJournalInspection.MaximumBytes + 2) * 346;

    /// <summary>Examines a bounded normalized offline bundle without writing original files.</summary>
    /// <param name="encoded">Caller-owned untrusted JSON-lines bundle.</param>
    /// <returns>A historical structural sequence report, not authenticated state.</returns>
    public static LegacyOperationJournalHistorySummary Inspect(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.IsEmpty || encoded.Length > MaximumBytes)
        {
            throw new InvalidDataException("Legacy journal bundle is empty or oversized.");
        }

        // Freeze caller bytes before scanning delimiters and parsing JSON.
        byte[] frozen = encoded.ToArray();
        var records = new List<ReadOnlyMemory<byte>>();
        int lineStart = 0;
        for (int at = 0; at <= frozen.Length; at++)
        {
            bool end = at == frozen.Length;
            if (!end && frozen[at] != (byte)'\n')
            {
                if (at - lineStart >= LegacyOperationJournalInspection.MaximumBytes)
                {
                    throw new InvalidDataException("Historical bundle line exceeds the original journal bound.");
                }

                continue;
            }

            // Exactly one final newline is permitted, but an interior empty line is not.
            if (end && lineStart == at)
            {
                break;
            }

            int lineLength = at - lineStart;
            if (lineLength > 0 && frozen[at - 1] == (byte)'\r')
            {
                lineLength--;
            }

            if (lineLength is < 1 or > LegacyOperationJournalInspection.MaximumBytes)
            {
                throw new InvalidDataException("Historical bundle contains an empty or oversized record.");
            }

            records.Add(new ReadOnlyMemory<byte>(frozen, lineStart, lineLength));
            if (records.Count > 346)
            {
                throw new InvalidDataException("Legacy journal history has an invalid record count.");
            }

            lineStart = at + 1;
        }

        return LegacyOperationJournalHistoryInspection.Inspect(records);
    }
}
