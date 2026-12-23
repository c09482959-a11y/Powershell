// <copyright file="ReadOnlyCopiedCodeIntegritySnapshotContinuity.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Checks two bounded, nonwriting observations of one copied event XML source.</summary>
public static class ReadOnlyCopiedCodeIntegritySnapshotContinuity
{
    /// <summary>
    /// Rejects changed content, opened file identity, length, links or ACL between two
    /// separate reads. This does not defeat replace-and-restore races, prove provenance,
    /// authorize a Windows policy change or establish authenticated event chronology.
    /// </summary>
    /// <param name="first">Untrusted evidence from the initial opened-file read.</param>
    /// <param name="firstBytes">Bounded bytes returned by that same opened handle.</param>
    /// <param name="second">Untrusted evidence from the second opened-file read.</param>
    /// <param name="secondBytes">Bounded bytes returned by the second opened handle.</param>
    public static void RequireMatchingSourceObservations(
        HandleFileEvidence first,
        ReadOnlyMemory<byte> firstBytes,
        HandleFileEvidence second,
        ReadOnlyMemory<byte> secondBytes)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.Links != 1 ||
            second.Links != 1 ||
            first.FileIndex == 0 ||
            second.FileIndex == 0 ||
            first.Volume != second.Volume ||
            first.FileIndex != second.FileIndex ||
            first.Length != second.Length ||
            first.Length != (ulong)firstBytes.Length ||
            second.Length != (ulong)secondBytes.Length ||
            first.Acl != second.Acl ||
            !firstBytes.Span.SequenceEqual(secondBytes.Span))
        {
            throw new InvalidDataException("Copied Code Integrity source changed between read-only observations.");
        }
    }
}
