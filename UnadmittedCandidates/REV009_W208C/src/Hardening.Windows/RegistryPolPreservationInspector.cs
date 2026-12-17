// <copyright file="RegistryPolPreservationInspector.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Text;
using Hardening.Domain;

/// <summary>Read-only structural and byte-preservation inspection of a proposed Registry.pol replacement.</summary>
public static class RegistryPolPreservationInspector
{
    private const int MaximumRecords = 8192;
    private const string NotAuthorized = "Baseline trust, protected transaction, and exact rollback remain unqualified; no policy write is authorized.";
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <summary>Inspects the proposed binary file without reading or changing live Windows policy.</summary>
    /// <param name="before">Snapshot of the existing Registry.pol bytes, not an authenticated baseline.</param>
    /// <param name="candidate">Proposed Registry.pol bytes, never written by this inspector.</param>
    /// <param name="selected">Exact admitted catalog entries whose values may change.</param>
    /// <param name="scope">Computer or User registry policy scope.</param>
    /// <returns>A structural assessment with an unconditional trust-boundary blocker.</returns>
    public static RegistryPolPreservationAssessment Inspect(
        byte[] before,
        byte[] candidate,
        IReadOnlyList<CatalogEntry> selected,
        string scope)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(selected);

        // This also rejects foreign catalog records, mixed scopes, duplicates and reordered targets.
        var expected = ReadRecords(RegistryPolCandidateEncoder.Encode(selected, scope));
        var original = ReadRecords((byte[])before.Clone());
        var proposed = ReadRecords((byte[])candidate.Clone());
        var required = expected.ToDictionary(row => row.Identity, StringComparer.OrdinalIgnoreCase);
        var originalLookup = original.ToDictionary(row => row.Identity, StringComparer.OrdinalIgnoreCase);
        var proposedLookup = proposed.ToDictionary(row => row.Identity, StringComparer.OrdinalIgnoreCase);
        var problems = new List<string>();

        foreach (var record in expected)
        {
            if (!proposedLookup.TryGetValue(record.Identity, out var actual) ||
                !actual.Bytes.AsSpan().SequenceEqual(record.Bytes))
            {
                problems.Add("Selected control is missing or does not have exact admitted binary encoding.");
            }
        }

        foreach (var record in original.Where(row => !required.ContainsKey(row.Identity)))
        {
            if (!proposedLookup.TryGetValue(record.Identity, out var actual) ||
                !record.Bytes.AsSpan().SequenceEqual(actual.Bytes))
            {
                problems.Add("Unmanaged existing policy record removed or modified.");
            }
        }

        if (proposed.Any(row => !required.ContainsKey(row.Identity) && !originalLookup.ContainsKey(row.Identity)))
        {
            problems.Add("Unmanaged policy record inserted.");
        }

        var ordered = original.Select(row => row.Identity).Concat(
            expected.Where(row => !originalLookup.ContainsKey(row.Identity)).Select(row => row.Identity));
        if (!ordered.SequenceEqual(proposed.Select(row => row.Identity), StringComparer.OrdinalIgnoreCase))
        {
            problems.Add("Existing or newly selected policy record order changed.");
        }

        bool preserves = problems.Count == 0;
        problems.Add(NotAuthorized);
        return new(preserves, new ReadOnlyCollection<string>(problems));
    }

    /// <summary>
    /// Composes candidate bytes without changing Windows policy, preserving every unchanged
    /// record verbatim and replacing only selected values with admitted catalog records.
    /// </summary>
    /// <param name="baseline">Untrusted existing Registry.pol bytes; this array is not modified.</param>
    /// <param name="selected">Exact catalog entries to target for this scope.</param>
    /// <param name="scope">Computer or User policy scope.</param>
    /// <returns>In-memory candidate bytes, never authorization to apply them.</returns>
    public static byte[] ComposeCandidate(byte[] baseline, IReadOnlyList<CatalogEntry> selected, string scope)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(selected);
        var snapshot = (byte[])baseline.Clone();
        var selection = selected.ToArray();
        var existing = ReadRecords(snapshot);
        var target = ReadRecords(RegistryPolCandidateEncoder.Encode(selection, scope));
        var desired = target.ToDictionary(record => record.Identity, StringComparer.OrdinalIgnoreCase);
        var originalIds = existing.Select(record => record.Identity).ToHashSet(StringComparer.OrdinalIgnoreCase);
        using var content = new MemoryStream();
        content.Write(snapshot.AsSpan(0, 8));
        foreach (var record in existing)
        {
            content.Write(desired.TryGetValue(record.Identity, out var replacement) ? replacement.Bytes : record.Bytes);
        }

        foreach (var record in target.Where(record => !originalIds.Contains(record.Identity)))
        {
            content.Write(record.Bytes);
        }

        if (content.Length > 16 * 1024 * 1024)
        {
            throw new InvalidDataException("Oversized composed registry policy.");
        }

        var candidate = content.ToArray();
        if (!Inspect(snapshot, candidate, selection, scope).StructurallyPreserves)
        {
            throw new InvalidDataException("Composed policy failed independent preservation inspection.");
        }

        // Candidate bytes are untrusted and must never be installed without separate
        // protected baseline, IPC identity, transactional recovery and VM admission.
        return candidate;
    }

    private static List<PolicyRecord> ReadRecords(byte[] source)
    {
        // Reuse the separately implemented strict parser for its full-header,
        // record-encoding and length validation before any offset inspection.
        _ = RegistryPolicy.Parse(source);
        var records = new List<PolicyRecord>();
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int offset = 8;
        while (offset < source.Length)
        {
            if (records.Count >= MaximumRecords)
            {
                throw new InvalidDataException("Registry policy contains too many records.");
            }

            int begin = offset;
            RequireToken(source, ref offset, '[');
            string key = ReadField(source, ref offset);
            RequireToken(source, ref offset, ';');
            string name = ReadField(source, ref offset);
            RequireToken(source, ref offset, ';');
            _ = ReadUnsigned(source, ref offset);
            RequireToken(source, ref offset, ';');
            uint size = ReadUnsigned(source, ref offset);
            RequireToken(source, ref offset, ';');
            if (size > source.Length - offset - 2)
            {
                throw new InvalidDataException("Invalid registry policy record bounds.");
            }

            offset += checked((int)size);
            RequireToken(source, ref offset, ']');
            if (name.Length == 0 || name.StartsWith("**", StringComparison.Ordinal))
            {
                throw new InvalidDataException("Unsupported policy directive or empty value name.");
            }

            var identity = key + "\0" + name;
            if (!identities.Add(identity))
            {
                throw new InvalidDataException("Duplicate registry policy record identity.");
            }

            records.Add(new(identity, source[begin..offset]));
        }

        return records;
    }

    private static string ReadField(byte[] data, ref int position)
    {
        int start = position;
        while (true)
        {
            if (position > data.Length - 2)
            {
                throw new InvalidDataException("Truncated policy identity.");
            }

            if (data[position] == 0 && data[position + 1] == 0)
            {
                break;
            }

            position += 2;
            if (position - start > 65_536)
            {
                throw new InvalidDataException("Oversized policy identity.");
            }
        }

        var value = Utf16.GetString(data, start, position - start);
        position += 2;
        return value;
    }

    private static uint ReadUnsigned(byte[] data, ref int position)
    {
        if (position > data.Length - 4)
        {
            throw new InvalidDataException("Truncated policy number.");
        }

        uint value = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(position, 4));
        position += 4;
        return value;
    }

    private static void RequireToken(byte[] data, ref int position, char token)
    {
        if (position > data.Length - 2 || BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(position, 2)) != token)
        {
            throw new InvalidDataException("Invalid policy record separator.");
        }

        position += 2;
    }

    private sealed record PolicyRecord(string Identity, byte[] Bytes);
}
