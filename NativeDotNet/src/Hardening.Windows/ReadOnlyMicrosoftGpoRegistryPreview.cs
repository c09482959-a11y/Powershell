// <copyright file="ReadOnlyMicrosoftGpoRegistryPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;

/// <summary>Parses actual Microsoft Registry.pol source bytes, without reading or changing live Windows.</summary>
public static class ReadOnlyMicrosoftGpoRegistryPreview
{
    private const int MaxInputBytes = 16 * 1024 * 1024;
    private const int MaxRecords = 8192;
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <summary>Reads typed GPO policy candidates, preserving unqualified rules and provenance.</summary>
    /// <param name="source">Untrusted Registry.pol bytes extracted from an independently inventoried GPO.</param>
    /// <param name="scope">Source GPO path scope; either Computer or User.</param>
    /// <returns>Source-order evidence, never permission to enable or reset policy.</returns>
    public static MicrosoftGpoRegistryPreview Parse(ReadOnlyMemory<byte> source, string scope)
    {
        if (scope is not ("Computer" or "User"))
        {
            throw new InvalidDataException("Microsoft GPO scope must be Computer or User.");
        }

        if (source.Length < 8 || source.Length > MaxInputBytes)
        {
            throw new InvalidDataException("Microsoft Registry.pol exceeds trusted parser bounds.");
        }

        byte[] snapshot = source.ToArray();
        RegistryPolicy structural = RegistryPolicy.Parse(snapshot);
        var records = new List<MicrosoftGpoRegistryCandidate>(Math.Min(structural.RecordCount, MaxRecords));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var duplicates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var catalog = Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) && string.Equals(row.Scope, scope, StringComparison.Ordinal))
            .GroupBy(row => Identity(row.Key, row.Name), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(group => group.Key, group => group.ToArray(), StringComparer.OrdinalIgnoreCase);

        ParseRegistryRows(snapshot, scope, catalog, records, seen, duplicates);

        if (records.Count != structural.RecordCount)
        {
            throw new InvalidDataException("Microsoft GPO native structural count disagrees.");
        }

        if (duplicates.Count != 0)
        {
            for (int index = 0; index < records.Count; index++)
            {
                MicrosoftGpoRegistryCandidate item = records[index];
                if (duplicates.Contains(Identity(item.RegistryKey, item.ValueName)))
                {
                    records[index] = item with { Disposition = "DuplicateSourceIdentity" };
                }
            }
        }

        return new(new ReadOnlyCollection<MicrosoftGpoRegistryCandidate>(records));
    }

    /// <summary>Parses only bounded previously scanned Registry.pol rows into non-authorizing evidence.</summary>
    private static void ParseRegistryRows(
        byte[] snapshot,
        string scope,
        Dictionary<string, CatalogEntry[]> catalog,
        List<MicrosoftGpoRegistryCandidate> records,
        HashSet<string> seen,
        HashSet<string> duplicates)
    {
        ReadOnlySpan<byte> bytes = snapshot;
        int offset = 8;
        while (offset < bytes.Length)
        {
            if (records.Count >= MaxRecords)
            {
                throw new InvalidDataException("Microsoft GPO contains too many source records.");
            }

            RequireToken(bytes, ref offset, '[');
            string key = ReadField(bytes, ref offset);
            RequireToken(bytes, ref offset, ';');
            string name = ReadField(bytes, ref offset);
            RequireToken(bytes, ref offset, ';');
            uint type = ReadDword(bytes, ref offset);
            RequireToken(bytes, ref offset, ';');
            uint length = ReadDword(bytes, ref offset);
            RequireToken(bytes, ref offset, ';');
            if (length > bytes.Length - offset - 2)
            {
                throw new InvalidDataException("Microsoft GPO registry data exceeds source bounds.");
            }

            ReadOnlySpan<byte> data = bytes.Slice(offset, checked((int)length));
            offset += checked((int)length);
            RequireToken(bytes, ref offset, ']');
            string identity = Identity(key, name);
            if (!seen.Add(identity))
            {
                _ = duplicates.Add(identity);
            }

            var candidates = catalog.TryGetValue(identity, out CatalogEntry[]? matches)
                ? matches
                : [];
            string? display = TypedValue(type, data);
            string status = ClassifyRegistryStatus(name, candidates, display);
            records.Add(new(key, name, scope, type, display ?? "Unsupported or malformed source value", candidates.Length == 1 ? candidates[0].Id : null, status));
        }
    }

    private static string? TypedValue(uint type, ReadOnlySpan<byte> raw)
    {
        if (type == 4 && raw.Length == 4)
        {
            return "DWORD:" + BinaryPrimitives.ReadUInt32LittleEndian(raw).ToString(CultureInfo.InvariantCulture);
        }

        if (type == 1 && raw.Length >= 2 && raw.Length <= 8192 && raw.Length % 2 == 0 &&
            raw[^1] == 0 && raw[^2] == 0)
        {
            string value = Utf16.GetString(raw[..^2]);
            return value.Contains('\0', StringComparison.Ordinal) ? null : "SZ:" + value;
        }

        return null;
    }

    private static string Identity(string key, string value) => key + "\0" + value;

    private static string ReadField(ReadOnlySpan<byte> data, ref int pos)
    {
        int begin = pos;
        while (true)
        {
            if (pos > data.Length - 2 || pos - begin > 65536)
            {
                throw new InvalidDataException("Truncated Microsoft GPO registry identity.");
            }

            if (data[pos] == 0 && data[pos + 1] == 0)
            {
                string value = Utf16.GetString(data[begin..pos]);
                pos += 2;
                return value;
            }

            pos += 2;
        }
    }

    private static uint ReadDword(ReadOnlySpan<byte> data, ref int pos)
    {
        if (pos > data.Length - 4)
        {
            throw new InvalidDataException("Truncated GPO registry integer.");
        }

        uint number = BinaryPrimitives.ReadUInt32LittleEndian(data[pos..]);
        pos += 4;
        return number;
    }

    private static void RequireToken(ReadOnlySpan<byte> data, ref int pos, char expected)
    {
        if (pos > data.Length - 2 || BinaryPrimitives.ReadUInt16LittleEndian(data[pos..]) != expected)
        {
            throw new InvalidDataException("Unexpected Microsoft GPO registry separator.");
        }

        pos += 2;
    }

    /// <summary>Retains the original first-match order for untrusted registry-source candidates.</summary>
    private static string ClassifyRegistryStatus(
        string name,
        CatalogEntry[] candidates,
        string? display)
    {
        if (name.StartsWith("**", StringComparison.Ordinal) || name.Length == 0)
        {
            return "UnsupportedDirective";
        }

        if (candidates.Length > 1)
        {
            return "AmbiguousCatalog";
        }

        if (candidates.Length == 0)
        {
            return "Unmapped";
        }

        if (display is null)
        {
            return "UnsupportedTypedValue";
        }

        if (string.Equals(display, candidates[0].Value, StringComparison.Ordinal))
        {
            return "ExactTypedCandidate";
        }

        return "DesiredValueMismatch";
    }
}
