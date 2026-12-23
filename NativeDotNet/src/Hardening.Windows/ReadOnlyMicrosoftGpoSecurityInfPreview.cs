// <copyright file="ReadOnlyMicrosoftGpoSecurityInfPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using Microsoft.VisualBasic.FileIO;

/// <summary>Reads actual Microsoft GptTmpl.inf bytes, preserving service tuples as explicitly unsupported.</summary>
public static class ReadOnlyMicrosoftGpoSecurityInfPreview
{
    private const int MaxSourceBytes = 2_000_000;
    private const int MaxRecords = 8192;
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <summary>Parses an inventoried INF without accessing the live registry, security database or service manager.</summary>
    /// <param name="source">Untrusted official-source-like UTF-16-LE BOM bytes, never executable.</param>
    /// <returns>Unapproved catalog candidates, unknown assignments, and opaque service tuples.</returns>
    public static MicrosoftGpoSecurityInfPreview Parse(ReadOnlyMemory<byte> source)
    {
        if (source.Length < 4 || source.Length > MaxSourceBytes || (source.Length & 1) != 0 ||
            source.Span[0] != 255 || source.Span[1] != 254)
        {
            throw new InvalidDataException("Microsoft GPO INF requires bounded UTF-16-LE BOM input.");
        }

        string text = Utf16.GetString(source.Span[2..]);
        var catalog = Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Security", StringComparison.Ordinal))
            .GroupBy(row => Identity(row.Key, row.Name), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(row => row.Key, row => row.ToArray(), StringComparer.OrdinalIgnoreCase);
        var records = new List<MicrosoftGpoSecurityInfCandidate>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var duplicate = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ReadRecords(text, catalog, records, seen, duplicate);
        if (records.Count == 0)
        {
            throw new InvalidDataException("Security INF source contains no records.");
        }

        if (duplicate.Count != 0)
        {
            for (int index = 0; index < records.Count; index++)
            {
                MicrosoftGpoSecurityInfCandidate candidate = records[index];
                if (duplicate.Contains(Identity(candidate.Section, candidate.Name)))
                {
                    records[index] = candidate with { Disposition = "DuplicateSourceIdentity" };
                }
            }
        }

        return new(new ReadOnlyCollection<MicrosoftGpoSecurityInfCandidate>(records));
    }

    /// <summary>Reads bounded, copied security-INF records with the existing section and duplicate checks.</summary>
    private static void ReadRecords(
        string text,
        Dictionary<string, CatalogEntry[]> catalog,
        List<MicrosoftGpoSecurityInfCandidate> records,
        HashSet<string> seen,
        HashSet<string> duplicate)
    {
        string? section = null;
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } sourceLine)
        {
            string row = sourceLine.Trim();
            if (row.Length == 0 || row.StartsWith(';'))
            {
                continue;
            }

            if (row.Length > 65536 || row.Any(ch => char.IsControl(ch) && ch != '\t'))
            {
                throw new InvalidDataException("Security INF contains unqualified control characters or an oversized row.");
            }

            if (row.StartsWith('[') && row.EndsWith(']'))
            {
                section = row[1..^1].Trim();
                if (section.Length == 0 || section.Length > 150)
                {
                    throw new InvalidDataException("Invalid security INF section identity.");
                }

                continue;
            }

            if (section is null || records.Count >= MaxRecords)
            {
                throw new InvalidDataException("Missing security INF section or unbounded record count.");
            }

            MicrosoftGpoSecurityInfCandidate parsed = ParseRecord(row, section, catalog);
            string unique = Identity(parsed.Section, parsed.Name);
            if (!seen.Add(unique))
            {
                _ = duplicate.Add(unique);
            }

            records.Add(parsed);
        }
    }

    /// <summary>Classifies one read-only INF assignment or opaque service tuple.</summary>
    private static MicrosoftGpoSecurityInfCandidate ParseRecord(
        string row,
        string section,
        Dictionary<string, CatalogEntry[]> catalog)
    {
        MicrosoftGpoSecurityInfCandidate parsed;
        int equals = row.IndexOf('=', StringComparison.Ordinal);
        if (equals > 0)
        {
            string key = row[..equals].Trim();
            string value = row[(equals + 1)..].Trim();
            if (key.Length == 0 || key.Length > 1024)
            {
                throw new InvalidDataException("Invalid security INF assignment identity.");
            }

            string identity = Identity(section, key);
            CatalogEntry[] matches = catalog.TryGetValue(identity, out CatalogEntry[]? found) ? found : [];
            string status = ClassifyInfAssignmentStatus(matches, value);
            parsed = new(section, key, value, "Assignment", matches.Length == 1 ? matches[0].Id : null, status);
        }
        else if (section.Equals("Service General Setting", StringComparison.OrdinalIgnoreCase))
        {
            using var parser = new TextFieldParser(new StringReader(row));
            parser.SetDelimiters(",");
            parser.HasFieldsEnclosedInQuotes = true;
            parser.TrimWhiteSpace = false;
            string[]? fields;
            try
            {
                fields = parser.ReadFields();
            }
            catch (MalformedLineException ex)
            {
                throw new InvalidDataException("Unqualified Microsoft service-setting tuple.", ex);
            }

            if (fields is not { Length: 3 } || fields[0].Length == 0 ||
                fields[0].Length > 180 || fields[0].Any(char.IsControl) ||
                fields[2].Length > 8192 ||
                !int.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out int start) ||
                start is < 0 or > 4)
            {
                throw new InvalidDataException("Invalid Microsoft security INF service tuple.");
            }

            parsed = new(section, fields[0], row, "ServiceTuple", null, "UnsupportedServiceTuple");
        }
        else
        {
            throw new InvalidDataException("Unqualified non-assignment security INF source record.");
        }

        return parsed;
    }

    private static string Identity(string section, string name) => section + "\0" + name;

    /// <summary>Preserves ambiguity-first copied security-INF assignment classification.</summary>
    private static string ClassifyInfAssignmentStatus(CatalogEntry[] matches, string value)
    {
        if (matches.Length > 1)
        {
            return "AmbiguousCatalog";
        }

        if (matches.Length == 0)
        {
            return "Unmapped";
        }

        if (string.Equals(matches[0].Value, value, StringComparison.Ordinal))
        {
            return "ExactValueCandidate";
        }

        return "DesiredValueMismatch";
    }
}
