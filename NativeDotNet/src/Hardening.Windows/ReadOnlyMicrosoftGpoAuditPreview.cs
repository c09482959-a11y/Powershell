// <copyright file="ReadOnlyMicrosoftGpoAuditPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using Microsoft.VisualBasic.FileIO;

/// <summary>Reads the seven-column Microsoft security-baseline audit.csv, not live auditpol output.</summary>
public static class ReadOnlyMicrosoftGpoAuditPreview
{
    private const int MaxCsvCharacters = 250000;
    private const int MaxAuditRows = 1024;
    private static readonly string[] Header = [
        "Machine Name", "Policy Target", "Subcategory", "Subcategory GUID",
        "Inclusion Setting", "Exclusion Setting", "Setting Value",
    ];

    /// <summary>Parses a Microsoft GPO export as source candidates without touching the local audit policy.</summary>
    /// <param name="csv">The source CSV text extracted from a reviewed package, without source admission.</param>
    /// <returns>Every source rule and its unapproved comparison disposition.</returns>
    public static MicrosoftGpoAuditPreview Parse(string csv)
    {
        ArgumentNullException.ThrowIfNull(csv);
        if (csv.Length == 0 || csv.Length > MaxCsvCharacters)
        {
            throw new InvalidDataException("Microsoft baseline audit CSV is empty or oversized.");
        }

        using var parser = new TextFieldParser(new StringReader(csv));
        parser.SetDelimiters(",");
        parser.HasFieldsEnclosedInQuotes = true;
        parser.TrimWhiteSpace = false;
        var catalog = Catalog.LoadEmbedded()
            .Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal))
            .ToDictionary(r => Guid.Parse(r.Key), r => r);
        var rows = new List<MicrosoftGpoAuditCandidate>();
        var seen = new HashSet<Guid>();
        var duplicates = new HashSet<Guid>();

        try
        {
            if (!(parser.ReadFields() ?? []).SequenceEqual(Header, StringComparer.Ordinal))
            {
                throw new InvalidDataException("Microsoft baseline audit CSV has an unapproved source schema.");
            }

            ReadAuditRows(parser, catalog, rows, seen, duplicates);
        }
        catch (MalformedLineException error)
        {
            throw new InvalidDataException("Malformed Microsoft baseline audit CSV quotation.", error);
        }

        if (rows.Count == 0)
        {
            throw new InvalidDataException("Microsoft baseline audit CSV contains no source rules.");
        }

        if (duplicates.Count != 0)
        {
            for (int i = 0; i < rows.Count; i++)
            {
                if (duplicates.Contains(rows[i].SubcategoryId))
                {
                    rows[i] = rows[i] with { Disposition = "DuplicateSourceIdentity" };
                }
            }
        }

        return new(new ReadOnlyCollection<MicrosoftGpoAuditCandidate>(rows));
    }

    /// <summary>Parses bounded copied Microsoft audit CSV rows under the existing malformed-field catch.</summary>
    private static void ReadAuditRows(
        TextFieldParser parser,
        Dictionary<Guid, CatalogEntry> catalog,
        List<MicrosoftGpoAuditCandidate> rows,
        HashSet<Guid> seen,
        HashSet<Guid> duplicates)
    {
        while (!parser.EndOfData)
        {
            if (rows.Count >= MaxAuditRows)
            {
                throw new InvalidDataException("Microsoft baseline audit CSV exceeds bounded rule count.");
            }

            string[]? fields = parser.ReadFields();
            if (fields is not { Length: 7 } ||
                fields[0].Length != 0 ||
                !string.Equals(fields[1], "System", StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(fields[2]) ||
                fields[2].Length > 180 ||
                fields[2].Any(char.IsControl) ||
                fields[5].Length != 0 ||
                !Guid.TryParse(fields[3], out Guid id) || id == Guid.Empty)
            {
                throw new InvalidDataException("Unqualified source audit CSV identity or scope.");
            }

            string expected = fields[4] switch
            {
                "No Auditing" => "0",
                "Success" => "1",
                "Failure" => "2",
                "Success and Failure" => "3",
                _ => throw new InvalidDataException("Unsupported Microsoft audit setting."),
            };
            if (!string.Equals(fields[6], expected, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Microsoft baseline audit CSV numeric and textual settings disagree.");
            }

            if (!seen.Add(id))
            {
                _ = duplicates.Add(id);
            }

            bool found = catalog.TryGetValue(id, out CatalogEntry? known);
            string status = ClassifyAuditStatus(found, known, expected);
            rows.Add(new(id, fields[2], expected, found ? known!.Id : null, status));
        }
    }

    /// <summary>Classifies a copied Microsoft audit tuple without authorizing policy changes.</summary>
    private static string ClassifyAuditStatus(bool found, CatalogEntry? known, string expected)
    {
        if (!found)
        {
            return "Unmapped";
        }

        if (string.Equals(known!.Value, expected, StringComparison.Ordinal))
        {
            return "ExactTypedCandidate";
        }

        return "DesiredValueMismatch";
    }
}
