// <copyright file="ReadOnlyAssessmentReportFormatter.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;
using System.Net;
using System.Text;

/// <summary>Safe HTML and spreadsheet-neutralized CSV for observed or explicitly unknown catalog rows.</summary>
public static class ReadOnlyAssessmentReportFormatter
{
    private const int MaximumRows = 500;
    private static readonly HashSet<string> States = new(StringComparer.Ordinal)
    {
        "Unknown",
        "Pending qualification",
        "Excluded",
        "Not applicable",
        "Manual check",
        "Observed read-only",
    };

    /// <summary>Creates an uninspected inventory from a real catalog; never fabricates assessment results.</summary>
    /// <param name="catalog">Original admitted catalog entries.</param>
    /// <returns>Unknown observations, one per catalog control.</returns>
    public static IReadOnlyList<ReadOnlyAssessmentReportRow> Uninspected(
        IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        int declaredCount = catalog.Count;
        if (declaredCount < 0 || declaredCount > MaximumRows)
        {
            throw new InvalidDataException("Read-only report inventory exceeds the bounded control limit.");
        }

        // Snapshot once. An untrusted Count, indexer or iterator cannot authorize surplus rows.
        var rows = new List<ReadOnlyAssessmentReportRow>(declaredCount);
        try
        {
            foreach (CatalogEntry entry in catalog)
            {
                if (rows.Count >= declaredCount || entry is null)
                {
                    throw new InvalidDataException("Read-only report catalog enumeration exceeds the declared bounds.");
                }

                rows.Add(new ReadOnlyAssessmentReportRow(entry.Id, entry.Label, "Unknown", null));
            }
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new InvalidDataException("Untrusted read-only report catalog enumeration failed.", error);
        }

        if (rows.Count != declaredCount)
        {
            throw new InvalidDataException("Read-only report catalog enumeration ended before its declared count.");
        }

        return Array.AsReadOnly(rows.ToArray());
    }

    /// <summary>Formats bounded read-only evidence as HTML without scripts, active content or a compliance verdict.</summary>
    /// <param name="rows">Strictly typed, non-authorizing observation rows.</param>
    /// <param name="includeEvidenceReferences">Explicit opt-in for untrusted, potentially identifying reference strings.</param>
    /// <returns>A static HTML document; does not write files or attest to compliance.</returns>
    public static string Html(
        IReadOnlyList<ReadOnlyAssessmentReportRow> rows,
        bool includeEvidenceReferences = false)
    {
        var checkedRows = Validate(rows);
        var result = new StringBuilder((checkedRows.Length * 220) + 600);
        result.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        result.Append("<title>Read-only policy observation report</title></head><body>");
        result.Append("<h1>Read-only policy observation report</h1>");
        result.Append("<p>No effective compliance or enforcement is certified. Unknown values remain unknown.</p>");
        result.Append("<table><thead><tr><th>Control ID</th><th>Name</th><th>Observation</th><th>Evidence reference</th>");
        result.Append("</tr></thead><tbody>");
        foreach (ReadOnlyAssessmentReportRow row in checkedRows)
        {
            result.Append("<tr><td>").Append(WebUtility.HtmlEncode(row.Id)).Append("</td><td>");
            result.Append(WebUtility.HtmlEncode(row.Label)).Append("</td><td>");
            result.Append(WebUtility.HtmlEncode(row.ObservationState)).Append("</td><td>");
            result.Append(WebUtility.HtmlEncode(includeEvidenceReferences ? row.EvidenceReference ?? "Not supplied" : "Withheld"));
            result.Append("</td></tr>");
        }

        result.Append("</tbody></table></body></html>");
        return result.ToString();
    }

    /// <summary>Formats spreadsheet-neutralized CSV without file writes or any synthetic compliance score.</summary>
    /// <param name="rows">Strictly typed, non-authorizing observation rows.</param>
    /// <param name="includeEvidenceReferences">Explicit opt-in for reference text.</param>
    /// <returns>Quoted RFC4180-style UTF-8 compatible CSV.</returns>
    public static string Csv(
        IReadOnlyList<ReadOnlyAssessmentReportRow> rows,
        bool includeEvidenceReferences = false)
    {
        var checkedRows = Validate(rows);
        var result = new StringBuilder((checkedRows.Length * 110) + 260);
        result.Append("\"Report type\",\"Read-only observation; no compliance or enforcement certification\"\r\n");
        result.Append("\"Control ID\",\"Control name\",\"Observation state\",\"Evidence reference\"\r\n");
        foreach (ReadOnlyAssessmentReportRow row in checkedRows)
        {
            result.Append(Cell(row.Id)).Append(',');
            result.Append(Cell(row.Label)).Append(',');
            result.Append(Cell(row.ObservationState)).Append(',');
            result.Append(Cell(includeEvidenceReferences ? row.EvidenceReference ?? "Not supplied" : "Withheld"));
            result.Append("\r\n");
        }

        return result.ToString();
    }

    private static ReadOnlyAssessmentReportRow[] Validate(
        IReadOnlyList<ReadOnlyAssessmentReportRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        int declaredCount = rows.Count;
        if (declaredCount < 0 || declaredCount > MaximumRows)
        {
            throw new InvalidDataException("Too many read-only report observations.");
        }

        // Snapshot exactly once: validation and output must use the identical admitted rows.
        var snapshot = new List<ReadOnlyAssessmentReportRow>(declaredCount);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (ReadOnlyAssessmentReportRow row in rows)
            {
                if (snapshot.Count >= declaredCount || row is null ||
                    string.IsNullOrWhiteSpace(row.Id) || row.Id.Length > 80 ||
                    row.Id.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.' or ':')) ||
                    !ids.Add(row.Id) || string.IsNullOrWhiteSpace(row.Label) ||
                    row.Label.Length > 240 || row.EvidenceReference?.Length > 512 ||
                    !States.Contains(row.ObservationState))
                {
                    throw new InvalidDataException("Read-only report contains unqualified or unsafe data.");
                }

                snapshot.Add(row);
            }
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new InvalidDataException("Untrusted report observation enumeration failed.", error);
        }

        if (snapshot.Count != declaredCount)
        {
            throw new InvalidDataException("Read-only observation enumeration ended before its declared count.");
        }

        return snapshot.OrderBy(row => row.Id, StringComparer.Ordinal).ToArray();
    }

    private static string Cell(string text)
    {
        // Some spreadsheet importers ignore leading Unicode separators, controls and
        // formatting marks before interpreting a formula. Preserve the source text,
        // but place the text marker at the very start of an at-risk CSV cell.
        int firstSignificant = 0;
        while (firstSignificant < text.Length &&
               (char.IsWhiteSpace(text[firstSignificant]) ||
                char.IsControl(text[firstSignificant]) ||
                char.GetUnicodeCategory(text[firstSignificant]) == UnicodeCategory.Format))
        {
            firstSignificant++;
        }

        bool formula = firstSignificant < text.Length &&
            text[firstSignificant] is '=' or '+' or '-' or '@';
        string safe = formula ? "'" + text : text;
        return "\"" + safe.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
