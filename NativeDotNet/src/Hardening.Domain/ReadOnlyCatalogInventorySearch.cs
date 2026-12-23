// <copyright file="ReadOnlyCatalogInventorySearch.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Bounded, source-only search over real original controls. No host queries or writes.</summary>
public static class ReadOnlyCatalogInventorySearch
{
    /// <summary>Finds literal ID/label matches; unobserved controls remain Unknown.</summary>
    /// <param name="catalog">The original source-bound security catalog.</param>
    /// <param name="query">Optional bounded literal filter text.</param>
    /// <returns>Read-only rows that preserve Unknown status until independent observation.</returns>
    public static IReadOnlyList<ReadOnlyAssessmentReportRow> Filter(
        IReadOnlyList<CatalogEntry> catalog, string? query)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        if (query?.Length > 80)
        {
            throw new InvalidDataException("Excessive report search length.");
        }

        string term = query?.Trim() ?? string.Empty;
        var matches = ReadOnlyAssessmentReportFormatter.Uninspected(catalog)
            .Where(row => term.Length == 0 ||
                row.Id.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                row.Label.Contains(term, StringComparison.OrdinalIgnoreCase))
            .OrderBy(row => row.Id, StringComparer.Ordinal)
            .ToArray();
        return Array.AsReadOnly(matches);
    }
}
