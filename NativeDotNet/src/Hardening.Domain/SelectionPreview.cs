// <copyright file="SelectionPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

// Preview only. This cannot authorize a transaction or infer the managed baseline.

/// <summary>Contains read-only preview classifications and warnings without authorizing a transaction.</summary>
/// <param name="Items">The selected control preview rows.</param>
/// <param name="Warnings">The detected selection warnings.</param>
/// <param name="Blockers">Mandatory read-only preflight blockers, not authorization.</param>
public sealed record SelectionPreview(IReadOnlyList<PreviewItem> Items, IReadOnlyList<string> Warnings, IReadOnlyList<string> Blockers)
{
    /// <summary>Creates preview rows for selected catalog identifiers and available observations.</summary>
    /// <param name="catalog">The reference catalog.</param>
    /// <param name="selected">The selected control identifiers.</param>
    /// <param name="build">The Windows build for applicability checks.</param>
    /// <param name="observed">The policy and live observations with their known-value flags.</param>
    /// <returns>A read-only preview and warnings.</returns>
    public static SelectionPreview Build(
        IReadOnlyList<CatalogEntry> catalog,
        IReadOnlySet<string> selected,
        int build,
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(selected);
        ArgumentNullException.ThrowIfNull(observed);
        var catalogSnapshot = catalog.ToArray();
        var selectedSnapshot = selected.ToHashSet(StringComparer.Ordinal);
        var observedSnapshot = observed.ToDictionary(row => row.Key, row => row.Value, StringComparer.Ordinal);
        if (catalogSnapshot.Any(IsInvalidCatalogRow))
        {
            throw new InvalidDataException("Missing catalog control identity.");
        }

        var ids = catalogSnapshot.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        if (ids.Count != catalogSnapshot.Length || selectedSnapshot.Any(id => !ids.Contains(id)) || observedSnapshot.Keys.Any(id => !ids.Contains(id)))
        {
            throw new InvalidDataException("Unknown or duplicate preview control identity.");
        }

        var items = catalogSnapshot.Where(r => selectedSnapshot.Contains(r.Id)).Select(r =>
        {
            var current = "Not scanned";
            var policyKnown = false;
            var live = string.Empty;
            var liveKnown = false;
            if (observedSnapshot.TryGetValue(r.Id, out var observation))
            {
                (current, policyKnown, live, liveKnown) = observation;
            }

            return new PreviewItem(
                r.Id,
                r.Label,
                r.EffectiveDesired,
                current,
                PolicyComparison.Status(r, r.Applicable(build), selected: true, policyKnown, current, liveKnown, live));
        }).ToArray();
        var reconciliation = SelectionReconciliation.Build(catalogSnapshot, selectedSnapshot, managed: null, pending: false, build);
        return new(Array.AsReadOnly(items), Selection.Warnings(catalogSnapshot, selectedSnapshot), reconciliation.Blockers);
    }

    /// <summary>Detects absent or invalid catalog identities before producing a preview.</summary>
    /// <param name="row">The potentially missing catalog record.</param>
    /// <returns>Whether the record is absent or has no usable identity.</returns>
    private static bool IsInvalidCatalogRow(CatalogEntry? row) => row is null || string.IsNullOrWhiteSpace(row.Id);
}