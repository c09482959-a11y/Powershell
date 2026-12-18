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
        IReadOnlyList<CatalogEntry?> catalog,
        IReadOnlySet<string> selected,
        int build,
        IReadOnlyDictionary<string, (string Current, bool Known, string Live, bool LiveKnown)> observed)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(selected);
        ArgumentNullException.ThrowIfNull(observed);
        var rows = catalog.Select(row => row ?? throw new InvalidDataException("Missing catalog control identity.")).ToArray();
        if (rows.Any(row => string.IsNullOrWhiteSpace(row.Id)))
        {
            throw new InvalidDataException("Missing catalog control identity.");
        }

        var ids = rows.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        if (ids.Count != rows.Length || selected.Any(id => !ids.Contains(id)) || observed.Keys.Any(id => !ids.Contains(id)))
        {
            throw new InvalidDataException("Unknown or duplicate preview control identity.");
        }

        var items = rows.Where(r => selected.Contains(r.Id)).Select(r =>
        {
            var has = observed.TryGetValue(r.Id, out var o);
            return new PreviewItem(
                r.Id,
                r.Label,
                r.EffectiveDesired,
                has ? o.Current : "Not scanned",
                PolicyComparison.Status(r, r.Applicable(build), selected: true, has && o.Known, has ? o.Current : string.Empty, has && o.LiveKnown, has ? o.Live : string.Empty));
        }).ToArray();
        var reconciliation = SelectionReconciliation.Build(rows, selected, managed: null, pending: false, build);
        return new(Array.AsReadOnly(items), Selection.Warnings(rows, selected), reconciliation.Blockers);
    }
}