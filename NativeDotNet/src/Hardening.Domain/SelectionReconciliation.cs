// <copyright file="SelectionReconciliation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Contains selection classifications and blockers, without proving prior-value recovery.</summary>
/// <param name="Controls">The classified controls for the known managed population.</param>
/// <param name="Blockers">The observed and mandatory preflight blockers.</param>
public sealed record SelectionReconciliation(IReadOnlyList<PlannedControl> Controls, IReadOnlyList<string> Blockers)
{
    // Classification only; a known ID does not prove a recoverable typed prior value.

    /// <summary>Classifies selected and managed identifiers and reports blocking prerequisites.</summary>
    /// <param name="catalog">The reference catalog.</param>
    /// <param name="selected">The desired identifier set.</param>
    /// <param name="managed">The known managed identifiers, or null when unavailable.</param>
    /// <param name="pending">Whether pending recovery requires reconciliation.</param>
    /// <param name="build">The Windows build for threshold checks.</param>
    /// <returns>Classification and blockers only; no mutation is authorized.</returns>
    public static SelectionReconciliation Build(
        IReadOnlyList<CatalogEntry> catalog,
        IReadOnlySet<string> selected,
        IReadOnlySet<string>? managed,
        bool pending,
        int build)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(selected);
        var catalogSnapshot = BoundedSelectionInputs.Catalog(catalog, "Unknown or duplicate control identity.");
        var selectedSnapshot = BoundedSelectionInputs.Ids(selected, "Unknown or duplicate control identity.");
        var managedSnapshot = managed is null ? null : BoundedSelectionInputs.Ids(managed, "Unknown or duplicate control identity.");
        ValidateIdentities(catalogSnapshot, selectedSnapshot, managedSnapshot);

        var blockers = new List<string>();
        if (managedSnapshot is null)
        {
            blockers.Add("Managed policy IDs unavailable; Reset to Windows Defaults scope unknown.");
        }

        if (pending)
        {
            blockers.Add("Pending policy operation requires reconciliation before Apply Hardening or Reset to Windows Defaults.");
        }

        if (catalogSnapshot.Any(row => selectedSnapshot.Contains(row.Id) && !RuleQualificationRegistry.Inspect(row).CanSelect))
        {
            blockers.Add("REV005 individual policy qualification and compatibility approvals pending; unqualified selection cannot authorize mutation.");
        }

        if (selectedSnapshot.Contains("R219") && (selectedSnapshot.Contains("R105") || selectedSnapshot.Contains("R112") || selectedSnapshot.Contains("R131")))
        {
            blockers.Add("FIPS and BitLocker password/passphrase conflict.");
        }

        if (selectedSnapshot.Contains("R108"))
        {
            blockers.Add("Fixed data volume encryption and recovery prerequisites require verification.");
        }

        if (selectedSnapshot.Contains("C001"))
        {
            blockers.Add("PROHIBITED: disabling IPv6 cannot be selected or applied, including Custom.");
        }

        foreach (var row in catalogSnapshot.Where(r => !r.Applicable(build) && (selectedSnapshot.Contains(r.Id) || (managedSnapshot?.Contains(r.Id) ?? false))))
        {
            blockers.Add(row.Id + ": unsupported build.");
        }

        var planned = PlanManagedControls(catalogSnapshot, selectedSnapshot, managedSnapshot);
        blockers.Add("Verified Windows-default mapping, protected operation journal and trusted native broker qualification required. No mutation authorized.");
        return new(planned.AsReadOnly(), blockers.AsReadOnly());
    }

    /// <summary>Classifies the already validated managed and selected identities without granting execution rights.</summary>
    /// <param name="catalog">Stable validated catalog snapshot.</param>
    /// <param name="selected">Stable validated selected identity set.</param>
    /// <param name="managed">Stable validated managed identities, if available.</param>
    /// <returns>Only a list of read-only dispositions.</returns>
    private static List<PlannedControl> PlanManagedControls(CatalogEntry[] catalog, HashSet<string> selected, HashSet<string>? managed)
    {
        if (managed is null)
        {
            return [];
        }

        return catalog
            .Where(row => selected.Contains(row.Id) || managed.Contains(row.Id))
            .OrderBy(row => row.Kind switch { "Registry" => 0, "Security" => 1, "Audit" => 2, "Local" => 3, _ => 4 })
            .Select(row => new PlannedControl(
                row.Id,
                (selected.Contains(row.Id), managed.Contains(row.Id)) switch
                {
                    (true, true) => PlannedDisposition.PreviouslyManagedSelected,
                    (true, false) => PlannedDisposition.NewlySelected,
                    _ => PlannedDisposition.RestorePreviouslyManaged,
                }))
            .ToList();
    }

    /// <summary>Rejects missing, duplicated, or unrecognized identities before a safety plan is classified.</summary>
    /// <param name="catalog">The complete reference catalog.</param>
    /// <param name="selected">The desired catalog identities.</param>
    /// <param name="managed">The recorded managed identities, if independently known.</param>
    private static void ValidateIdentities(CatalogEntry?[] catalog, IReadOnlySet<string> selected, IReadOnlySet<string>? managed)
    {
        if (catalog.Any(row => row is null || string.IsNullOrWhiteSpace(row.Id)))
        {
            throw new InvalidDataException("Missing catalog control identity.");
        }

        var ids = catalog.Select(r => r?.Id).ToHashSet(StringComparer.Ordinal);
        if (ids.Count != catalog.Length || selected.Any(id => !ids.Contains(id)) ||
            (managed?.Any(id => !ids.Contains(id)) == true))
        {
            throw new InvalidDataException("Unknown or duplicate control identity.");
        }
    }
}