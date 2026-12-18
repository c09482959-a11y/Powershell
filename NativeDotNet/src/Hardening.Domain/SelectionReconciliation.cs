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
        ValidateIdentities(catalog, selected, managed);

        var blockers = new List<string>();
        if (managed is null)
        {
            blockers.Add("Managed policy IDs unavailable; Reset to Windows Defaults scope unknown.");
        }

        if (pending)
        {
            blockers.Add("Pending policy operation requires reconciliation before Apply Hardening or Reset to Windows Defaults.");
        }

        if (catalog.Any(row => selected.Contains(row.Id) && !RuleQualificationRegistry.Inspect(row).CanSelect))
        {
            blockers.Add("REV005 individual policy qualification and compatibility approvals pending; unqualified selection cannot authorize mutation.");
        }

        if (selected.Contains("R219") && (selected.Contains("R105") || selected.Contains("R112") || selected.Contains("R131")))
        {
            blockers.Add("FIPS and BitLocker password/passphrase conflict.");
        }

        if (selected.Contains("R108"))
        {
            blockers.Add("Fixed data volume encryption and recovery prerequisites require verification.");
        }

        if (selected.Contains("C001"))
        {
            blockers.Add("IPv6 custom-only separate confirmation and isolated recovery required.");
        }

        foreach (var row in catalog.Where(r => !r.Applicable(build) && (selected.Contains(r.Id) || (managed?.Contains(r.Id) ?? false))))
        {
            blockers.Add(row.Id + ": unsupported build.");
        }

        var planned = new List<PlannedControl>();
        if (managed is not null)
        {
            planned.AddRange(catalog
                .Where(row => selected.Contains(row.Id) || managed.Contains(row.Id))
                .OrderBy(row => row.Kind switch { "Registry" => 0, "Security" => 1, "Audit" => 2, "Local" => 3, _ => 4 })
                .Select(row => new PlannedControl(
                    row.Id,
                    (selected.Contains(row.Id), managed.Contains(row.Id)) switch
                    {
                        (true, true) => PlannedDisposition.PreviouslyManagedSelected,
                        (true, false) => PlannedDisposition.NewlySelected,
                        _ => PlannedDisposition.RestorePreviouslyManaged,
                    })));
        }

        blockers.Add("Verified Windows-default mapping, protected operation journal and trusted native broker qualification required. No mutation authorized.");
        return new(planned.AsReadOnly(), blockers.AsReadOnly());
    }

    /// <summary>Rejects missing, duplicated, or unrecognized identities before a safety plan is classified.</summary>
    /// <param name="catalog">The complete reference catalog.</param>
    /// <param name="selected">The desired catalog identities.</param>
    /// <param name="managed">The recorded managed identities, if independently known.</param>
    private static void ValidateIdentities(IReadOnlyList<CatalogEntry?> catalog, IReadOnlySet<string> selected, IReadOnlySet<string>? managed)
    {
        if (catalog.Any(row => row is null || string.IsNullOrWhiteSpace(row.Id)))
        {
            throw new InvalidDataException("Missing catalog control identity.");
        }

        var ids = catalog.Select(row => (row ?? throw new InvalidDataException("Missing catalog control identity.")).Id).ToHashSet(StringComparer.Ordinal);
        if (ids.Count != catalog.Count || selected.Any(id => !ids.Contains(id)) ||
            (managed?.Any(id => !ids.Contains(id)) == true))
        {
            throw new InvalidDataException("Unknown or duplicate control identity.");
        }
    }
}