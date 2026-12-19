// <copyright file="DefaultResetMapping.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Collections.Frozen;

/// <summary>Fail-closed REV008 reset eligibility without guessing any machine-specific Windows default.</summary>
public static class DefaultResetMapping
{
    private static readonly IReadOnlyList<CatalogEntry> Original = Catalog.LoadEmbedded();
    private static readonly FrozenDictionary<string, CatalogEntry> OriginalById =
        Original.ToFrozenDictionary(row => row.Id, StringComparer.Ordinal);

    /// <summary>Inspects the immutable original control; no Windows default or reset operation is admitted yet.</summary>
    /// <param name="row">The candidate original policy record.</param>
    /// <returns>Pending or unadmitted evidence, never an executable reset authorization.</returns>
    public static DefaultResetDisposition Inspect(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (string.IsNullOrEmpty(row.Id) || !OriginalById.TryGetValue(row.Id, out var original) || !Equals(row, original))
        {
            return new(
                row,
                "Unadmitted control identity",
                "The supplied control is not an exact canonical catalog record.",
                VerifiedDefaultPolicyState: null,
                VerifiedDefaultEffectiveState: null,
                CanReset: false);
        }

        return new(
            row,
            "Default reset pending independent review",
            "No independently documented and Windows-verified policy-specific reset mapping has been admitted.",
            VerifiedDefaultPolicyState: null,
            VerifiedDefaultEffectiveState: null,
            CanReset: false);
    }

    /// <summary>Returns all original control identities with explicit pending reset dispositions.</summary>
    /// <param name="catalog">The entire original unmodified catalog.</param>
    /// <returns>Exactly one disposition for each original policy, with unchanged object identity.</returns>
    public static IReadOnlyList<DefaultResetDisposition> ForCatalog(IReadOnlyList<CatalogEntry> catalog)
    {
        var admitted = ValidateOriginal(catalog);
        return Array.AsReadOnly(admitted.Select(Inspect).ToArray());
    }

    /// <summary>Limits reset consideration to known managed policy identities; grants no reset authority.</summary>
    /// <param name="catalog">The exact original catalog.</param>
    /// <param name="managedIds">Explicitly known managed policy IDs, never an implicit catalog-wide scope.</param>
    /// <returns>Only the known managed records, each still unqualified for reset.</returns>
    public static IReadOnlyList<DefaultResetDisposition> ForManaged(
        IReadOnlyList<CatalogEntry> catalog,
        IReadOnlySet<string> managedIds)
    {
        var admitted = ValidateOriginal(catalog);
        ArgumentNullException.ThrowIfNull(managedIds);
        var managed = managedIds.ToHashSet(StringComparer.Ordinal);
        if (managed.Any(id => string.IsNullOrEmpty(id) || !OriginalById.ContainsKey(id)))
        {
            throw new InvalidDataException("Reset scope includes a noncanonical managed policy identity.");
        }

        return Array.AsReadOnly(admitted.Where(row => managed.Contains(row.Id)).Select(Inspect).ToArray());
    }

    /// <summary>Projects an explicitly chosen subset without ever extending the protected managed scope.</summary>
    /// <param name="catalog">The exact immutable original catalog.</param>
    /// <param name="managedIds">The canonical policy IDs established by protected managed state.</param>
    /// <param name="selectedIds">The IDs explicitly requested within that already-managed scope.</param>
    /// <returns>Only explicitly selected managed controls in canonical order; no reset authority is granted.</returns>
    public static IReadOnlyList<DefaultResetDisposition> ForManagedSelection(
        IReadOnlyList<CatalogEntry> catalog,
        IReadOnlySet<string> managedIds,
        IReadOnlySet<string> selectedIds)
    {
        // Validate the entire protected managed set, including IDs not selected, before reducing scope.
        var managed = ForManaged(catalog, managedIds);
        ArgumentNullException.ThrowIfNull(selectedIds);
        var selected = selectedIds.ToHashSet(StringComparer.Ordinal);
        var admitted = managed.Select(item => item.Control.Id).ToHashSet(StringComparer.Ordinal);
        if (selected.Any(id => string.IsNullOrEmpty(id) || !admitted.Contains(id)))
        {
            throw new InvalidDataException("Selected reset scope includes an unknown or unmanaged policy identity.");
        }

        return Array.AsReadOnly(managed.Where(item => selected.Contains(item.Control.Id)).ToArray());
    }

    private static CatalogEntry[] ValidateOriginal(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        CatalogEntry[] snapshot = catalog.ToArray();
        if (catalog.Count != Original.Count || !snapshot.SequenceEqual(Original))
        {
            throw new InvalidDataException("Reset mapping requires the exact immutable original catalog.");
        }

        return snapshot;
    }
}
