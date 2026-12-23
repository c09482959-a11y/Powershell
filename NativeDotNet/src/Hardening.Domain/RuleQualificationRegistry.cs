// <copyright file="RuleQualificationRegistry.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Collections.Frozen;

/// <summary>Provides an intentionally fail-closed REV005 qualification projection of the original catalog.</summary>
public static class RuleQualificationRegistry
{
    private static readonly IReadOnlyList<CatalogEntry> Original = Catalog.LoadEmbedded();
    private static readonly FrozenDictionary<string, CatalogEntry> OriginalById =
        Original.ToFrozenDictionary(row => row.Id, StringComparer.Ordinal);

    /// <summary>Examines one row against its exact original identity without granting selection authority.</summary>
    /// <param name="row">The catalog record to inspect.</param>
    /// <returns>The pending or unadmitted classification.</returns>
    public static RuleQualificationResult Inspect(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (string.IsNullOrEmpty(row.Id) || !OriginalById.TryGetValue(row.Id, out var admitted) || !Equals(row, admitted))
        {
            return new("Unadmitted original catalog identity", "The record does not match the canonical original catalog.", CanSelect: false);
        }

        // Retain the original control for traceability, but never permit disabling IPv6.
        if (string.Equals(row.Id, "C001", StringComparison.Ordinal))
        {
            return new(
                "Prohibited: IPv6 must remain enabled",
                "This retained historical control cannot be selected or applied, including Custom.",
                CanSelect: false);
        }

        return new(
            "Pending individual qualification",
            "Rule-specific primary-source review, independent approval, compatibility and isolated recovery evidence are pending.",
            CanSelect: false);
    }

    /// <summary>Filters historical preset members through independently qualified admission, currently allowing none.</summary>
    /// <param name="catalog">The exact original catalog.</param>
    /// <param name="preset">The requested cumulative tier.</param>
    /// <param name="build">The target Windows build.</param>
    /// <returns>Only independently qualified and applicable identities.</returns>
    public static IReadOnlySet<string> ForPreset(IReadOnlyList<CatalogEntry> catalog, Preset preset, int build)
    {
        var snapshot = SnapshotOriginal(catalog);
        var historical = Selection.ForPreset(snapshot, preset, build);
        return snapshot.Where(row => historical.Contains(row.Id) && Inspect(row).CanSelect)
            .Select(row => row.Id).ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>Returns a read-only canonical cross-index of unqualified entries without duplicating policy records.</summary>
    /// <param name="catalog">The complete original catalog in canonical order.</param>
    /// <returns>The same original catalog entry objects in their original order.</returns>
    public static IReadOnlyList<CatalogEntry> Nonqualified(IReadOnlyList<CatalogEntry> catalog)
    {
        var snapshot = SnapshotOriginal(catalog);
        return Array.AsReadOnly(snapshot.Where(row => !Inspect(row).CanSelect).ToArray());
    }

    private static CatalogEntry[] SnapshotOriginal(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        if (catalog.Count != Original.Count)
        {
            throw new InvalidDataException("REV005 qualification projection requires the exact original catalog.");
        }

        var snapshot = new CatalogEntry[Original.Count];
        int index = 0;
        foreach (CatalogEntry row in catalog)
        {
            if (index >= snapshot.Length || !Equals(row, Original[index]))
            {
                throw new InvalidDataException("REV005 qualification projection requires the exact original catalog.");
            }

            snapshot[index++] = row;
        }

        if (index != snapshot.Length || catalog.Count != snapshot.Length)
        {
            throw new InvalidDataException("REV005 qualification projection requires the exact original catalog.");
        }

        return snapshot;
    }
}
