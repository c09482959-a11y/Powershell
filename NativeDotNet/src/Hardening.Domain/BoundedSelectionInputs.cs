// <copyright file="BoundedSelectionInputs.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using SourceCatalog = Catalog;

/// <summary>Snapshots bounded, externally supplied selection-preview inputs before any classification.</summary>
internal static class BoundedSelectionInputs
{
    private static readonly int MaximumControlCount = SourceCatalog.LoadEmbedded().Count;

    /// <summary>Captures a bounded catalog without trusting mutable Count or enumerator behavior.</summary>
    /// <param name="records">Externally supplied catalog rows.</param>
    /// <param name="diagnostic">The fail-closed scope admission message.</param>
    /// <returns>A bounded snapshot of the caller's records.</returns>
    internal static CatalogEntry[] Catalog(IReadOnlyList<CatalogEntry> records, string diagnostic)
    {
        int declared = records.Count;
        if (declared < 0 || declared > MaximumControlCount)
        {
            throw new InvalidDataException(diagnostic);
        }

        var rows = new List<CatalogEntry>(declared);
        foreach (CatalogEntry row in records)
        {
            if (rows.Count >= MaximumControlCount)
            {
                throw new InvalidDataException(diagnostic);
            }

            rows.Add(row);
        }

        if (rows.Count != declared || records.Count != declared)
        {
            throw new InvalidDataException(diagnostic);
        }

        return rows.ToArray();
    }

    /// <summary>Requires externally supplied selected or managed IDs to form a bounded actual set.</summary>
    /// <param name="source">Externally supplied selected or managed ID set.</param>
    /// <param name="diagnostic">The fail-closed scope admission message.</param>
    /// <returns>Only the bounded enumerated policy identities.</returns>
    internal static HashSet<string> Ids(IReadOnlySet<string> source, string diagnostic)
    {
        int declared = source.Count;
        if (declared < 0 || declared > MaximumControlCount)
        {
            throw new InvalidDataException(diagnostic);
        }

        var values = new HashSet<string>(StringComparer.Ordinal);
        int observed = 0;
        using IEnumerator<string> enumerator = source.GetEnumerator();
        while (enumerator.MoveNext())
        {
            string id = enumerator.Current;
            if (++observed > MaximumControlCount || string.IsNullOrEmpty(id) || !values.Add(id))
            {
                throw new InvalidDataException(diagnostic);
            }
        }

        if (observed != declared || source.Count != declared)
        {
            throw new InvalidDataException(diagnostic);
        }

        return values;
    }

    /// <summary>Captures no more than the original catalog's number of preview observations.</summary>
    /// <typeparam name="TValue">The immutable observation row value.</typeparam>
    /// <param name="source">Caller-provided preview observations.</param>
    /// <param name="diagnostic">The fail-closed scope admission message.</param>
    /// <returns>The bounded, identity-indexed observation snapshot.</returns>
    internal static Dictionary<string, TValue> Observations<TValue>(IReadOnlyDictionary<string, TValue> source, string diagnostic)
    {
        int declared = source.Count;
        if (declared < 0 || declared > MaximumControlCount)
        {
            throw new InvalidDataException(diagnostic);
        }

        var observations = new Dictionary<string, TValue>(StringComparer.Ordinal);
        int observed = 0;
        using IEnumerator<KeyValuePair<string, TValue>> enumerator = source.GetEnumerator();
        while (enumerator.MoveNext())
        {
            KeyValuePair<string, TValue> entry = enumerator.Current;
            if (++observed > MaximumControlCount || entry.Key is null || !observations.TryAdd(entry.Key, entry.Value))
            {
                throw new InvalidDataException(diagnostic);
            }
        }

        if (observed != declared || source.Count != declared)
        {
            throw new InvalidDataException(diagnostic);
        }

        return observations;
    }
}
