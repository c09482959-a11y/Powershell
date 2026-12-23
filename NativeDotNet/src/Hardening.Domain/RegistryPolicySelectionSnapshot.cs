// <copyright file="RegistryPolicySelectionSnapshot.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>
/// Bounds untrusted Registry.pol selection enumeration before materialization.
/// This is not a qualified policy selection, validation or mutation authorization.
/// </summary>
public static class RegistryPolicySelectionSnapshot
{
    private static readonly int MaximumRegistryControls = Catalog.LoadEmbedded()
        .Count(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal));

    /// <summary>Snapshots no more than the immutable registry catalog population.</summary>
    /// <param name="selected">Untrusted caller-owned policy rows with potentially dishonest Count or indexer.</param>
    /// <returns>Only a bounded copy for later canonical validation.</returns>
    public static CatalogEntry[] Capture(IReadOnlyList<CatalogEntry> selected)
    {
        ArgumentNullException.ThrowIfNull(selected);
        try
        {
            int declared = selected.Count;
            if (declared <= 0 || declared > MaximumRegistryControls)
            {
                throw new InvalidDataException("Invalid registry selection population or scope.");
            }

            var snapshot = new List<CatalogEntry>(declared);
            foreach (CatalogEntry row in selected)
            {
                if (snapshot.Count >= MaximumRegistryControls)
                {
                    throw new InvalidDataException("Invalid registry selection population or scope.");
                }

                snapshot.Add(row);
            }

            if (snapshot.Count != declared || selected.Count != declared)
            {
                throw new InvalidDataException("Registry selection count does not match enumerated controls.");
            }

            return snapshot.ToArray();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new InvalidDataException("Registry selection could not be inspected.", ex);
        }
    }
}
