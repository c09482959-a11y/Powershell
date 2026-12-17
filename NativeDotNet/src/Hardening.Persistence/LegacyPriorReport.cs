// <copyright file="LegacyPriorReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Security.Cryptography;
using Hardening.Domain;

/// <summary>Summarizes the inspection of recorded legacy state and prior values.</summary>
/// <param name="Header">The inspected state header.</param>
/// <param name="SourceSha256">The digest of the inspected source bytes.</param>
/// <param name="Items">The managed-entry inspection outcomes.</param>
/// <param name="RegistryPriorCount">The number of registry prior records.</param>
/// <param name="ComplexPriorCount">The number of complex prior records.</param>
public sealed record LegacyPriorReport(LegacyStateHeader Header, string SourceSha256, IReadOnlyList<PriorInspectionItem> Items, int RegistryPriorCount, int ComplexPriorCount)
{
    /// <summary>Combines the supported prior-value inspection results into a report.</summary>
    /// <param name="input">The legacy state bytes.</param>
    /// <param name="catalog">The catalog used for inspection.</param>
    /// <returns>The inspection report, not restoration authority.</returns>
    public static LegacyPriorReport Inspect(byte[] input, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.Length > 8_000_000)
        {
            throw new InvalidDataException("Oversized state.");
        }

        var bytes = (byte[])input.Clone();
        using var headerStream = new MemoryStream(bytes, writable: false);
        var header = LegacyStateInspection.Inspect(headerStream, catalog);
        using var scalarStream = new MemoryStream(bytes, writable: false);
        using var registryStream = new MemoryStream(bytes, writable: false);
        var scalar = LegacyScalarPrior.Inspect(scalarStream, catalog).ToDictionary(r => r.Id, StringComparer.Ordinal);
        var registry = LegacyRegistryPrior.InspectTyped(registryStream, catalog).ToDictionary(r => r.Id, StringComparer.Ordinal);
        var complex = LegacyComplexPrior.Inspect(bytes, catalog).ToDictionary(r => r.Id, StringComparer.Ordinal);
        var items = header.ManagedIds.Select(id =>
        {
            if (registry.TryGetValue(id, out var reg))
            {
                return new PriorInspectionItem(id, reg.PolicyEncodingInspected, reg.PolicyEncodingInspected ? "Registry policy encoding and scope inspected" : "Registry policy encoding unresolved");
            }

            if (complex.ContainsKey(id))
            {
                return new PriorInspectionItem(id, Inspected: true, "Complex prior structure inspected");
            }

            var item = scalar[id];
            return item.Status switch
            {
                PriorStatus.ScalarInspected => new(id, Inspected: true, "Scalar prior inspected"),
                PriorStatus.EmptyOrAbsent => new(id, Inspected: false, "Empty or absent prior cannot be distinguished"),
                PriorStatus.UnresolvedPrincipal => new(id, Inspected: false, "Security principal identity unresolved"),
                _ => new(id, Inspected: false, "Prior representation deferred"),
            };
        }).ToArray();
        return new(header, Convert.ToHexString(SHA256.HashData(bytes)), Array.AsReadOnly(items), registry.Count, complex.Count);
    }
}
