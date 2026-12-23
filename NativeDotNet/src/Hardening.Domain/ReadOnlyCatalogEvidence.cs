// <copyright file="ReadOnlyCatalogEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;

/// <summary>
/// Read-only source-bound catalog admission summaries. These do not inspect
/// effective host security configuration or grant policy authority.
/// </summary>
public static class ReadOnlyCatalogEvidence
{
    /// <summary>Summarizes the exact canonical catalog and currently admitted profile memberships.</summary>
    /// <param name="catalog">The original immutable policy catalog in canonical order.</param>
    /// <param name="build">The target Windows build for historical profile applicability.</param>
    /// <returns>Read-only provenance and admission indicators, never imported-baseline certification.</returns>
    public static IReadOnlyList<string> ReadBaselines(IReadOnlyList<CatalogEntry> catalog, int build)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        IReadOnlyList<CatalogEntry> unqualified = RuleQualificationRegistry.Nonqualified(catalog);
        int selectable = catalog.Count - unqualified.Count;
        int maximum = RuleQualificationRegistry.ForPreset(catalog, Preset.Maximal, build).Count;
        int medium = RuleQualificationRegistry.ForPreset(catalog, Preset.Medium, build).Count;
        int minimum = RuleQualificationRegistry.ForPreset(catalog, Preset.Minimum, build).Count;

        return Array.AsReadOnly<string>([
            "Baselines: exact original catalog references=" + catalog.Count.ToString(CultureInfo.InvariantCulture) +
                "; individually admitted=" + selectable.ToString(CultureInfo.InvariantCulture) +
                "; pending or prohibited=" + unqualified.Count.ToString(CultureInfo.InvariantCulture) + ".",
            "ASD, Microsoft, CIS and STIG: independently admitted baseline source packages and per-rule mappings unavailable in this candidate; baseline imports remain disabled.",
            "Admitted historical tier members: Maximum=" + maximum.ToString(CultureInfo.InvariantCulture) +
                "; Medium=" + medium.ToString(CultureInfo.InvariantCulture) +
                "; Minimum=" + minimum.ToString(CultureInfo.InvariantCulture) +
                ". These are selectable rule counts, not security coverage or baseline compliance.",
            "Current and effective Windows security state: Unknown. Apply and Windows-default Reset remain blocked; no source package or policy was changed.",
        ]);
    }

    /// <summary>Reports catalog qualification coverage without inventing host compliance or security scores.</summary>
    /// <param name="catalog">The exact original canonical catalog.</param>
    /// <returns>Explicit source evidence denominators and unknown effective host compliance status.</returns>
    public static IReadOnlyList<string> ReadCompliance(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        IReadOnlyList<CatalogEntry> unqualified = RuleQualificationRegistry.Nonqualified(catalog);
        int admitted = catalog.Count - unqualified.Count;

        return Array.AsReadOnly<string>([
            "Compliance & Reports: canonical catalog references=" + catalog.Count.ToString(CultureInfo.InvariantCulture) +
                "; individually admitted for selection=" + admitted.ToString(CultureInfo.InvariantCulture) +
                "; pending or prohibited=" + unqualified.Count.ToString(CultureInfo.InvariantCulture) + ".",
            "Effective host compliance: Unknown. This page has not verified current/effective settings, applicability, source authority or an approved denominator.",
            "Evidence coverage and compliance scores: Not calculated. Selection admission is not a compliance test, and unqualified controls are not scored as failed.",
            "Read-only source inventory only. Apply, Windows-default Reset, privileged operations and unsourced baseline import remain blocked.",
        ]);
    }
}
