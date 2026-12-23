// <copyright file="ReadOnlySettingsBaselineSourcesEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;

/// <summary>Exact original catalog provenance review, never an authenticated official baseline approval.</summary>
public static class ReadOnlySettingsBaselineSourcesEvidence
{
    /// <summary>Reports four required primary-source admission gaps and recorded original-catalog traceability.</summary>
    /// <param name="catalog">The complete immutable original 342-control source.</param>
    /// <returns>Read-only, non-authorizing original source and unresolved official approvals.</returns>
    public static IReadOnlyList<string> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        IReadOnlyList<CatalogEntry> pending = RuleQualificationRegistry.Nonqualified(catalog);
        int pageReferences = catalog.Count(x => !string.IsNullOrWhiteSpace(x.Page));
        int optionalReferences = catalog.Count(x => !string.IsNullOrWhiteSpace(x.Reference));

        return Array.AsReadOnly<string>([
            "Baseline Sources — original catalog provenance, not verified official baseline packages.",
            "Original security controls=" + catalog.Count.ToString(CultureInfo.InvariantCulture) +
                "; pending or prohibited=" + pending.Count.ToString(CultureInfo.InvariantCulture) +
                "; individually admitted=" + (catalog.Count - pending.Count).ToString(CultureInfo.InvariantCulture) + ".",
            "Original recorded page references=" + pageReferences.ToString(CultureInfo.InvariantCulture) +
                "; optional source references=" + optionalReferences.ToString(CultureInfo.InvariantCulture) +
                ". Recorded references do not authenticate publisher, version, hash, or mapping.",
            "ASD hardening guidance — authoritative original: Not verified; mapping approval: Pending.",
            "Microsoft Security Baselines — authoritative original: Not verified; mapping approval: Pending.",
            "CIS Windows 11 Benchmark — authoritative original: Not verified; mapping approval: Pending.",
            "DISA STIG Windows 11 — authoritative original: Not verified; mapping approval: Pending.",
            "Primary-source signatures, release versions, parser/import equivalence and the complete 342-control crosswalk: Not independently qualified.",
            "Effective compliance: Unknown. Baseline imports, Apply, Reset to Windows Defaults and persistent Save remain blocked.",
        ]);
    }
}
