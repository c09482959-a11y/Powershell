// <copyright file="ReadOnlyApplicationSettingsEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;
using System.Runtime.InteropServices;

/// <summary>
/// Non-identifying status of the current native application and original catalog.
/// Never reads or writes the user's persistent preferences or Windows policies.
/// </summary>
public static class ReadOnlyApplicationSettingsEvidence
{
    /// <summary>Reports native runtime and canonical admission status without claiming persisted settings.</summary>
    /// <param name="catalog">The exact canonical immutable original control catalog.</param>
    /// <param name="currentProfile">The in-memory preview profile label.</param>
    /// <returns>A nonauthorizing read-only application status report.</returns>
    public static IReadOnlyList<string> Read(IReadOnlyList<CatalogEntry> catalog, string? currentProfile)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        IReadOnlyList<CatalogEntry> pending = RuleQualificationRegistry.Nonqualified(catalog);
        string selected = currentProfile switch
        {
            "Maximum" or "Medium" or "Minimum" or "Custom" => currentProfile,
            _ => "Unknown (unrecognized in-memory selection)",
        };

        return Array.AsReadOnly<string>([
            "Application: Windows Security Hardening native engineering preview. Runtime: " +
                RuntimeInformation.FrameworkDescription + ". This is not a signed or qualified production installer.",
            "Current in-memory preview profile: " + selected + ". No persistent user-settings change is performed.",
            "Original security controls=" + catalog.Count.ToString(CultureInfo.InvariantCulture) +
                "; independently admitted=" + (catalog.Count - pending.Count).ToString(CultureInfo.InvariantCulture) +
                "; pending or prohibited=" + pending.Count.ToString(CultureInfo.InvariantCulture) + ".",
            "Effective host compliance, profile enforcement and recovery readiness: Unknown. Apply, Reset, baseline imports, saved templates and privileged actions remain blocked.",
        ]);
    }
}
