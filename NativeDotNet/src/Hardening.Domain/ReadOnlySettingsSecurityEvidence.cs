// <copyright file="ReadOnlySettingsSecurityEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Immutable original security-control source with explicit unknown observation and no policy authority.</summary>
public static class ReadOnlySettingsSecurityEvidence
{
    /// <summary>Formats verified original controls without reading or writing Windows settings.</summary>
    /// <param name="catalog">Complete original canonical security catalog.</param>
    /// <returns>Read-only status, never privileged compliance or policy authorization.</returns>
    public static IReadOnlyList<string> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        IReadOnlyList<string> status = ReadOnlyApplicationSettingsEvidence.Read(catalog, null);
        return Array.AsReadOnly<string>([
            "Native Security review: verified original catalog only; not a privileged policy-control interface.",
            status[2],
            "Observed aggregate Windows service status: Unknown (not requested). " +
                "Service counts are available only by explicit read-only inspection.",
            "Service ACLs, privilege rights, identities, enforcement and " +
                "installed recovery readiness: Unknown (not independently qualified).",
            "Effective compliance: Unknown. Apply, Reset to Windows Defaults, " +
                "baseline imports and persistent Save remain blocked.",
        ]);
    }
}
