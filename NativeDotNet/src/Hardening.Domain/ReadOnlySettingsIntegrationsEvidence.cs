// <copyright file="ReadOnlySettingsIntegrationsEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;

/// <summary>Local .NET runtime prerequisites, never remote integration or credential admission.</summary>
public static class ReadOnlySettingsIntegrationsEvidence
{
    /// <summary>Reports source-backed non-authorizing integration and local runtime capability status.</summary>
    /// <param name="catalog">Exact immutable original 342-rule catalog.</param>
    /// <param name="isWindows">Whether the current process identifies as Windows.</param>
    /// <param name="is64Bit">Whether the current process identifies as 64-bit.</param>
    /// <param name="runtimeMajor">Actual local managed runtime major version.</param>
    /// <returns>Read-only process prerequisites, with all external integration authority denied.</returns>
    public static IReadOnlyList<string> Read(
        IReadOnlyList<CatalogEntry> catalog,
        bool isWindows,
        bool is64Bit,
        int runtimeMajor)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        IReadOnlyList<CatalogEntry> pending = RuleQualificationRegistry.Nonqualified(catalog);
        string prerequisites = isWindows && is64Bit && runtimeMajor >= 10 && runtimeMajor <= 99
            ? "Present (local process only)"
            : "Not qualified (local process does not meet the bounded native prerequisites)";
        return Array.AsReadOnly<string>([
            "Integrations — local native runtime inspection only; no third-party integration is connected.",
            "Original security controls=" + catalog.Count.ToString(CultureInfo.InvariantCulture) +
                "; individually admitted=" + (catalog.Count - pending.Count).ToString(CultureInfo.InvariantCulture) +
                "; pending or prohibited=" + pending.Count.ToString(CultureInfo.InvariantCulture) + ".",
            "Local runtime: Windows=" + (isWindows ? "Yes" : "No") +
                "; 64-bit process=" + (is64Bit ? "Yes" : "No") +
                "; managed runtime major=" + (runtimeMajor >= 0 && runtimeMajor <= 99
                    ? runtimeMajor.ToString(CultureInfo.InvariantCulture)
                    : "Unknown") + ".",
            "Native process prerequisites: " + prerequisites +
                ". This does not authorize installation, broker elevation or feature parity.",
            "External integrations: Not configured. GitHub, cloud accounts and connectors require separately approved owner-scoped authentication.",
            "Credentials, tokens, browser sessions and secret material: Not read, imported, exported or stored by this review.",
            "Network transmission, remote synchronization, plugin installation and credential activation: Disabled.",
            "Persistent Save, Apply, Reset to Windows Defaults and unattended operation remain blocked; effective compliance Unknown.",
        ]);
    }
}
