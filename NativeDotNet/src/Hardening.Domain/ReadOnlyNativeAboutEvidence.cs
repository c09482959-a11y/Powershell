// <copyright file="ReadOnlyNativeAboutEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Reflection;
using System.Runtime.InteropServices;

/// <summary>Reports observed process identity and qualified original catalog, not release authority.</summary>
public static class ReadOnlyNativeAboutEvidence
{
    /// <summary>Reads native process details and strictly accepted catalog inventory.</summary>
    /// <param name="catalog">Canonical immutable original security controls.</param>
    /// <returns>Read-only source evidence, never a policy or compliance decision.</returns>
    public static IReadOnlyList<string> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        IReadOnlyList<string> status = ReadOnlyApplicationSettingsEvidence.Read(catalog, null);
        AssemblyName? entry = Assembly.GetEntryAssembly()?.GetName();
        string name = entry?.Name ?? "Unknown (entry assembly unavailable)";
        string version = entry?.Version?.ToString() ?? "Unknown (assembly version unavailable)";
        return Array.AsReadOnly<string>([
            "Observed running assembly (not publisher-authenticated): " + name +
                "; assembly version=" + version + ". Not a release build approval.",
            "Observed process architecture: " + RuntimeInformation.ProcessArchitecture +
                ". Installed Windows 11 privileged lifecycle qualification: Unknown.",
            status[0],
            status[1],
            status[2],
            status[3],
        ]);
    }
}
