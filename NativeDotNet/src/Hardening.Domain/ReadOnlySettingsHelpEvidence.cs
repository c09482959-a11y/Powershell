// <copyright file="ReadOnlySettingsHelpEvidence.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;

/// <summary>Source-bound embedded Help and complete immutable original rule catalog, never privileged authority.</summary>
public static class ReadOnlySettingsHelpEvidence
{
    /// <summary>Loads digest-verified offline help only after validating the exact original control population.</summary>
    /// <param name="catalog">Canonical original 342-rule security catalog.</param>
    /// <returns>Read-only user guidance and explicitly non-authorizing catalog evidence.</returns>
    public static IReadOnlyList<string> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        IReadOnlyList<string> status = ReadOnlyApplicationSettingsEvidence.Read(catalog, null);
        RuleHelp help = RuleHelp.LoadEmbedded();
        if (help.Count != catalog.Count || string.IsNullOrWhiteSpace(help.Guide))
        {
            throw new InvalidDataException("Embedded offline guide or article population unavailable.");
        }

        return Array.AsReadOnly<string>([
            "Verified embedded offline user guide (read-only; not a production-release or policy authority):" +
                Environment.NewLine + help.Guide,
            "Digest-verified original help articles=" +
                help.Count.ToString(CultureInfo.InvariantCulture) +
                "; original security controls=" + catalog.Count.ToString(CultureInfo.InvariantCulture) + ".",
            "All embedded rule help is informational. Effective compliance: Unknown. " +
                "Apply, Reset to Windows Defaults, persistent Save and baseline imports remain blocked.",
            status[2],
        ]);
    }
}
