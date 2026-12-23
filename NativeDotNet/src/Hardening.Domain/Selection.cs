// <copyright file="Selection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Collections.Frozen;

/// <summary>Builds eligible automatic selections and reports known selection conflicts and cautions.</summary>
public static class Selection
{
    /// <summary>Selects applicable controls from cumulative tiers, excluding custom-only controls.</summary>
    /// <param name="records">The catalog population.</param>
    /// <param name="preset">The requested automatic tier.</param>
    /// <param name="build">The Windows build used for threshold checks.</param>
    /// <returns>The immutable set of selected catalog identifiers.</returns>
    public static IReadOnlySet<string> ForPreset(IEnumerable<CatalogEntry> records, Preset preset, int build)
    {
        ArgumentNullException.ThrowIfNull(records);
        if (preset is not (Preset.Minimum or Preset.Medium or Preset.Maximal))
        {
            throw new ArgumentOutOfRangeException(nameof(preset));
        }

        return records.Where(r => !r.CustomOnly && r.Applicable(build) &&
            (string.Equals(r.Tier, "Minimum", StringComparison.Ordinal) || (preset != Preset.Minimum && string.Equals(r.Tier, "Medium", StringComparison.Ordinal)) ||
             (preset == Preset.Maximal && string.Equals(r.Tier, "Maximal", StringComparison.Ordinal)))).Select(r => r.Id).ToFrozenSet(StringComparer.Ordinal);
    }

    /// <summary>Evaluates known dependency and compatibility warnings for a selected identifier set.</summary>
    /// <param name="records">The catalog population.</param>
    /// <param name="selected">The selected control identifiers.</param>
    /// <returns>The detected warning messages; absence of warnings is not authorization.</returns>
    public static IReadOnlyList<string> Warnings(IReadOnlyList<CatalogEntry> records, IReadOnlySet<string> selected)
    {
        ArgumentNullException.ThrowIfNull(records);
        ArgumentNullException.ThrowIfNull(selected);
        var result = new List<string>();
        if (records.Any(r => string.Equals(r.Topic, "ASR", StringComparison.Ordinal) && !string.Equals(r.Name, "ExploitGuard_ASR_Rules", StringComparison.Ordinal) && selected.Contains(r.Id)) && !selected.Contains("R001"))
        {
            result.Add("ASR rules selected without the ASR master switch.");
        }

        if (records.Any(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal) && selected.Contains(r.Id)) && !selected.Contains("R084"))
        {
            result.Add("Advanced audit selected without the legacy audit override.");
        }

        if (selected.Contains("R168") ^ selected.Contains("R167"))
        {
            result.Add("PowerShell script-policy settings form a compound policy.");
        }

        var bitlocker = records.Where(r => string.Equals(r.Topic, "BitLocker", StringComparison.Ordinal)).ToArray();
        var count = bitlocker.Count(r => selected.Contains(r.Id));
        if (count > 0 && count < bitlocker.Length)
        {
            result.Add("Partial BitLocker settings: check dependencies and recovery configuration.");
        }

        if (selected.Contains("R219") && (selected.Contains("R105") || selected.Contains("R112") || selected.Contains("R131")))
        {
            result.Add("INVALID COMBINATION: FIPS and BitLocker password/passphrase options cannot be selected together.");
        }

        if (selected.Contains("C001"))
        {
            result.Add("PROHIBITED: IPv6 disable is not selectable in any profile; historical control retained for traceability.");
        }

        if (selected.Contains("C002") || selected.Contains("C003"))
        {
            result.Add("MAXIMUM ONLY (pending qualification): font controls require application compatibility and reboot testing.");
        }

        if (selected.Contains("R252"))
        {
            result.Add("Device lockout can force BitLocker recovery; verify offline recovery keys.");
        }

        if (selected.Contains("L003"))
        {
            result.Add("WPAD mitigation can break automatic proxy discovery.");
        }

        return result.AsReadOnly();
    }
}