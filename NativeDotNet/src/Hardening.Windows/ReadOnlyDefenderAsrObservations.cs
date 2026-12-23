// <copyright file="ReadOnlyDefenderAsrObservations.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;

/// <summary>
/// Collects non-identifying Defender ASR preference indicators.
/// Configuration presence is not proof of enforcement, coverage, or compliance.
/// </summary>
public static class ReadOnlyDefenderAsrObservations
{
    private const string Unknown = "Unknown (missing, malformed or ambiguous data)";
    private const int MaximumRawRulePairs = 256;

    /// <summary>Queries fixed ASR preference fields without reading exclusions or changing policies.</summary>
    /// <returns>Bounded aggregate observations and explicit uninspected limitations.</returns>
    public static IReadOnlyList<string> Read()
    {
        string summary = "ASR preference indicators: " + Unknown;
        try
        {
            using var searcher = new ManagementObjectSearcher(
                new ManagementScope(@"root\Microsoft\Windows\Defender"),
                new ObjectQuery("SELECT AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions FROM MSFT_MpPreference"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
            using var results = searcher.Get();
            int rowCount = 0;
            foreach (ManagementBaseObject row in results)
            {
                using (row)
                {
                    rowCount++;
                    if (rowCount > 1)
                    {
                        summary = "ASR preference indicators: " + Unknown;
                        break;
                    }

                    summary = DecodeRawRules(row["AttackSurfaceReductionRules_Ids"], row["AttackSurfaceReductionRules_Actions"]);
                }
            }
        }
        catch (Exception error) when (error is ManagementException or COMException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or InvalidOperationException)
        {
            summary = "ASR preference indicators: Unknown (read-only query unavailable)";
        }

        return Array.AsReadOnly<string>([
            "Attack Surface Reduction: read-only Defender preference indicators; no effective-rule compliance certified.",
            summary,
            "ASR exclusions, rule precedence, tamper protection and effective enforcement: Unknown (not independently inspected).",
            "No ASR GUIDs, paths, exclusions or user identifiers are exposed.",
        ]);
    }

    /// <summary>Conservatively decodes a bounded set of paired rule IDs and action codes.</summary>
    /// <param name="ruleIds">Rule identifiers returned by the native provider.</param>
    /// <param name="actions">Raw provider action values.</param>
    /// <returns>An aggregate or an explicit unknown outcome, never identifiers.</returns>
    public static string SummarizeRules(IEnumerable<string>? ruleIds, IEnumerable<int>? actions)
    {
        if (ruleIds is null || actions is null)
        {
            return "ASR preference indicators: " + Unknown;
        }

        if (!BoundedReadOnlyObservationSequence.TryCapture(ruleIds, MaximumRawRulePairs, out string[] ids) ||
            !BoundedReadOnlyObservationSequence.TryCapture(actions, MaximumRawRulePairs, out int[] codes))
        {
            return "ASR preference indicators: " + Unknown;
        }

        if (ids.Length != codes.Length ||
            codes.Any(x => x is not (0 or 1 or 2 or 6)))
        {
            return "ASR preference indicators: " + Unknown;
        }

        var distinct = new HashSet<Guid>();
        foreach (string id in ids)
        {
            if (!Guid.TryParse(id, out Guid parsed) || !distinct.Add(parsed))
            {
                return "ASR preference indicators: " + Unknown;
            }
        }

        return "ASR preference indicators: raw rule pairs=" + ids.Length.ToString(CultureInfo.InvariantCulture) +
            "; raw action 0=" + codes.Count(x => x == 0).ToString(CultureInfo.InvariantCulture) +
            "; raw action 1=" + codes.Count(x => x == 1).ToString(CultureInfo.InvariantCulture) +
            "; raw action 2=" + codes.Count(x => x == 2).ToString(CultureInfo.InvariantCulture) +
            "; raw action 6=" + codes.Count(x => x == 6).ToString(CultureInfo.InvariantCulture) +
            "; configured Disabled=" + codes.Count(x => x == 0).ToString(CultureInfo.InvariantCulture) +
            "; configured Block=" + codes.Count(x => x == 1).ToString(CultureInfo.InvariantCulture) +
            "; configured Audit=" + codes.Count(x => x == 2).ToString(CultureInfo.InvariantCulture) +
            "; configured Warn=" + codes.Count(x => x == 6).ToString(CultureInfo.InvariantCulture) +
            " (raw preferences only; not an effective-enforcement or compliance verdict)";
    }

    /// <summary>
    /// Decodes only bounded, typed WMI arrays before allocating conversions.
    /// The resulting counts are configured preferences, not effective ASR enforcement.
    /// </summary>
    /// <param name="ids">Untrusted WMI ASR ID provider array.</param>
    /// <param name="actions">Untrusted WMI ASR action provider array.</param>
    /// <returns>A bounded, non-identifying summary or Unknown.</returns>
    internal static string DecodeRawRules(object? ids, object? actions)
    {
        if (ids is not string[] ruleIds || ruleIds.Length > MaximumRawRulePairs)
        {
            return "ASR preference indicators: " + Unknown;
        }

        // Reject surplus provider arrays BEFORE Array.ConvertAll allocates a copy.
        int[]? numeric = actions switch
        {
            int[] values when values.Length <= MaximumRawRulePairs => values,
            byte[] values when values.Length <= MaximumRawRulePairs =>
                Array.ConvertAll(values, static value => (int)value),
            ushort[] values when values.Length <= MaximumRawRulePairs =>
                Array.ConvertAll(values, static value => (int)value),
            uint[] values when values.Length <= MaximumRawRulePairs &&
                               values.All(x => x <= int.MaxValue) =>
                Array.ConvertAll(values, static value => (int)value),
            _ => null,
        };

        return SummarizeRules(ruleIds, numeric);
    }
}
