// <copyright file="ReadOnlyFirewallRulePopulation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;

/// <summary>Bounded aggregate of actual native Windows firewall rule indicators; never rule identities.</summary>
/// <remarks>MSFT_NetFirewallRule raw properties do not establish effective enforcement.</remarks>
public static class ReadOnlyFirewallRulePopulation
{
    private const int MaximumRules = 8192;
    private const string Unknown = "Firewall rule population: Unknown (unavailable, malformed or excessive).";

    /// <summary>Reads only three numeric indicators per rule from Windows built-in WMI.</summary>
    /// <returns>Non-identifying, explicitly unqualified aggregate or Unknown.</returns>
    public static IReadOnlyList<string> Read()
    {
        string summary;
        if (!OperatingSystem.IsWindows())
        {
            summary = Unknown;
        }
        else
        {
            try
            {
                var entries = new List<(ushort? Enabled, ushort? Direction, ushort? Action)>();
                using var searcher = new ManagementObjectSearcher(
                    new ManagementScope(@"root\standardcimv2"),
                    new ObjectQuery("SELECT Enabled,Direction,Action FROM MSFT_NetFirewallRule"),
                    new EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
                using var result = searcher.Get();
                foreach (ManagementBaseObject row in result)
                {
                    using (row)
                    {
                        if (entries.Count == MaximumRules)
                        {
                            return UnknownReport();
                        }

                        entries.Add((
                            row["Enabled"] as ushort?,
                            row["Direction"] as ushort?,
                            row["Action"] as ushort?));
                    }
                }

                summary = SummarizeRules(entries);
            }
            catch (Exception error) when (error is ManagementException or COMException or
                UnauthorizedAccessException or System.Security.SecurityException or
                InvalidOperationException or ArgumentException)
            {
                summary = Unknown;
            }
        }

        return Array.AsReadOnly<string>([
            "Firewall rules: read-only raw built-in provider indicators; no rule names, addresses, ports or principals are read.",
            summary,
            "Effective rule matching, filter precedence, profile applicability and enforcement: Unknown (not qualified).",
        ]);
    }

    /// <summary>Summarizes bounded provider codes without exposing rule identities or claiming compliance.</summary>
    /// <param name="observations">Only provider Enabled, Direction and Action codes.</param>
    /// <returns>Non-identifying raw counts or explicit Unknown for incomplete or malicious provider data.</returns>
    public static string SummarizeRules(
        IEnumerable<(ushort? Enabled, ushort? Direction, ushort? Action)>? observations)
    {
        if (observations is null ||
            !BoundedReadOnlyObservationSequence.TryCapture(observations, MaximumRules, out var rows) ||
            rows.Length == 0 ||
            rows.Any(x => x.Enabled is not (1 or 2) ||
                x.Direction is not (1 or 2) ||
                x.Action is not (2 or 3 or 4)))
        {
            return Unknown;
        }

        return "Firewall rule population: raw entries=" + rows.Length.ToString(CultureInfo.InvariantCulture) +
            "; admin enabled=" + rows.Count(x => x.Enabled == 1).ToString(CultureInfo.InvariantCulture) +
            "; admin disabled=" + rows.Count(x => x.Enabled == 2).ToString(CultureInfo.InvariantCulture) +
            "; inbound=" + rows.Count(x => x.Direction == 1).ToString(CultureInfo.InvariantCulture) +
            "; outbound=" + rows.Count(x => x.Direction == 2).ToString(CultureInfo.InvariantCulture) +
            "; action Allow=" + rows.Count(x => x.Action == 2).ToString(CultureInfo.InvariantCulture) +
            "; action AllowBypass=" + rows.Count(x => x.Action == 3).ToString(CultureInfo.InvariantCulture) +
            "; action Block=" + rows.Count(x => x.Action == 4).ToString(CultureInfo.InvariantCulture) +
            " (administrative raw codes, not effective firewall behavior or compliance).";
    }

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> UnknownReport() => Array.AsReadOnly<string>([
        "Firewall rules: read-only raw built-in provider indicators; no rule names, addresses, ports or principals are read.",
        Unknown,
        "Effective rule matching, filter precedence, profile applicability and enforcement: Unknown (not qualified).",
    ]);
}
