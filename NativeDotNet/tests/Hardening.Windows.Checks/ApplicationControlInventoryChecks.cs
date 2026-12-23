// <copyright file="ApplicationControlInventoryChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

/// <summary>Native application-control candidate counts cannot become authorization or compliance evidence.</summary>
internal static class ApplicationControlInventoryChecks
{
    /// <summary>Tests pure classifications only; does not query or modify the host policy.</summary>
    /// <returns>Number of protected synthetic checks.</returns>
    public static int Run()
    {
        string[] kinds = ["WDAC", "AppLocker"];
        int checkedCases = 0;
        foreach (string kind in kinds)
        {
            foreach (int? count in new int?[] { null, -1, 0, 1, 64, 65 })
            {
                string value = ReadOnlyApplicationControlInventory.SummarizeCandidateCount(kind, count);
                if (!value.StartsWith(kind + " on-disk or registry rule candidates:", StringComparison.Ordinal) ||
                    !value.Contains("effective enforcement Unknown", StringComparison.OrdinalIgnoreCase) ||
                    value.Contains("enabled", StringComparison.OrdinalIgnoreCase) ||
                    value.Contains("compliant", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Read-only application-control status is not fail-closed.");
                }

                bool unknown = count is null or < 0 or > 64;
                if (value.Contains("Unknown (missing, ambiguous or inaccessible)", StringComparison.Ordinal) != unknown)
                {
                    throw new InvalidOperationException("Ambiguous application-control candidate population accepted.");
                }

                checkedCases++;
            }
        }

        try
        {
            ReadOnlyApplicationControlInventory.SummarizeCandidateCount("Custom", 1);
            throw new InvalidOperationException("Unrecognized application-control source accepted.");
        }
        catch (ArgumentException)
        {
            checkedCases++;
        }

        // The original four published observations are a frozen compatibility contract.
        // The optional native inventory is separate and never grants enforcement authority.
        var originalReport = ReadinessProbes.ReadApplicationControl();
        var inventory = ReadOnlyApplicationControlInventory.Read();
        if (originalReport.Count != 4 || inventory.Count != 4 ||
            !originalReport[2].Contains("enforcement: Unknown", StringComparison.Ordinal) ||
            !originalReport[3].Contains("coverage: Unknown", StringComparison.Ordinal) ||
            !inventory[1].StartsWith("WDAC on-disk or registry rule candidates:", StringComparison.Ordinal) ||
            !inventory[2].StartsWith("AppLocker on-disk or registry rule candidates:", StringComparison.Ordinal) ||
            !inventory[3].Contains("compliance: Unknown", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Original Application Control API or additive read-only observations drifted.");
        }

        return checkedCases;
    }
}
