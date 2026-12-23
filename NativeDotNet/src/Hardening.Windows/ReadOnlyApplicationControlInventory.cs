// <copyright file="ReadOnlyApplicationControlInventory.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using Microsoft.Win32;

/// <summary>
/// Inspects bounded, non-identifying native WDAC and AppLocker candidate presence.
/// Absence or presence never proves effective security policy or compliance.
/// </summary>
public static class ReadOnlyApplicationControlInventory
{
    private const int MaxCandidateEntries = 64;
    private const string AppLockerRegistryPath = @"SOFTWARE\Policies\Microsoft\Windows\SrpV2";

    private static readonly string[] AppLockerCategories = ["Exe", "Dll", "Msi", "Script", "Appx"];

    /// <summary>Reads only names/counts; does not open policy payloads, execute commands, or change the host.</summary>
    /// <returns>Non-identifying candidate counts with explicit unknown enforcement.</returns>
    public static IReadOnlyList<string> Read() => Array.AsReadOnly<string>([
        "Application Control native evidence: read-only candidate counts, not effective-policy proof.",
        ReadWdacPolicyCandidates(),
        ReadAppLockerRuleCandidates(),
        "Application Control approval, device trust, enforcement, user scope, precedence and compliance: Unknown (not independently qualified).",
    ]);

    /// <summary>Formats a trusted bounded candidate count without implying enforcement or disabled policy.</summary>
    /// <param name="kind">Either WDAC or AppLocker.</param>
    /// <param name="candidateCount">Raw candidate population, or null if unavailable or ambiguous.</param>
    /// <returns>An explicitly non-authorizing observation string.</returns>
    public static string SummarizeCandidateCount(string kind, int? candidateCount)
    {
        if (kind is not ("WDAC" or "AppLocker"))
        {
            throw new ArgumentException("Unsupported application-control source.", nameof(kind));
        }

        if (candidateCount is null or < 0 or > MaxCandidateEntries)
        {
            return kind + " on-disk or registry rule candidates: Unknown (missing, ambiguous or inaccessible); effective enforcement Unknown.";
        }

        return kind + " on-disk or registry rule candidates: " +
            candidateCount.Value.ToString(CultureInfo.InvariantCulture) +
            " (presence observation only; actual effective enforcement Unknown).";
    }

    /// <summary>Processes synthetic read-only WDAC reparse flags without trusting policy enforcement.</summary>
    /// <param name="flags">Lazy, untrusted per-candidate reparse flags.</param>
    /// <returns>Bounded presence evidence, or Unknown when ambiguous.</returns>
    public static string SummarizeWdacCandidateFlags(IEnumerable<bool> flags)
    {
        ArgumentNullException.ThrowIfNull(flags);
        int count = 0;
        try
        {
            // Any retains short-circuit enumeration and the original bounded count.
            if (flags.Any(isReparse => isReparse || ++count > MaxCandidateEntries))
            {
                return SummarizeCandidateCount("WDAC", null);
            }
        }
        catch (Exception error) when (IsRecoverableReadError(error))
        {
            return SummarizeCandidateCount("WDAC", null);
        }

        return SummarizeCandidateCount("WDAC", count);
    }

    /// <summary>Processes only a bounded collection of AppLocker category counts.</summary>
    /// <param name="counts">Lazy read-only category populations.</param>
    /// <returns>Bounded presence evidence, or Unknown when ambiguous.</returns>
    public static string SummarizeAppLockerCategoryCounts(IEnumerable<int> counts)
    {
        ArgumentNullException.ThrowIfNull(counts);
        int total = 0;
        int categories = 0;
        try
        {
            foreach (int population in counts)
            {
                if (++categories > AppLockerCategories.Length ||
                    population < 0 || population > MaxCandidateEntries - total)
                {
                    return SummarizeCandidateCount("AppLocker", null);
                }

                total += population;
            }
        }
        catch (Exception error) when (IsRecoverableReadError(error))
        {
            return SummarizeCandidateCount("AppLocker", null);
        }

        return SummarizeCandidateCount("AppLocker", total);
    }

    /// <summary>Classifies only expected, recoverable read failures from untrusted evidence iterators.</summary>
    private static bool IsRecoverableReadError(Exception error) =>
        error is IOException or UnauthorizedAccessException or System.Security.SecurityException or
            ArgumentException or InvalidOperationException or NotSupportedException;

    private static string ReadWdacPolicyCandidates()
    {
        try
        {
            string path = Path.Combine(Environment.SystemDirectory, "CodeIntegrity", "CiPolicies", "Active");
            var directory = new DirectoryInfo(path);
            if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != FileAttributes.None)
            {
                return SummarizeCandidateCount("WDAC", null);
            }

            return SummarizeWdacCandidateFlags(
                directory.EnumerateFiles("*.cip", SearchOption.TopDirectoryOnly)
                    .Select(candidate => (candidate.Attributes & FileAttributes.ReparsePoint) != FileAttributes.None));
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or NotSupportedException)
        {
            return SummarizeCandidateCount("WDAC", null);
        }
    }

    private static string ReadAppLockerRuleCandidates()
    {
        try
        {
            using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policies = registry.OpenSubKey(AppLockerRegistryPath, writable: false);
            if (policies is null)
            {
                return SummarizeCandidateCount("AppLocker", null);
            }

            // Materialize at most the five canonical category counts while registry
            // handles are alive; never capture a disposed handle in a lazy iterator.
            var counts = new List<int>(AppLockerCategories.Length);
            foreach (string category in AppLockerCategories)
            {
                using var group = policies.OpenSubKey(category, writable: false);
                if (group is not null)
                {
                    counts.Add(group.SubKeyCount);
                }
            }

            return SummarizeAppLockerCategoryCounts(counts);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or NotSupportedException)
        {
            return SummarizeCandidateCount("AppLocker", null);
        }
    }
}
