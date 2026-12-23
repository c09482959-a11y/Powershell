// <copyright file="ReadOnlyEventServiceObservations.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;

/// <summary>Bounded, non-identifying native log and service observations, not compliance judgments.</summary>
public static class ReadOnlyEventServiceObservations
{
    private const string Unknown = "Unknown (missing, malformed or ambiguous data)";

    /// <summary>Reads only fixed classic event-log record counts without reading event records.</summary>
    /// <returns>Non-identifying counts or explicit unknown states.</returns>
    public static IReadOnlyList<string> ReadEventLogs()
    {
        string summary;
        try
        {
            var observations = new List<(string? LogName, object? Records)>();
            using var searcher = new ManagementObjectSearcher(
                new ManagementScope(@"root\cimv2"),
                new ObjectQuery(
                    "SELECT LogfileName,NumberOfRecords FROM Win32_NTEventLogFile WHERE LogfileName='System' OR LogfileName='Application' OR LogfileName='Security'"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
            using var results = searcher.Get();
            foreach (ManagementBaseObject row in results)
            {
                using (row)
                {
                    if (observations.Count >= 3)
                    {
                        return UnknownEventLogs();
                    }

                    observations.Add((row["LogfileName"] as string, row["NumberOfRecords"]));
                }
            }

            summary = SummarizeEventLogs(observations);
        }
        catch (Exception error) when (error is ManagementException or COMException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or InvalidOperationException)
        {
            return UnknownEventLogs();
        }

        return Array.AsReadOnly<string>([
            "Event Logs: classic Windows log counts only; no events or user activity are read.",
            summary,
            "Log retention, audit-policy effectiveness and collection completeness: Unknown (not independently inspected).",
            "No event contents, identities, paths, or security descriptors are exposed.",
        ]);
    }

    /// <summary>Summarizes at most three fixed named classic log record counts.</summary>
    /// <param name="observations">Raw log names and counts from a non-trusted provider.</param>
    /// <returns>Safe aggregate values without any arbitrary log names.</returns>
    public static string SummarizeEventLogs(IEnumerable<(string? LogName, object? Records)>? observations)
    {
        if (observations is null)
        {
            return "Event log indicators: " + Unknown;
        }

        if (!BoundedReadOnlyObservationSequence.TryCapture(observations, 3, out var entries) ||
            entries.Length == 0)
        {
            return "Event log indicators: " + Unknown;
        }

        var counts = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, raw) in entries)
        {
            if (name is not ("System" or "Application" or "Security") || counts.ContainsKey(name))
            {
                return "Event log indicators: " + Unknown;
            }

            ulong? number = DecodeCount(raw);
            if (number is null)
            {
                return "Event log indicators: " + Unknown;
            }

            counts.Add(name, number.Value);
        }

        return "Event log indicators: System=" + FormatCount(counts, "System") +
            "; Application=" + FormatCount(counts, "Application") +
            "; Security=" + FormatCount(counts, "Security") +
            " (record counts, not compliance or audit coverage)";
    }

    /// <summary>Queries aggregate service status fields without reading service names or accounts.</summary>
    /// <returns>Non-identifying service counts and explicit unknown safety limitations.</returns>
    public static IReadOnlyList<string> ReadServiceSecurity()
    {
        string summary;
        try
        {
            var observations = new List<(string? Mode, string? State)>();
            using var searcher = new ManagementObjectSearcher(
                new ManagementScope(@"root\cimv2"),
                new ObjectQuery("SELECT StartMode,State FROM Win32_Service"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
            using var results = searcher.Get();
            foreach (ManagementBaseObject row in results)
            {
                using (row)
                {
                    if (observations.Count >= 1024)
                    {
                        return UnknownServiceSecurity();
                    }

                    observations.Add((row["StartMode"] as string, row["State"] as string));
                }
            }

            summary = SummarizeServices(observations);
        }
        catch (Exception error) when (error is ManagementException or COMException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or InvalidOperationException)
        {
            return UnknownServiceSecurity();
        }

        return Array.AsReadOnly<string>([
            "Service Security: aggregate Windows service startup and runtime indicators only.",
            summary,
            "Service ACLs, executable signatures, privilege rights and effective hardening: Unknown (not independently inspected).",
            "No service names, executable paths, command lines or account identities are exposed.",
        ]);
    }

    /// <summary>Conservatively aggregates bounded service modes and runtime state without identifiers.</summary>
    /// <param name="observations">Raw startup and runtime values from the provider.</param>
    /// <returns>Non-identifying counts or an explicit unknown state.</returns>
    public static string SummarizeServices(IEnumerable<(string? Mode, string? State)>? observations)
    {
        if (observations is null)
        {
            return "Service indicators: " + Unknown;
        }

        if (!BoundedReadOnlyObservationSequence.TryCapture(observations, 1024, out var entries) ||
            entries.Length == 0 ||
            entries.Any(x => x.Mode is not ("Auto" or "Manual" or "Disabled") ||
                             x.State is not ("Running" or "Stopped" or "Paused" or "Start Pending" or
                                 "Stop Pending" or "Continue Pending" or "Pause Pending")))
        {
            return "Service indicators: " + Unknown;
        }

        return "Service indicators: total=" + entries.Length.ToString(CultureInfo.InvariantCulture) +
            "; Auto=" + entries.Count(x => string.Equals(x.Mode, "Auto", StringComparison.Ordinal)).ToString(CultureInfo.InvariantCulture) +
            "; Manual=" + entries.Count(x => string.Equals(x.Mode, "Manual", StringComparison.Ordinal)).ToString(CultureInfo.InvariantCulture) +
            "; Disabled=" + entries.Count(x => string.Equals(x.Mode, "Disabled", StringComparison.Ordinal)).ToString(CultureInfo.InvariantCulture) +
            "; Running=" + entries.Count(x => string.Equals(x.State, "Running", StringComparison.Ordinal)).ToString(CultureInfo.InvariantCulture) +
            "; AutoStopped=" + entries.Count(x => string.Equals(x.Mode, "Auto", StringComparison.Ordinal) && string.Equals(x.State, "Stopped", StringComparison.Ordinal)).ToString(CultureInfo.InvariantCulture) +
            "; DisabledRunning=" + entries.Count(x => string.Equals(x.Mode, "Disabled", StringComparison.Ordinal) && string.Equals(x.State, "Running", StringComparison.Ordinal)).ToString(CultureInfo.InvariantCulture) +
            "; PendingTransitions=" + entries.Count(x => x.State is "Start Pending" or "Stop Pending" or
                "Continue Pending" or "Pause Pending").ToString(CultureInfo.InvariantCulture) +
            " (configuration counts, not security certification)";
    }

    private static ulong? DecodeCount(object? raw) => raw switch
    {
        ulong number => number,
        uint number => number,
        int number when number >= 0 => (ulong)number,
        long number when number >= 0 => (ulong)number,
        ushort number => number,
        byte number => number,
        _ => null,
    };

    private static string FormatCount(Dictionary<string, ulong> counts, string name) =>
        counts.TryGetValue(name, out ulong value) ? value.ToString(CultureInfo.InvariantCulture) : "Unknown";

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> UnknownEventLogs() => Array.AsReadOnly<string>([
        "Event Logs: read-only event-log record counts unavailable.",
        "Event log indicators: " + Unknown,
        "Log retention, audit-policy effectiveness and collection completeness: Unknown (not independently inspected).",
        "No event contents, identities, paths, or security descriptors are exposed.",
    ]);

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> UnknownServiceSecurity() => Array.AsReadOnly<string>([
        "Service Security: read-only service indicators unavailable.",
        "Service indicators: " + Unknown,
        "Service ACLs, executable signatures, privilege rights and effective hardening: Unknown (not independently inspected).",
        "No service names, executable paths, command lines or account identities are exposed.",
    ]);
}
