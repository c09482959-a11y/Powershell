// <copyright file="ReadOnlyCodeIntegrityLogCapacity.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using Microsoft.Win32;

/// <summary>
/// Reads Code Integrity Operational channel configuration without changing Windows.
/// The split DWORD interpretation was independently adapted from HotCakeX
/// Harden-Windows-Security, commit f6cfff90e2baebdc866dfdfaebed01fc6c4eba77,
/// AppControl Manager/Others/EventLogUtility.cs (MIT licensed).
/// This does not read event payloads and cannot prove enforcement or compliance.
/// </summary>
public static class ReadOnlyCodeIntegrityLogCapacity
{
    private const string ChannelPath =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-CodeIntegrity/Operational";

    private const string Unknown =
        "Code Integrity Operational event-log capacity: Unknown (missing, inaccessible or invalid registry configuration); effective enforcement Unknown.";

    /// <summary>Inspects the local channel registry configuration without writes or event access.</summary>
    /// <returns>Evidence-only status with explicit unknown effective-policy semantics.</returns>
    public static string Read()
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var channel = baseKey.OpenSubKey(ChannelPath, writable: false);
            if (channel is null)
            {
                return Summarize(null, null);
            }

            object? low = channel.GetValue("MaxSize", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            object? high = channel.GetValue("MaxSizeUpper", null, RegistryValueOptions.DoNotExpandEnvironmentNames);

            // Require REG_DWORD for each present component; refuse type substitution.
            if (channel.GetValueKind("MaxSize") != RegistryValueKind.DWord ||
                (high is not null && channel.GetValueKind("MaxSizeUpper") != RegistryValueKind.DWord))
            {
                return Summarize(null, null);
            }

            return Summarize(low, high);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or InvalidOperationException)
        {
            return Summarize(null, null);
        }
    }

    /// <summary>Formats only a validated DWORD pair; never declares actual App Control enforcement.</summary>
    /// <param name="rawLow">Read-only registry MaxSize DWORD, or missing/invalid value.</param>
    /// <param name="rawHigh">Optional MaxSizeUpper DWORD, or a value requiring rejection.</param>
    /// <returns>Bounded nonauthorizing evidence.</returns>
    public static string Summarize(object? rawLow, object? rawHigh)
    {
        if (!TryDword(rawLow, out uint low) ||
            (rawHigh is not null && !TryDword(rawHigh, out _)))
        {
            return Unknown;
        }

        uint upper = rawHigh is null ? 0U : TryGetHigh(rawHigh);
        if (upper > int.MaxValue)
        {
            return Unknown;
        }

        ulong bytes = ((ulong)upper << 32) | low;
        if (bytes == 0)
        {
            return Unknown;
        }

        return "Code Integrity Operational event-log capacity: " +
            bytes.ToString(CultureInfo.InvariantCulture) +
            " bytes (registry configuration only; actual retention and effective enforcement Unknown).";
    }

    private static uint TryGetHigh(object high)
    {
        _ = TryDword(high, out uint parsed);
        return parsed;
    }

    private static bool TryDword(object? raw, out uint value)
    {
        switch (raw)
        {
            case int signed:
                value = unchecked((uint)signed);
                return true;
            case uint unsigned:
                value = unsigned;
                return true;
            default:
                value = 0;
                return false;
        }
    }
}
