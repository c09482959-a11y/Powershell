// <copyright file="ReadOnlyNetworkStorageObservations.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;

/// <summary>
/// Reads bounded, non-identifying Windows firewall and BitLocker indicators.
/// Raw indicators are not effective-policy or security-compliance certifications.
/// </summary>
public static class ReadOnlyNetworkStorageObservations
{
    private const string Unknown = "Unknown (unavailable, unsupported or ambiguous)";

    /// <summary>Reads three standard firewall profile indicators with no policy modification.</summary>
    /// <returns>Read-only observations or explicit unknown results for each profile.</returns>
    public static IReadOnlyList<string> ReadFirewall()
    {
        var profiles = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            using var searcher = new ManagementObjectSearcher(
                new ManagementScope(@"root\standardcimv2"),
                new ObjectQuery("SELECT Name,Enabled,DefaultInboundAction,DefaultOutboundAction FROM MSFT_NetFirewallProfile"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
            using var result = searcher.Get();
            foreach (ManagementBaseObject row in result)
            {
                using (row)
                {
                    if (profiles.Count == 3)
                    {
                        return UnknownFirewall("ambiguous or excessive profile population");
                    }

                    string? name = row["Name"] as string;
                    if (name is not ("Domain" or "Private" or "Public") || profiles.ContainsKey(name))
                    {
                        return UnknownFirewall("invalid or duplicate profile identity");
                    }

                    profiles.Add(
                        name,
                        DecodeFirewallProfile(
                            name,
                            row["Enabled"] as bool?,
                            DecodeUInt32(row["DefaultInboundAction"]),
                            DecodeUInt32(row["DefaultOutboundAction"])));
                }
            }
        }
        catch (Exception error) when (error is ManagementException or COMException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
        {
            return UnknownFirewall("read-only firewall query unavailable");
        }

        return Array.AsReadOnly<string>([
            "Firewall: raw Windows profile indicators only; effective enforcement and compliance unverified.",
            profiles.GetValueOrDefault("Domain", "Domain: " + Unknown),
            profiles.GetValueOrDefault("Private", "Private: " + Unknown),
            profiles.GetValueOrDefault("Public", "Public: " + Unknown),
            "Firewall rule scope, precedence and effective enforcement: Unknown (not independently inspected).",
        ]);
    }

    /// <summary>Formats validated raw profile fields without inferring effective firewall enforcement.</summary>
    /// <param name="name">The standard profile name.</param>
    /// <param name="enabled">Raw enabled observation, when present.</param>
    /// <param name="inbound">Raw inbound action code.</param>
    /// <param name="outbound">Raw outbound action code.</param>
    /// <returns>A non-authorizing display value.</returns>
    public static string DecodeFirewallProfile(string? name, bool? enabled, uint? inbound, uint? outbound)
    {
        if (name is not ("Domain" or "Private" or "Public"))
        {
            return "Firewall profile: " + Unknown;
        }

        if (enabled is null || inbound is null or > 2 || outbound is null or > 2)
        {
            return name + ": " + Unknown;
        }

        return name + ": Enabled=" + enabled.Value.ToString(CultureInfo.InvariantCulture) +
            "; raw inbound=" + inbound.Value.ToString(CultureInfo.InvariantCulture) +
            "; raw outbound=" + outbound.Value.ToString(CultureInfo.InvariantCulture) +
            " (not a compliance or effective-enforcement verdict)";
    }

    /// <summary>Queries BitLocker volume indicators without reading volume IDs, mount points or keys.</summary>
    /// <returns>Aggregated, non-identifying, read-only indicators.</returns>
    public static IReadOnlyList<string> ReadBitLocker()
    {
        var observations = new List<(uint? Protection, uint? Conversion, uint? VolumeType)>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                new ManagementScope(@"root\CIMV2\Security\MicrosoftVolumeEncryption"),
                new ObjectQuery("SELECT ProtectionStatus,ConversionStatus,VolumeType FROM Win32_EncryptableVolume"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
            using var result = searcher.Get();
            foreach (ManagementBaseObject row in result)
            {
                using (row)
                {
                    if (observations.Count >= 64)
                    {
                        return UnknownBitLocker("too many volume observations");
                    }

                    observations.Add((
                        DecodeUInt32(row["ProtectionStatus"]),
                        DecodeUInt32(row["ConversionStatus"]),
                        DecodeUInt32(row["VolumeType"])));
                }
            }
        }
        catch (Exception error) when (error is ManagementException or COMException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
        {
            return UnknownBitLocker("read-only BitLocker query unavailable");
        }

        return Array.AsReadOnly<string>([
            "BitLocker: non-identifying volume indicators only; no recovery keys, mount points or volume IDs read.",
            SummarizeBitLocker(observations.Select(static observation => (observation.Protection, observation.Conversion))),
            SummarizeBitLockerVolumeTypes(observations.Select(static observation => observation.VolumeType)),
            "Effective disk protection, recovery-key custody and compliance: Unknown (not independently qualified).",
        ]);
    }

    /// <summary>Summarizes bounded raw volume status codes with no host identifiers.</summary>
    /// <param name="observations">The protection and conversion code pairs.</param>
    /// <returns>A conservative aggregate or explicit unknown outcome.</returns>
    public static string SummarizeBitLocker(IEnumerable<(uint? Protection, uint? Conversion)> observations)
    {
        ArgumentNullException.ThrowIfNull(observations);
        if (!BoundedReadOnlyObservationSequence.TryCapture(observations, 64, out var list) ||
            list.Length == 0 ||
            list.Any(x => x.Protection is null or > 2 || x.Conversion is null or > 5))
        {
            return "Volume indicators: " + Unknown;
        }

        int rawOn = list.Count(x => x.Protection == 1);
        int rawOff = list.Count(x => x.Protection == 0);
        int rawUnknown = list.Count(x => x.Protection == 2);
        return "Volume indicators: " + list.Length.ToString(CultureInfo.InvariantCulture) +
            "; raw protection-code 1=" + rawOn.ToString(CultureInfo.InvariantCulture) +
            "; raw protection-code 0=" + rawOff.ToString(CultureInfo.InvariantCulture) +
            "; raw protection-code 2=" + rawUnknown.ToString(CultureInfo.InvariantCulture) +
            "; raw conversion-code 0=" + list.Count(x => x.Conversion == 0).ToString(CultureInfo.InvariantCulture) +
            "; raw conversion-code 1=" + list.Count(x => x.Conversion == 1).ToString(CultureInfo.InvariantCulture) +
            "; raw conversion-code 2=" + list.Count(x => x.Conversion == 2).ToString(CultureInfo.InvariantCulture) +
            "; raw conversion-code 3=" + list.Count(x => x.Conversion == 3).ToString(CultureInfo.InvariantCulture) +
            "; raw conversion-code 4=" + list.Count(x => x.Conversion == 4).ToString(CultureInfo.InvariantCulture) +
            "; raw conversion-code 5=" + list.Count(x => x.Conversion == 5).ToString(CultureInfo.InvariantCulture) +
            " (conversion states are raw codes, not used as compliance proof).";
    }

    /// <summary>Counts three documented WMI volume-type codes without exposing volume identities.</summary>
    /// <param name="observations">Raw roles: system 0, fixed 1, removable 2.</param>
    /// <returns>Only bounded raw counts, never an encryption or compliance verdict.</returns>
    public static string SummarizeBitLockerVolumeTypes(IEnumerable<uint?> observations)
    {
        ArgumentNullException.ThrowIfNull(observations);
        if (!BoundedReadOnlyObservationSequence.TryCapture(observations, 64, out var list) ||
            list.Length == 0 ||
            list.Any(code => code is null or > 2))
        {
            return "Volume-type indicators: " + Unknown;
        }

        return "Volume-type indicators: raw type-code 0=" + list.Count(code => code == 0).ToString(CultureInfo.InvariantCulture) +
            "; raw type-code 1=" + list.Count(code => code == 1).ToString(CultureInfo.InvariantCulture) +
            "; raw type-code 2=" + list.Count(code => code == 2).ToString(CultureInfo.InvariantCulture) +
            " (cached WMI volume roles, not encryption or compliance proof).";
    }

    private static uint? DecodeUInt32(object? value) => value switch
    {
        uint number => number,
        ushort number => number,
        byte number => number,
        int number when number >= 0 => (uint)number,
        _ => null,
    };

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> UnknownFirewall(string reason) => Array.AsReadOnly<string>([
        "Firewall: raw read-only observations unavailable (" + reason + ").",
        "Domain: " + Unknown,
        "Private: " + Unknown,
        "Public: " + Unknown,
        "Firewall effective enforcement and compliance: Unknown (not independently inspected).",
    ]);

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> UnknownBitLocker(string reason) => Array.AsReadOnly<string>([
        "BitLocker: read-only volume observations unavailable (" + reason + ").",
        "Volume indicators: " + Unknown,
        "Volume-type indicators: " + Unknown,
        "Recovery key custody, volume IDs and effective protection: Unknown (not independently inspected).",
    ]);
}
