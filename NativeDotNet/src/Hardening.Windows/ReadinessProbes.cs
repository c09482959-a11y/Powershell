// <copyright file="ReadinessProbes.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Management;
using System.Runtime.InteropServices;

/// <summary>Collects selected read-only Windows readiness observations.</summary>
public static class ReadinessProbes
{
    private static readonly string[] ProbeFields0 = { "Caption", "BuildNumber", "OSArchitecture" };
    private static readonly string[] ProbeFields1 = { "PartOfDomain", "HypervisorPresent" };
    private static readonly string[] ProbeFields2 = { "AntivirusEnabled", "RealTimeProtectionEnabled", "IsTamperProtected" };
    private static readonly string[] ProbeFields3 = { "IsEnabled_InitialValue", "IsActivated_InitialValue", "IsOwned_InitialValue" };
    private static readonly string[] ProbeFields4 = { "VirtualizationBasedSecurityStatus", "CodeIntegrityPolicyEnforcementStatus", "UsermodeCodeIntegrityPolicyEnforcementStatus" };
    private static readonly string[] ProbeFields5 = { "EnableControlledFolderAccess" };

    // Read-only, fixed queries. Do not return account names, domain names or secrets.
    private static string Query(string label, string scope, string query, string[] fields)
    {
        try
        {
            using var search = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query),
                new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(5), ReturnImmediately = true });
            using var results = search.Get();
            var values = new List<string>();
            foreach (ManagementObject row in results)
            {
                using (row)
                {
                    if (values.Count != 0)
                    {
                        return label + ": Unknown (ambiguous query)";
                    }

                    foreach (var field in fields)
                    {
                        var raw = row[field];
                        if (raw is null)
                        {
                            values.Add(field + "=Unknown");
                            continue;
                        }

                        if (raw is not (string or bool or uint or int or ushort or byte))
                        {
                            return label + ": Unknown (unsupported response)";
                        }

                        var value = Convert.ToString(raw, System.Globalization.CultureInfo.InvariantCulture) ?? "Unknown";
                        if (value.Length > 200 || value.Any(char.IsControl))
                        {
                            return label + ": Unknown (invalid response)";
                        }

                        values.Add(field + "=" + value);
                    }
                }
            }

            return label + ": " + (values.Count == 0 ? "Unknown (no result)" : string.Join("; ", values));
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException or System.Security.SecurityException or InvalidOperationException)
        {
            return label + ": Unknown (probe unavailable)";
        }
    }

    /// <summary>Reads the fixed readiness observations and reports unavailable results as unknown.</summary>
    /// <returns>The read-only collection of observation lines.</returns>
    public static IReadOnlyList<string> Read()
    {
        return Array.AsReadOnly(new[]
        {
            Query("Windows edition/build", @"root\cimv2", "SELECT Caption,BuildNumber,OSArchitecture FROM Win32_OperatingSystem", ProbeFields0),
            Query("Domain and virtualization", @"root\cimv2", "SELECT PartOfDomain,HypervisorPresent FROM Win32_ComputerSystem", ProbeFields1),
            Query("Defender health", @"root\Microsoft\Windows\Defender", "SELECT AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected FROM MSFT_MpComputerStatus", ProbeFields2),
            Query("TPM initial state", @"root\CIMV2\Security\MicrosoftTpm", "SELECT IsEnabled_InitialValue,IsActivated_InitialValue,IsOwned_InitialValue FROM Win32_Tpm", ProbeFields3),
            Query("Virtualization-based security", @"root\Microsoft\Windows\DeviceGuard", "SELECT VirtualizationBasedSecurityStatus,CodeIntegrityPolicyEnforcementStatus,UsermodeCodeIntegrityPolicyEnforcementStatus FROM Win32_DeviceGuard", ProbeFields4),
            Query("Defender controlled folder access", @"root\Microsoft\Windows\Defender", "SELECT EnableControlledFolderAccess FROM MSFT_MpPreference", ProbeFields5),
            "SMB1 client: " + LocalFeatureReader.ReadSmb().Display,
            "NetBIOS: " + LocalFeatureReader.ReadNetbios().Display,
            "WPAD: " + HostsObservation.Read().Display,
        });
    }
}