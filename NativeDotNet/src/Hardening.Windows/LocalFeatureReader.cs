// <copyright file="LocalFeatureReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;

/// <summary>Provides read-only observations of supported local feature and adapter states.</summary>
public static class LocalFeatureReader
{
    private static readonly Lock DismLock = new();

    /// <summary>Interprets a reported feature state.</summary>
    /// <param name="state">The reported feature state code.</param>
    /// <returns>The feature observation.</returns>
    public static PolicyObservation DecodeFeature(int state) => state switch
    {
        0 => new("Absent", Known: true),
        2 => new("Disabled", Known: true),
        3 => new("DisabledWithPayloadRemoved", Known: true),
        4 => new("Enabled", Known: true),
        1 => Unknown("disable pending"),
        5 => Unknown("enable pending"),
        _ => Unknown("unsupported DISM state " + state.ToString(CultureInfo.InvariantCulture)),
    };

    /// <summary>Queries the SMB client feature state without changing it.</summary>
    /// <returns>The feature observation or an unknown result.</returns>
    public static PolicyObservation ReadSmb()
    {
        lock (DismLock)
        {
            bool initialized = false, opened = false;
            uint session = 0;
            nint features = nint.Zero;
            try
            {
                int status = DismInitialize(0, logFile: null, scratchDirectory: null);
                if (status != 0)
                {
                    return Unknown("DISM initialize " + status.ToString("X8", CultureInfo.InvariantCulture));
                }

                initialized = true;
                status = DismOpenSession("DISM_{53BFAE52-B167-4E2F-A258-0A37B57FF845}", windowsDirectory: null, systemDrive: null, out session);
                if (status != 0)
                {
                    return Unknown("DISM open " + status.ToString("X8", CultureInfo.InvariantCulture));
                }

                opened = true;
                status = DismGetFeatureInfo(session, "SMB1Protocol-Client", identifier: null, 0, out features);
                if (status != 0 || features == nint.Zero)
                {
                    return Unknown("DISM feature query " + status.ToString("X8", CultureInfo.InvariantCulture));
                }

                var feature = Marshal.PtrToStructure<DismFeature>(features);
                return DecodeFeature(feature.State);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
            {
                return Unknown("DISM API unavailable");
            }
            finally
            {
                if (features != nint.Zero)
                {
                    _ = DismDelete(features);
                }

                if (opened)
                {
                    _ = DismCloseSession(session);
                }

                if (initialized)
                {
                    _ = DismShutdown();
                }
            }
        }
    }

    /// <summary>Summarizes the NetBIOS options of the supplied adapter observations.</summary>
    /// <param name="adapters">The adapter observations.</param>
    /// <returns>The aggregate observation or an unknown result.</returns>
    public static PolicyObservation SummarizeAdapters(IEnumerable<AdapterOption> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        const int MaximumEligibleAdapters = 64;
        if (!BoundedReadOnlyObservationSequence.TryCapture(adapters, MaximumEligibleAdapters, out AdapterOption[] list))
        {
            return Unknown("adapter observations unavailable or excessive");
        }

        if (list.Length == 0)
        {
            return Unknown("no eligible IP-enabled adapters");
        }

        var identities = new HashSet<Guid>();
        int enabled = 0;
        foreach (AdapterOption adapter in list)
        {
            if (adapter is null || adapter.Id == Guid.Empty || adapter.Option > 2 || !identities.Add(adapter.Id))
            {
                return Unknown("invalid or duplicate adapter snapshot");
            }

            if (adapter.Option != 2)
            {
                enabled++;
            }
        }

        return enabled == 0
            ? new(string.Create(CultureInfo.CurrentCulture, $"Disabled ({list.Length} adapters)"), Known: true)
            : new(string.Create(CultureInfo.CurrentCulture, $"Not disabled ({enabled}/{list.Length})"), Known: true);
    }

    /// <summary>Decodes one adapter response without discarding incomplete or invalid records.</summary>
    /// <param name="id">The reported adapter identifier.</param>
    /// <param name="option">The reported NetBIOS configuration option.</param>
    /// <returns>The validated adapter, or null when any response field is unqualified.</returns>
    public static AdapterOption? DecodeAdapter(object? id, object? option)
    {
        if (id is not string value || !Guid.TryParse(value, out var guid) || guid == Guid.Empty ||
            option is not uint n || n > 2)
        {
            return null;
        }

        return new AdapterOption(guid, n);
    }

    /// <summary>Reads the NetBIOS options of eligible adapters without modifying them.</summary>
    /// <returns>The aggregate adapter observation.</returns>
    public static PolicyObservation ReadNetbios()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                new ManagementScope(@"root\cimv2"),
                new ObjectQuery("SELECT SettingID,TcpipNetbiosOptions FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE"),
                new EnumerationOptions { Timeout = TimeSpan.FromSeconds(10), ReturnImmediately = true });
            using var results = searcher.Get();
            var adapters = new List<AdapterOption>();
            foreach (ManagementBaseObject row in results)
            {
                using (row)
                {
                    var adapter = DecodeAdapter(row["SettingID"], row["TcpipNetbiosOptions"]);
                    if (adapter is null)
                    {
                        return Unknown("incomplete or invalid adapter response");
                    }

                    // Do not accumulate arbitrarily many WMI adapter observations.
                    if (adapters.Count >= 64)
                    {
                        return Unknown("too many eligible IP-enabled adapters");
                    }

                    adapters.Add(adapter);
                }
            }

            return SummarizeAdapters(adapters);
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or COMException or System.Security.SecurityException)
        {
            return Unknown("adapter query unavailable");
        }
    }

    private static PolicyObservation Unknown(string reason) => new("Unknown - " + reason, Known: false);

    [DllImport("DismApi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DismInitialize(int logLevel, string? logFile, string? scratchDirectory);

    [DllImport("DismApi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DismOpenSession(string imagePath, string? windowsDirectory, string? systemDrive, out uint session);

    [DllImport("DismApi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DismGetFeatureInfo(uint session, string featureName, string? identifier, int packageIdentifier, out nint features);

    [DllImport("DismApi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DismDelete(nint structure);

    [DllImport("DismApi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DismCloseSession(uint session);

    [DllImport("DismApi.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DismShutdown();

    [StructLayout(LayoutKind.Sequential)]
    private struct DismFeature
    {
        public nint Name;
        public int State;
    }
}
