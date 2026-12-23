// <copyright file="ReadOnlySecureBootFirmwareObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Runtime.InteropServices;

/// <summary>Reads a fixed UEFI firmware variable without editing firmware or claiming compliance.</summary>
public static class ReadOnlySecureBootFirmwareObservation
{
    private const string EfiGlobal = "{8be4df61-93ca-11d2-aa0d-00e098032b8c}";
    private const string Unknown = "Secure Boot firmware flag: Unknown (unavailable, ambiguous or malformed).";

    /// <summary>Reads only the fixed, one-byte UEFI SecureBoot variable.</summary>
    /// <returns>Raw firmware state or Unknown; not a policy admission.</returns>
    public static string Read()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Unknown;
        }

        try
        {
            byte[] buffer = new byte[1];
            uint count = GetFirmwareEnvironmentVariable("SecureBoot", EfiGlobal, buffer, 1);
            return Decode(count, count == 1 ? buffer[0] : null);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException or
            BadImageFormatException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Unknown;
        }
    }

    /// <summary>Rejects missing, excess and invalid native results; never converts a read failure to false.</summary>
    /// <param name="bytesRead">The native API returned byte count.</param>
    /// <param name="flag">The captured raw value, if present.</param>
    /// <returns>Non-authorizing source-only indicator or Unknown.</returns>
    public static string Decode(uint bytesRead, byte? flag) => (bytesRead, flag) switch
    {
        (1, 0) => "Secure Boot firmware flag: raw SecureBoot=0 (not independently verified enforcement or compliance).",
        (1, 1) => "Secure Boot firmware flag: raw SecureBoot=1 (not independently verified enforcement or compliance).",
        _ => Unknown,
    };

    [DllImport(
        "kernel32.dll",
        EntryPoint = "GetFirmwareEnvironmentVariableW",
        ExactSpelling = true,
        CharSet = CharSet.Unicode,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetFirmwareEnvironmentVariable(
        string name, string guid, [Out] byte[] buffer, uint length);
}
