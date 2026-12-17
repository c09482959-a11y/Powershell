// <copyright file="RegistryReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Security;
using System.Security.Principal;
using Hardening.Domain;
using Microsoft.Win32;

/// <summary>Provides read-only registry observations and supported value formatting.</summary>
public static class RegistryReader
{
    private static readonly IReadOnlyDictionary<string, CatalogEntry> AdmittedRegistryById =
        Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
            .ToDictionary(row => row.Id, StringComparer.Ordinal);

    /// <summary>Reads the catalog entry from the applicable registry scope without writing values.</summary>
    /// <param name="row">The catalog entry to observe.</param>
    /// <returns>The observation, including whether its value is known.</returns>
    public static RegistryObservation Observe(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
        {
            return new("Not implemented", Known: false);
        }

        if (row.Scope is not ("Computer" or "User"))
        {
            return new(Display: "Unknown - unsupported registry scope", Known: false);
        }

        if (string.IsNullOrEmpty(row.Id) || !AdmittedRegistryById.TryGetValue(row.Id, out var admitted) || !Equals(row, admitted))
        {
            return new("Unknown - unadmitted registry control", Known: false);
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (string.Equals(row.Scope, "User", StringComparison.Ordinal) && (identity.IsSystem || identity.User is null || identity.User.IsWellKnown(WellKnownSidType.LocalServiceSid) || identity.User.IsWellKnown(WellKnownSidType.NetworkServiceSid)))
            {
                return new("Interactive user identity unavailable", Known: false);
            }

            using var hive = RegistryKey.OpenBaseKey(string.Equals(row.Scope, "Computer", StringComparison.Ordinal) ? RegistryHive.LocalMachine : RegistryHive.CurrentUser, RegistryView.Registry64);
            using var key = hive.OpenSubKey(row.Key, writable: false);
            if (key is null || !key.GetValueNames().Contains(row.Name, StringComparer.OrdinalIgnoreCase))
            {
                return new("Not present", Known: true);
            }

            var kind = key.GetValueKind(row.Name);
            var raw = key.GetValue(row.Name, defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return new(Format(kind, raw), Known: true);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException or ArgumentException or InvalidDataException)
        {
            return new("Unknown / unreadable: " + ex.Message, Known: false);
        }
    }

    /// <summary>Formats a supported registry value using its recorded kind.</summary>
    /// <param name="kind">The registry value kind.</param>
    /// <param name="raw">The observed raw value.</param>
    /// <returns>The formatted value text.</returns>
    public static string Format(RegistryValueKind kind, object? raw) => (kind, raw) switch
    {
        (RegistryValueKind.DWord, int v) => "DWORD:" + unchecked((uint)v).ToString(CultureInfo.InvariantCulture),
        (RegistryValueKind.QWord, long v) => "QWORD:" + unchecked((ulong)v).ToString(CultureInfo.InvariantCulture),
        (RegistryValueKind.String, string v) => "SZ:" + v,
        (RegistryValueKind.ExpandString, string v) => "EXSZ:" + v,
        (RegistryValueKind.MultiString, string[] v) => "MULTI_SZ:" + string.Join(',', v),
        (RegistryValueKind.Binary, byte[] v) => "BINARY:" + Convert.ToHexString(v),
        _ => throw new InvalidDataException("Unsupported or inconsistent registry type."),
    };
}
