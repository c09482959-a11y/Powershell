// <copyright file="AuditPolicyReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Runtime.InteropServices;
using Hardening.Domain;

/// <summary>Provides read-only observations of system audit subcategory policy.</summary>
public static class AuditPolicyReader
{
    [StructLayout(LayoutKind.Sequential)]
    private struct AuditInformation
    {
        public Guid Subcategory;
        public uint Flags;
        public Guid Category;
    }

    private static readonly IReadOnlyDictionary<string, CatalogEntry> AdmittedAuditById =
        Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Audit", StringComparison.Ordinal))
            .ToDictionary(row => row.Id, StringComparer.Ordinal);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool AuditQuerySystemPolicy(in Guid subcategory, uint count, out nint policy);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern void AuditFree(nint buffer);

    /// <summary>Interprets supported audit-policy flags.</summary>
    /// <param name="flags">The reported audit-policy flags.</param>
    /// <returns>The decoded observation or an unknown result for ambiguous flags.</returns>
    public static PolicyObservation Decode(uint flags) => flags switch
    {
        1 or 2 or 3 => new(flags.ToString(CultureInfo.InvariantCulture), Known: true),
        4 => new("0", Known: true),
        0 => new(AuditReportReader.ZeroFlagMessage, Known: false),
        _ => new("Unknown - ambiguous audit flags", Known: false),
    };

    /// <summary>Queries the audit policy for the catalog subcategory without modifying it.</summary>
    /// <param name="row">The catalog entry to observe.</param>
    /// <returns>The audit policy observation.</returns>
    public static PolicyObservation Observe(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!string.Equals(row.Kind, "Audit", StringComparison.Ordinal) || !Guid.TryParse(row.Key, out var id))
        {
            return new("Unknown - not an audit control", Known: false);
        }

        if (!string.Equals(row.Scope, "Computer", StringComparison.Ordinal))
        {
            return new(Display: "Unknown - unsupported audit scope", Known: false);
        }

        if (string.IsNullOrEmpty(row.Id) || !AdmittedAuditById.TryGetValue(row.Id, out var admitted) || !Equals(row, admitted))
        {
            return new("Unknown - unadmitted audit control", Known: false);
        }

        nint buffer = nint.Zero;
        try
        {
            if (!AuditQuerySystemPolicy(in id, 1, out buffer))
            {
                return new("Unknown - audit query error " + Marshal.GetLastPInvokeError().ToString(CultureInfo.InvariantCulture), Known: false);
            }

            if (buffer == nint.Zero)
            {
                return new("Unknown - empty audit query response", Known: false);
            }

            var result = Marshal.PtrToStructure<AuditInformation>(buffer);
            return result.Subcategory == id ? Decode(result.Flags) : new("Unknown - mismatched audit subcategory", Known: false);
        }
        finally
        {
            if (buffer != nint.Zero)
            {
                AuditFree(buffer);
            }
        }
    }
}