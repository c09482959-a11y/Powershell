// <copyright file="ReadOnlyApplicationControlReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>
/// Combines original App Control status, bounded candidate inventories and
/// the Code Integrity channel capacity without granting policy authority.
/// </summary>
public static class ReadOnlyApplicationControlReport
{
    /// <summary>Returns a nonauthorizing native App Control report; all three sources are read-only.</summary>
    /// <returns>Ordered observations with no effective-enforcement or compliance assertion.</returns>
    public static IReadOnlyList<string> Read() => Array.AsReadOnly<string>(
    [
        .. ReadinessProbes.ReadApplicationControl(),
        .. ReadOnlyApplicationControlInventory.Read(),
        ReadOnlyCodeIntegrityLogCapacity.Read(),
    ]);
}
