// <copyright file="CatalogNavigation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Desktop;

using Hardening.Domain;

/// <summary>Maps catalog topics and categories to the reference navigation groups.</summary>
internal static class CatalogNavigation
{
    /// <summary>Selects the display group using the catalog topic and category.</summary>
    /// <param name="row">The catalog entry to group.</param>
    /// <returns>The navigation group name.</returns>
    internal static string Group(CatalogEntry row)
    {
        if (row.Topic is "Exploit protection" or "Font providers" or "Font mitigation")
        {
            return "Exploit Protection";
        }

        if (row.Topic.StartsWith("BitLocker", StringComparison.Ordinal))
        {
            return "BitLocker";
        }

        if (string.Equals(row.Topic, "User rights", StringComparison.Ordinal))
        {
            return "User Rights";
        }

        if (string.Equals(row.Topic, "Printers", StringComparison.Ordinal))
        {
            return "Printing";
        }

        if (row.Topic is "Installer" or "SmartScreen")
        {
            return "Application Control";
        }

        if (string.Equals(row.Category, "Defender and attack prevention", StringComparison.Ordinal))
        {
            return "Microsoft Defender";
        }

        if (string.Equals(row.Category, "Identity and credentials", StringComparison.Ordinal))
        {
            return "Identity & Credentials";
        }

        if (row.Category is "Networking and remote access" or "Network security")
        {
            return "Network Security";
        }

        if (string.Equals(row.Category, "Logging and auditing", StringComparison.Ordinal))
        {
            return "Auditing";
        }

        if (string.Equals(row.Category, "Software and system management", StringComparison.Ordinal))
        {
            return "System Hardening";
        }

        return "Windows Settings";
    }
}