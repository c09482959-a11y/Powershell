// <copyright file="SecurityPrincipalPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Globalization;

// Syntax-only admission: no account lookup or restoration authorization.

/// <summary>Inspects the syntax of explicitly recorded security principal identifiers without resolving accounts.</summary>
internal static class SecurityPrincipalPrior
{
    /// <summary>Checks whether the input contains explicitly recorded, distinct identifier representations.</summary>
    /// <param name="text">The recorded principal text.</param>
    /// <returns>Whether the syntax and uniqueness checks pass.</returns>
    public static bool HasExplicitUniqueSids(string text)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var part in text.Split(','))
        {
            var token = part.Trim();
            if (!token.StartsWith("*S-1-", StringComparison.Ordinal))
            {
                return false;
            }

            var fields = token[5..].Split('-');
            if (fields.Length is < 2 or > 16 || !ulong.TryParse(fields[0], NumberStyles.None, CultureInfo.InvariantCulture, out var authority) || authority > 281474976710655UL)
            {
                return false;
            }

            var canonical = new List<string> { authority.ToString(CultureInfo.InvariantCulture) };
            foreach (var field in fields.Skip(1))
            {
                if (!uint.TryParse(field, NumberStyles.None, CultureInfo.InvariantCulture, out var sub))
                {
                    return false;
                }

                canonical.Add(sub.ToString(CultureInfo.InvariantCulture));
            }

            if (!seen.Add(string.Join('-', canonical)))
            {
                return false;
            }
        }

        return seen.Count > 0;
    }
}