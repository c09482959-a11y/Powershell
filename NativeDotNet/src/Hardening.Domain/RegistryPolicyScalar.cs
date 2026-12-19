// <copyright file="RegistryPolicyScalar.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Globalization;

// Numeric policy representations are interpreted within the actual registry width.

/// <summary>Interprets numeric registry policy representations within their specified width.</summary>
public static class RegistryPolicyScalar
{
    /// <summary>Parses invariant decimal or hexadecimal text and checks the requested registry width.</summary>
    /// <param name="value">The numeric text without a registry type prefix.</param>
    /// <param name="bits">The supported width, 32 or 64 bits.</param>
    /// <param name="number">The parsed numeric result when the method returns true.</param>
    /// <returns>Whether parsing and the width check succeeded.</returns>
    public static bool TryUnsigned(string value, int bits, out ulong number)
    {
        number = 0;
        if (bits is not (32 or 64))
        {
            return false;
        }

        var text = value.AsSpan();
        var style = NumberStyles.None;
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            text = text[2..];
            style = NumberStyles.AllowHexSpecifier;
        }

        if (!ulong.TryParse(text, style, CultureInfo.InvariantCulture, out ulong parsed) ||
            (bits == 32 && parsed > uint.MaxValue))
        {
            return false;
        }

        number = parsed;
        return true;
    }
}