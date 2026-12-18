// <copyright file="RegistrySnapshotDecoder.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Globalization;
using System.Text;
using System.Xml.Linq;

/// <summary>Decodes supported legacy registry snapshot representations for inspection.</summary>
internal static class RegistrySnapshotDecoder
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/powershell/2004/04";

    /// <summary>Inspects a recorded registry snapshot element.</summary>
    /// <param name="live">The recorded snapshot element.</param>
    /// <returns>The decoded inspection representation.</returns>
    public static RegistrySnapshotValue Decode(XElement live)
    {
        var fields = new Dictionary<string, XElement>(StringComparer.Ordinal);
        var dict = LegacyXmlShape.RequireOne(live.Elements(Ns + "DCT"), "Missing live dictionary.");
        foreach (var entry in dict.Elements())
        {
            var kv = entry.Elements().ToArray();
            if (entry.Name != Ns + "En" || kv.Length != 2 || kv[0].Name != Ns + "S" || kv[0].HasElements ||
!string.Equals((string?)kv[0].Attribute("N"), "Key", StringComparison.Ordinal) || !string.Equals((string?)kv[1].Attribute("N"), "Value", StringComparison.Ordinal) ||
                !fields.TryAdd(kv[0].Value, kv[1]))
            {
                throw new InvalidDataException("Invalid snapshot dictionary.");
            }
        }

        if (fields.Count != 3 || !fields.TryGetValue("Exists", out var exists) || !fields.TryGetValue("Kind", out var kind) || !fields.TryGetValue("Value", out var value) ||
            exists.Name != Ns + "B" || exists.HasElements)
        {
            throw new InvalidDataException("Invalid snapshot fields.");
        }

        bool present = exists.Value switch { "true" => true, "false" => false, _ => throw new InvalidDataException("Invalid snapshot presence.") };
        if (!present)
        {
            if (kind.Name != Ns + "Nil" || value.Name != Ns + "Nil" || kind.HasElements || value.HasElements || kind.Value.Length != 0 || value.Value.Length != 0)
            {
                throw new InvalidDataException("Absent snapshot contains a value.");
            }

            return new(Exists: false, Kind: null, Value: null);
        }

        if (kind.Name != Ns + "S" || kind.HasElements)
        {
            throw new InvalidDataException("Unsupported snapshot representation.");
        }

        if (string.Equals(kind.Value, "MultiString", StringComparison.Ordinal))
        {
            return new(Exists: true, kind.Value, Value: null, DecodeMultiString(value));
        }

        if (value.HasElements)
        {
            throw new InvalidDataException("Unsupported scalar representation.");
        }

        string raw = value.Value;
        string decoded = kind.Value switch
        {
            "DWord" when value.Name == Ns + "I32" && int.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var d) => unchecked((uint)d).ToString(CultureInfo.InvariantCulture),
            "QWord" when value.Name == Ns + "I64" && long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var q) => unchecked((ulong)q).ToString(CultureInfo.InvariantCulture),
            "String" or "ExpandString" when value.Name == Ns + "S" => DecodeString(raw),
            "Binary" when value.Name == Ns + "BA" => DecodeBinary(raw),
            _ => throw new InvalidDataException("Unqualified snapshot kind, reference or CLIXML encoding."),
        };
        return new(Exists: true, kind.Value, decoded);
    }

    // Single-pass CLIXML code-unit unescaping. An escaped underscore is not decoded twice.

    /// <summary>Decodes supported escaped string content in a single pass.</summary>
    /// <param name="raw">The encoded string content.</param>
    /// <returns>The validated decoded string.</returns>
    internal static string DecodeString(string raw)
    {
        var result = new StringBuilder(raw.Length);
        int i = 0;
        while (i < raw.Length)
        {
            if (raw[i] == '_' && i + 6 < raw.Length && raw[i + 1] == 'x' && raw[i + 6] == '_' &&
                ushort.TryParse(raw.AsSpan(i + 2, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code))
            {
                result.Append((char)code);
                i += 7;
            }
            else
            {
                result.Append(raw[i]);
                i++;
            }
        }

        var value = result.ToString();
        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new InvalidDataException("Embedded NUL is not a qualified registry string.");
        }

        int position = 0;
        while (position < value.Length)
        {
            if (char.IsHighSurrogate(value[position]))
            {
                if (position + 1 >= value.Length || !char.IsLowSurrogate(value[position + 1]))
                {
                    throw new InvalidDataException("Unpaired UTF-16 surrogate.");
                }

                position += 2;
            }
            else if (char.IsLowSurrogate(value[position]))
            {
                throw new InvalidDataException("Unpaired UTF-16 surrogate.");
            }
            else
            {
                position++;
            }
        }

        return value;
    }

    private static System.Collections.ObjectModel.ReadOnlyCollection<string> DecodeMultiString(XElement value)
    {
        if (value.Name != Ns + "Obj")
        {
            throw new InvalidDataException("Expected multi-string object.");
        }

        var list = LegacyXmlShape.RequireOne(value.Elements(Ns + "LST"), "Missing multi-string list.");
        if (value.Elements().Any(element => element.Name != Ns + "LST" && element.Name != Ns + "TN" && element.Name != Ns + "TNRef"))
        {
            throw new InvalidDataException("Unsupported multi-string metadata.");
        }

        var items = new List<string>();
        foreach (var item in list.Elements())
        {
            if (items.Count >= 65536)
            {
                throw new InvalidDataException("Oversized multi-string.");
            }

            if (item.Name != Ns + "S" || item.HasElements)
            {
                throw new InvalidDataException("Unsupported multi-string member.");
            }

            items.Add(DecodeString(item.Value));
        }

        return Array.AsReadOnly(items.ToArray());
    }

    private static string DecodeBinary(string raw)
    {
        try
        {
            return Convert.ToHexString(Convert.FromBase64String(raw));
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException("Invalid binary snapshot encoding.", ex);
        }
    }
}
