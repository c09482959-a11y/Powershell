// <copyright file="SecurityInf.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers;
using System.Globalization;
using System.Text;

/// <summary>Represents inspected security INF assignments.</summary>
public sealed class SecurityInf
{
    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Parses section-qualified assignments from the supplied security INF text.</summary>
    /// <param name="text">The INF document text.</param>
    /// <returns>The parsed security INF representation.</returns>
    public static SecurityInf Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > 2_000_000)
        {
            throw new InvalidDataException("Oversized security INF.");
        }

        var result = new SecurityInf();
        string? section = null;
        bool firstLine = true;
        using var reader = new StringReader(text);
        while (reader.ReadLine() is { } input)
        {
            var raw = firstLine && input.StartsWith('\uFEFF') ? input[1..] : input;
            firstLine = false;
            if (ContainsUnqualifiedCharacters(raw, allowTabs: true))
            {
                throw new InvalidDataException("Embedded control or formatting character in security INF.");
            }

            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim();
                if (section.Length == 0)
                {
                    throw new InvalidDataException("Empty INF section.");
                }

                continue;
            }

            int separator = line.IndexOf('=', StringComparison.Ordinal);
            if (section is null || separator <= 0)
            {
                throw new InvalidDataException("Malformed INF assignment.");
            }

            var name = line[..separator].Trim();
            var value = line[(separator + 1)..].Trim();
            if (name.Length == 0 || !result._values.TryAdd(section + "\0" + name, value))
            {
                throw new InvalidDataException("Duplicate or empty INF assignment.");
            }
        }

        return result;
    }

    /// <summary>Observes a recorded section-qualified assignment.</summary>
    /// <param name="section">The INF section name.</param>
    /// <param name="name">The assignment name.</param>
    /// <returns>The assignment observation.</returns>
    public PolicyObservation Observe(string section, string name)
    {
        if (InvalidLookupIdentity(section) || InvalidLookupIdentity(name))
        {
            return new(Display: "Unknown — malformed security INF lookup identity", Known: false);
        }

        return this._values.TryGetValue(section + "\0" + name, out var value)
            ? new(value, Known: true)
            : new("Not configured", Known: true);
    }

    private static bool InvalidLookupIdentity(string? text) =>
        string.IsNullOrWhiteSpace(text) || ContainsUnqualifiedCharacters(text, allowTabs: false);

    private static bool ContainsUnqualifiedCharacters(string value, bool allowTabs)
    {
        ReadOnlySpan<char> remaining = value.AsSpan();
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var scalar, out int consumed) != OperationStatus.Done)
            {
                return true;
            }

            var category = Rune.GetUnicodeCategory(scalar);
            if ((category == UnicodeCategory.Control && (!allowTabs || scalar.Value != 9)) ||
                category is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                return true;
            }

            remaining = remaining[consumed..];
        }

        return false;
    }
}