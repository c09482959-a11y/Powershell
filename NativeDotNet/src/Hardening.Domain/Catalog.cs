// <copyright file="Catalog.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>Loads and validates the immutable embedded catalog and its flat record structure.</summary>
public static class Catalog
{
    /// <summary>The SHA-256 digest of the admitted original catalog bytes.</summary>
    public const string ExpectedHash = "2072a5b4a00838d8cdafcaa5694edb03925450e13f284ceadcf4742e832cfe88";
    private static readonly JsonSerializerOptions CatalogOptions = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectNullableAnnotations = true };
    private static readonly FrozenSet<string> CustomIds = new[] { "R105", "R112", "R131", "R219", "C001" }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Verifies the embedded resource digest before parsing the catalog.</summary>
    /// <returns>The validated read-only catalog.</returns>
    public static IReadOnlyList<CatalogEntry> LoadEmbedded()
    {
        using var stream = typeof(Catalog).Assembly.GetManifestResourceStream("Hardening.Catalog.json")
            ?? throw new InvalidDataException("Embedded catalog missing.");
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        var bytes = memory.ToArray();
        if (!Convert.ToHexStringLower(SHA256.HashData(bytes)).Equals(ExpectedHash, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Embedded catalog hash mismatch.");
        }

        return Parse(bytes);
    }

    /// <summary>Validates the catalog size, shape, record types, and required population.</summary>
    /// <param name="bytes">The candidate JSON bytes, optionally beginning with a UTF-8 byte-order mark.</param>
    /// <returns>The validated read-only records.</returns>
    public static IReadOnlyList<CatalogEntry> Parse(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Length > 1_000_000)
        {
            throw new InvalidDataException("Catalog size exceeds limit.");
        }

        if (bytes.Length >= 3 && bytes.Span[0] == 239 && bytes.Span[1] == 187 && bytes.Span[2] == 191)
        {
            bytes = bytes[3..];
        }

        using var document = JsonDocument.Parse(bytes);
        if (document.RootElement.ValueKind != JsonValueKind.Array || document.RootElement.GetArrayLength() != 342)
        {
            throw new InvalidDataException("Expected 342 flat catalog records.");
        }

        ValidateShape(document.RootElement);

        var records = JsonSerializer.Deserialize<CatalogEntry[]>(
            bytes.Span,
            CatalogOptions)
            ?? throw new InvalidDataException("Catalog is null.");
        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in records)
        {
            if (!IsCanonicalOriginalId(row.Id) || !ids.Add(row.Id)
                || InvalidRequiredField(row.Category) || InvalidRequiredField(row.Topic)
                || InvalidRequiredField(row.Label) || InvalidRequiredField(row.Key)
                || InvalidRequiredField(row.Name) || InvalidRequiredField(row.Page)
                || row.Kind is not ("Registry" or "Security" or "Audit" or "Local")
                || row.Scope is not ("Computer" or "User") || row.Tier is not ("Minimum" or "Medium" or "Maximal")
                || row.MinBuild is <= 0 || row.CustomOnly != CustomIds.Contains(row.Id))
            {
                throw new InvalidDataException("Invalid catalog record: " + row.Id);
            }

            if (string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
            {
                if (row.Value.StartsWith("DWORD:", StringComparison.Ordinal))
                {
                    _ = row.RegistryDword;
                }
                else if (!row.Value.StartsWith("SZ:", StringComparison.Ordinal))
                {
                    throw new InvalidDataException("Invalid registry value kind.");
                }
            }

            if (string.Equals(row.Kind, "Audit", StringComparison.Ordinal) && (!Guid.TryParse(row.Key, out _) || row.Value is not ("0" or "1" or "2" or "3")))
            {
                throw new InvalidDataException("Invalid audit record.");
            }
        }

        ValidatePopulation(records);

        return Array.AsReadOnly(records);
    }

    private static void ValidatePopulation(CatalogEntry[] records)
    {
        if (records.Where(r => string.Equals(r.Kind, "Registry", StringComparison.Ordinal)).Take(288).Count() != 287 || records.Where(r => string.Equals(r.Kind, "Security", StringComparison.Ordinal)).Take(34).Count() != 33 ||
            records.Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).Take(20).Count() != 19 || records.Where(r => string.Equals(r.Kind, "Local", StringComparison.Ordinal)).Take(4).Count() != 3 ||
            records.Where(r => r.CustomOnly).Take(6).Count() != 5)
        {
            throw new InvalidDataException("Catalog population mismatch.");
        }
    }

    private static bool IsCanonicalOriginalId(string? id) =>
        id is { Length: 4 } &&
        id[0] is 'R' or 'S' or 'A' or 'L' or 'C' &&
        id[1] is >= '0' and <= '9' &&
        id[2] is >= '0' and <= '9' &&
        id[3] is >= '0' and <= '9';

    private static bool InvalidRequiredField(string? value) =>
        string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl);

    private static void ValidateShape(JsonElement root)
    {
        foreach (var row in root.EnumerateArray())
        {
            if (row.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Expected catalog object.");
            }

            var keys = new HashSet<string>(StringComparer.Ordinal);
            if (row.EnumerateObject().Any(property => !keys.Add(property.Name)))
            {
                throw new InvalidDataException("Duplicate catalog property.");
            }
        }
    }
}
