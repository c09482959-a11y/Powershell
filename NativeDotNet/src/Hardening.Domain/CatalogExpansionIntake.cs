// <copyright file="CatalogExpansionIntake.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Stages additional policy identities without replacing any original catalog data.
/// The installed catalog remains SHA-256 pinned and unaffected by this intake.
/// </summary>
public static class CatalogExpansionIntake
{
    private const int MaximumCandidateBytes = 8 * 1024 * 1024;

    // Explicit fail-closed fallbacks without the unused UTF-8 BOM-emission switch.
    private static readonly Encoding StrictUtf8 = Encoding.GetEncoding(
        "utf-8", EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);

    private static readonly JsonSerializerOptions Options = new()
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
    };

    /// <summary>Inspects untrusted JSON containing the exact embedded prefix followed by proposed records.</summary>
    /// <param name="encoded">Bounded UTF-8 JSON; no external references are fetched or trusted.</param>
    /// <returns>Only unqualified proposed records and a source-content digest.</returns>
    public static CatalogExpansionPreview Inspect(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.IsEmpty || encoded.Length > MaximumCandidateBytes)
        {
            throw new InvalidDataException("Catalog expansion input is empty or oversized.");
        }

        try
        {
            _ = StrictUtf8.GetString(encoded.Span);

            // AllowTrailingCommas=false and CommentHandling=Disallow are the
            // strict JsonDocumentOptions defaults; retain the tighter depth cap.
            using var document = JsonDocument.Parse(encoded, new JsonDocumentOptions { MaxDepth = 8 });

            var originals = Catalog.LoadEmbedded();
            if (document.RootElement.ValueKind != JsonValueKind.Array ||
                document.RootElement.GetArrayLength() <= originals.Count)
            {
                throw new InvalidDataException("Candidate must append records after the complete original catalog.");
            }

            ValidateCandidateProperties(document.RootElement);

            // JSON null is excluded by the Array-kind preflight. With no custom
            // converters, the array deserializer cannot return a null root.
            // Invalid content still fails closed through JsonException handling.
            var rows = document.RootElement.Deserialize<CatalogEntry?[]>(Options)!;
            ValidateOriginalPrefix(rows, originals);

            CatalogEntry[] pending = ValidatePendingAdditions(rows, originals);

            return new CatalogExpansionPreview(
                Convert.ToHexStringLower(SHA256.HashData(encoded.Span)),
                pending);
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException)
        {
            throw new InvalidDataException("Catalog expansion JSON is malformed.", ex);
        }
    }

    private static void ValidateCandidateProperties(JsonElement root)
    {
        foreach (var record in root.EnumerateArray())
        {
            if (record.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Candidate records must be JSON objects.");
            }

            var properties = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in record.EnumerateObject())
            {
                bool firstPropertyOccurrence = properties.Add(property.Name);
                if (!firstPropertyOccurrence)
                {
                    throw new InvalidDataException("Candidate contains duplicate record properties.");
                }
            }
        }
    }

    private static void ValidateOriginalPrefix(
        CatalogEntry?[] rows,
        IReadOnlyList<CatalogEntry> originals)
    {
        for (int index = 0; index < originals.Count; index++)
        {
            if (rows[index] is null || !Equals(rows[index], originals[index]))
            {
                throw new InvalidDataException("Candidate modified or reordered an immutable original control.");
            }
        }
    }

    private static CatalogEntry[] ValidatePendingAdditions(
        CatalogEntry?[] rows,
        IReadOnlyList<CatalogEntry> originals)
    {
        var seen = originals.Select(item => item.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var pending = new CatalogEntry[rows.Length - originals.Count];
        for (int index = originals.Count; index < rows.Length; index++)
        {
            var item = rows[index];
            if (item is null || !IsCanonicalId(item.Id) || !seen.Add(item.Id) ||
                string.IsNullOrWhiteSpace(item.Kind) ||
                string.IsNullOrWhiteSpace(item.Category) ||
                string.IsNullOrWhiteSpace(item.Topic) ||
                string.IsNullOrWhiteSpace(item.Label) ||
                item.Scope is not ("Computer" or "User") ||
                string.IsNullOrWhiteSpace(item.Key) ||
                string.IsNullOrWhiteSpace(item.Name) ||
                string.IsNullOrWhiteSpace(item.Value) ||
                string.IsNullOrWhiteSpace(item.Tier) ||
                string.IsNullOrWhiteSpace(item.Page) ||
                string.IsNullOrWhiteSpace(item.Reference) ||
                string.IsNullOrWhiteSpace(item.Evidence) ||
                item.MinBuild is not > 0)
            {
                throw new InvalidDataException("Proposed control is unidentifiable, duplicated or missing provenance.");
            }

            pending[index - originals.Count] = item;
        }

        return pending;
    }

    private static bool IsCanonicalId(string? id)
    {
        if (id is null || id.Length is < 4 or > 64)
        {
            return false;
        }

        return id.All(ch => ch is (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_');
    }
}
