// <copyright file="ReadOnlyCatalogInterchange.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Text.Json;

/// <summary>
/// Bounded canonical-catalog evidence exchange. Never imports policy selections,
/// host state, recovery state, credentials, favorites or authorization.
/// </summary>
public static class ReadOnlyCatalogInterchange
{
    /// <summary>The strict maximum accepted size of an offline evidence preview.</summary>
    public const int MaximumBytes = 4096;

    private const string Kind = "NativeCatalogEvidencePreview";

    /// <summary>Produces deterministic, nonauthorizing evidence of original-catalog identity.</summary>
    /// <param name="catalog">The complete original catalog in canonical order.</param>
    /// <returns>A small inert JSON document, not an importable enforcement profile.</returns>
    public static byte[] Export(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var pending = RuleQualificationRegistry.Nonqualified(catalog);
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schema = 1,
            kind = Kind,
            catalogSha256 = Catalog.ExpectedHash,
            catalogCount = catalog.Count,
            admittedCount = catalog.Count - pending.Count,
            selectedIds = Array.Empty<string>(),
            releaseAuthorized = false,
        });

        if (payload.Length > MaximumBytes)
        {
            throw new InvalidDataException("Canonical evidence preview exceeds fixed limit.");
        }

        return payload;
    }

    /// <summary>Checks a copied evidence preview without granting import or apply authority.</summary>
    /// <param name="bytes">A bounded, untrusted offline JSON payload.</param>
    /// <param name="catalog">The complete original catalog, checked against immutable metadata.</param>
    /// <returns>Non-authorizing descriptive evidence only.</returns>
    public static IReadOnlyList<string> Inspect(ReadOnlyMemory<byte> bytes, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        var pending = RuleQualificationRegistry.Nonqualified(catalog);
        int total = catalog.Count;
        int admitted = total - pending.Count;
        if (bytes.Length == 0 || bytes.Length > MaximumBytes)
        {
            throw new InvalidDataException("Unsupported offline evidence size.");
        }

        try
        {
            using JsonDocument document = JsonDocument.Parse(
                bytes,
                new JsonDocumentOptions { MaxDepth = 8, AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow });
            ValidateCanonicalShape(document.RootElement, total, admitted);

            return Array.AsReadOnly<string>([
                "Copied native catalog evidence: exact original catalog SHA-256 verified.",
                "Control references=" + total.ToString(System.Globalization.CultureInfo.InvariantCulture) +
                    "; admitted=" + admitted.ToString(System.Globalization.CultureInfo.InvariantCulture) + ".",
                "No imported selections, host configuration, restore permit, saved favorite or Windows policy action is authorized.",
            ]);
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Malformed or unsupported offline evidence JSON.", error);
        }
        catch (InvalidOperationException error)
        {
            throw new InvalidDataException("Invalid offline evidence value type.", error);
        }
        catch (FormatException error)
        {
            throw new InvalidDataException("Invalid offline evidence field encoding.", error);
        }
    }

    private static void ValidateCanonicalShape(JsonElement root, int expectedTotal, int expectedAdmitted)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Evidence document is not an object.");
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty property in root.EnumerateObject())
        {
            bool firstPropertyOccurrence = names.Add(property.Name);
            if (!firstPropertyOccurrence)
            {
                throw new InvalidDataException("Duplicate evidence field.");
            }
        }

        if (names.Count != 7 ||
            !names.SetEquals([
                "schema", "kind", "catalogSha256", "catalogCount",
                "admittedCount", "selectedIds", "releaseAuthorized",
            ]))
        {
            throw new InvalidDataException("Missing or unsupported evidence field.");
        }

        if (!root.GetProperty("schema").TryGetInt32(out int schema) || schema != 1 ||
            !string.Equals(root.GetProperty("kind").GetString(), Kind, StringComparison.Ordinal) ||
            !string.Equals(root.GetProperty("catalogSha256").GetString(), Catalog.ExpectedHash, StringComparison.Ordinal) ||
            !root.GetProperty("catalogCount").TryGetInt32(out int total) || total != expectedTotal ||
            !root.GetProperty("admittedCount").TryGetInt32(out int admitted) || admitted != expectedAdmitted ||
            root.GetProperty("selectedIds").ValueKind != JsonValueKind.Array ||
            root.GetProperty("selectedIds").GetArrayLength() != 0 ||
            root.GetProperty("releaseAuthorized").ValueKind != JsonValueKind.False)
        {
            throw new InvalidDataException("Untrusted or noncanonical evidence preview.");
        }
    }
}
