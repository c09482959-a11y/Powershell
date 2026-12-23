// <copyright file="BaselinePreviewNormalizer.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Text.Json;

/// <summary>Strict, offline parser for normalized baseline review candidates only.</summary>
public static class BaselinePreviewNormalizer
{
    private const int MaxDocumentBytes = 2_000_000;
    private const int MaxRows = 2_000;
    private const string Format = "windows-hardening.normalized-baseline/1";
    private static readonly HashSet<string> RootKeys = new(StringComparer.Ordinal)
    {
        "format", "source", "version", "sourceSha256", "rules",
    };

    private static readonly HashSet<string> RowKeys = new(StringComparer.Ordinal)
    {
        "ruleId", "localId", "scope", "desiredValue", "sourceReference",
    };

    /// <summary>Parses bounded normalized JSON without consulting or modifying Windows policies.</summary>
    /// <param name="bytes">Untrusted normalized JSON, not an official baseline format.</param>
    /// <returns>Explicit, fail-closed inventory with no approved mappings.</returns>
    public static BaselineImportPreview Parse(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.Length is <= 0 or > MaxDocumentBytes)
        {
            throw new InvalidDataException("Normalized baseline exceeds safe input bounds.");
        }

        if (bytes.Length >= 3 && bytes.Span[0] == 239 && bytes.Span[1] == 187 && bytes.Span[2] == 191)
        {
            bytes = bytes[3..];
        }

        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
            return ParseDocument(document.RootElement);
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("Invalid normalized baseline JSON.", exception);
        }
    }

    private static BaselineImportPreview ParseDocument(JsonElement root)
    {
        RequireObject(root, RootKeys);
        if (!string.Equals(RequireText(root, "format", 80), Format, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Unknown normalized baseline contract.");
        }

        var source = RequireText(root, "source", 30);
        if (source is not ("ASD" or "Microsoft" or "CIS" or "STIG"))
        {
            throw new InvalidDataException("Unrecognized source family.");
        }

        var version = RequireText(root, "version", 100);
        var claimedHash = RequireText(root, "sourceSha256", 64);
        if (claimedHash.Length != 64 || !claimedHash.All(IsLowerHex))
        {
            throw new InvalidDataException("Source provenance must carry a lowercase SHA-256 digest.");
        }

        var items = ReadRows(root);
        MarkConflicts(items);
        return new BaselineImportPreview(
            source,
            version,
            claimedHash,
            Array.AsReadOnly(items.ToArray()),
            items.Count(row => string.Equals(row.Disposition, "Tentative", StringComparison.Ordinal)),
            items.Count(row => row.Disposition is "Unmapped" or "UnknownLocalId" or "ScopeMismatch"),
            items.Count(row => string.Equals(row.Disposition, "Conflict", StringComparison.Ordinal)),
            SourceIndependentlyVerified: false,
            MayApply: false);
    }

    private static List<BaselineImportRule> ReadRows(JsonElement root)
    {
        if (!root.TryGetProperty("rules", out var input) || input.ValueKind != JsonValueKind.Array
            || input.GetArrayLength() == 0 || input.GetArrayLength() > MaxRows)
        {
            throw new InvalidDataException("Baseline rule population is missing or exceeds limit.");
        }

        var original = Catalog.LoadEmbedded().ToDictionary(row => row.Id, StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var items = new List<BaselineImportRule>(input.GetArrayLength());
        foreach (var candidate in input.EnumerateArray())
        {
            var item = ReadRule(candidate, original);
            if (!seen.Add(item.RuleId))
            {
                throw new InvalidDataException("Duplicated source rule identifier.");
            }

            items.Add(item);
        }

        return items;
    }

    private static BaselineImportRule ReadRule(
        JsonElement candidate,
        IReadOnlyDictionary<string, CatalogEntry> original)
    {
        RequireObject(candidate, RowKeys);
        var ruleId = RequireText(candidate, "ruleId", 120);
        if (!ruleId.All(IsSafeId))
        {
            throw new InvalidDataException("Invalid source rule identifier.");
        }

        string? localId = null;
        if (candidate.TryGetProperty("localId", out var proposedId) &&
            proposedId.ValueKind != JsonValueKind.Null)
        {
            if (proposedId.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException("Proposed local mapping must be text or null.");
            }

            localId = proposedId.GetString();
            if (string.IsNullOrWhiteSpace(localId) || localId.Length > 80 || !localId.All(IsSafeId))
            {
                throw new InvalidDataException("Invalid proposed local identifier.");
            }
        }

        var scope = RequireText(candidate, "scope", 12);
        if (scope is not ("Computer" or "User"))
        {
            throw new InvalidDataException("Unknown policy scope.");
        }

        return new BaselineImportRule(
            ruleId,
            localId,
            scope,
            RequireText(candidate, "desiredValue", 256),
            RequireText(candidate, "sourceReference", 250),
            MatchCandidate(original, localId, scope));
    }

    private static string MatchCandidate(
        IReadOnlyDictionary<string, CatalogEntry> original,
        string? localId,
        string scope)
    {
        if (localId is null)
        {
            return "Unmapped";
        }

        if (!original.TryGetValue(localId, out var matched))
        {
            return "UnknownLocalId";
        }

        return string.Equals(scope, matched.Scope, StringComparison.Ordinal) ? "Tentative" : "ScopeMismatch";
    }

    private static void MarkConflicts(List<BaselineImportRule> items)
    {
        var ambiguous = items.Where(row => row.LocalId is not null)
            .GroupBy(row => row.LocalId!, StringComparer.Ordinal)
            .Where(group => group.Count() > 1)
            .Select(group => group.Key)
            .ToHashSet(StringComparer.Ordinal);

        for (int i = 0; i < items.Count; i++)
        {
            if (items[i].LocalId is { } proposed && ambiguous.Contains(proposed))
            {
                items[i] = items[i] with { Disposition = "Conflict" };
            }
        }
    }

    private static void RequireObject(JsonElement element, HashSet<string> allowed)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Expected normalized baseline object.");
        }

        var encountered = new HashSet<string>(StringComparer.Ordinal);
        foreach (string propertyName in element.EnumerateObject().Select(property => property.Name))
        {
            bool validUniqueProperty = allowed.Contains(propertyName) && encountered.Add(propertyName);
            if (!validUniqueProperty)
            {
                throw new InvalidDataException("Unknown or duplicated baseline property.");
            }
        }
    }

    private static string RequireText(JsonElement element, string property, int limit)
    {
        if (!element.TryGetProperty(property, out var value) || value.ValueKind != JsonValueKind.String)
        {
            throw new InvalidDataException("Required baseline text is missing.");
        }

        var text = value.GetString();
        if (string.IsNullOrWhiteSpace(text) || text.Length > limit || text.Any(char.IsControl))
        {
            throw new InvalidDataException("Invalid normalized baseline text.");
        }

        return text;
    }

    private static bool IsLowerHex(char value) =>
        value is (>= '0' and <= '9') or (>= 'a' and <= 'f');

    private static bool IsSafeId(char value) =>
        value is (>= '0' and <= '9') or (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or '_' or '-' or '.' or '/' or ':';
}
