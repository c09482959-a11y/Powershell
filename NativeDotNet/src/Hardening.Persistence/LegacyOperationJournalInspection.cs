// <copyright file="LegacyOperationJournalInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Globalization;
using System.Text;
using System.Text.Json;

/// <summary>
/// Read-only structural inspection of a preserved v1 legacy operation-journal snapshot.
/// Inspection does not authenticate the file, prove complete history, restore prior
/// values, establish managed-policy ownership, or authorize a Windows policy change.
/// </summary>
public static class LegacyOperationJournalInspection
{
    /// <summary>Maximum historical operation-journal snapshot length in bytes.</summary>
    public const int MaximumBytes = 16 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Parses a bounded legacy snapshot into non-authorizing metadata.</summary>
    /// <param name="encoded">Untrusted legacy JSON. The caller retains ownership.</param>
    /// <returns>Validated structural metadata only, never recovery or write authority.</returns>
    public static LegacyOperationJournalSummary Inspect(ReadOnlyMemory<byte> encoded)
    {
        if (encoded.IsEmpty || encoded.Length > MaximumBytes)
        {
            throw new InvalidDataException("Legacy operation journal is empty or oversized.");
        }

        try
        {
            // Require well-formed UTF-8 before JSON parsing; never accept replacement characters.
            byte[] snapshot = encoded.ToArray();
            _ = StrictUtf8.GetString(snapshot);
            using var document = JsonDocument.Parse(snapshot, new JsonDocumentOptions
            {
                MaxDepth = 3,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            return InspectRoot(document.RootElement);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Malformed historical operation-journal JSON.", ex);
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("Malformed historical operation-journal UTF-8.", ex);
        }
    }

    private static LegacyOperationJournalSummary InspectRoot(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Legacy operation journal must be an object.");
        }

        Guid id = ValidateIdentity(root);

        string action = Text(root, "operation");
        if (action is not ("Apply" or "ResetToWindowsDefaults"))
        {
            throw new InvalidDataException("Unknown historical operation.");
        }

        string phase = Text(root, "phase");
        if (phase is not ("Prepared" or "Applying" or "Verifying" or "Completed" or "Blocked"))
        {
            throw new InvalidDataException("Unknown historical operation phase.");
        }

        int count = NumberInt32(root, "completedPolicyCount");
        long sequence = NumberInt64(root, "sequence");
        if (sequence < 1 || count < 0)
        {
            throw new InvalidDataException("Invalid historical journal progression.");
        }

        string time = Text(root, "updatedUtc");
        if (!DateTimeOffset.TryParseExact(
            time, "O", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTimeOffset when) ||
            when.Offset != TimeSpan.Zero)
        {
            throw new InvalidDataException("Historical journal timestamp must be UTC.");
        }

        List<string> ids = ReadValidatedPolicyIds(root);

        if (count > ids.Count ||
            (string.Equals(phase, "Prepared", StringComparison.Ordinal) && count != 0) ||
            (phase is "Verifying" or "Completed" && count != ids.Count))
        {
            throw new InvalidDataException("Historical journal phase and progress contradict one another.");
        }

        return new LegacyOperationJournalSummary(
            id, action, phase, ids.AsReadOnly(), count, sequence, when, Text(root, "catalogSha256"));
    }

    private static Guid ValidateIdentity(JsonElement root)
    {
        var expected = new HashSet<string>(StringComparer.Ordinal)
        {
            "schemaVersion", "operationId", "catalogSha256", "operation",
            "phase", "policyIds", "completedPolicyCount", "sequence", "updatedUtc",
        };
        var observed = new HashSet<string>(StringComparer.Ordinal);

        // Any stops on the first unknown or duplicate field, preserving fail-closed validation.
        if (root.EnumerateObject().Select(property => property.Name)
            .Any(propertyName => !expected.Contains(propertyName) || !observed.Add(propertyName)))
        {
            throw new InvalidDataException("Duplicate or unrecognized legacy journal field.");
        }

        if (observed.Count != expected.Count ||
            NumberInt32(root, "schemaVersion") != 1 ||
            !Guid.TryParseExact(Text(root, "operationId"), "D", out Guid id) ||
            id == Guid.Empty ||
            !string.Equals(Text(root, "catalogSha256"), Catalog.ExpectedHash, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Legacy operation journal identity or schema invalid.");
        }

        return id;
    }

    private static List<string> ReadValidatedPolicyIds(JsonElement root)
    {
        JsonElement selection = root.GetProperty("policyIds");
        if (selection.ValueKind != JsonValueKind.Array ||
            selection.GetArrayLength() is < 1 or > 342)
        {
            throw new InvalidDataException("Invalid historical journal scope.");
        }

        var catalogIds = Catalog.LoadEmbedded().Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        var unique = new HashSet<string>(StringComparer.Ordinal);
        var ids = new List<string>();
        foreach (JsonElement item in selection.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String ||
                item.GetString() is not { } name ||
                !catalogIds.Contains(name) ||
                !unique.Add(name))
            {
                throw new InvalidDataException("Historical journal has unknown or duplicate control identity.");
            }

            ids.Add(name);
        }

        return ids;
    }

    private static string Text(JsonElement root, string name)
    {
        JsonElement field = root.GetProperty(name);
        if (field.ValueKind != JsonValueKind.String || field.GetString() is not { } value)
        {
            throw new InvalidDataException("Wrong historical journal string type.");
        }

        return value;
    }

    private static int NumberInt32(JsonElement root, string name)
    {
        JsonElement field = root.GetProperty(name);
        if (field.ValueKind != JsonValueKind.Number || !field.TryGetInt32(out int value))
        {
            throw new InvalidDataException("Wrong historical journal integer type.");
        }

        return value;
    }

    private static long NumberInt64(JsonElement root, string name)
    {
        JsonElement field = root.GetProperty(name);
        if (field.ValueKind != JsonValueKind.Number || !field.TryGetInt64(out long value))
        {
            throw new InvalidDataException("Wrong historical journal sequence type.");
        }

        return value;
    }
}
