// <copyright file="JournalCodec.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Text.Json;
using System.Text.Json.Serialization;
using Hardening.Domain;

// Serialization contract only; a digest is not authentication.

/// <summary>Serializes and inspects journal representations without establishing authentication.</summary>
public static class JournalCodec
{
    private sealed record Envelope(int Schema, Guid OperationId, string CatalogHash, CapturedStep[] Steps, bool Committed);

    private static readonly JsonSerializerOptions Options = new() { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true, MaxDepth = 12 };

    /// <summary>Encodes the journal in the supported serialization format.</summary>
    /// <param name="journal">The journal to encode.</param>
    /// <returns>The serialized journal bytes.</returns>
    public static byte[] Encode(RecoveryJournal journal)
    {
        ArgumentNullException.ThrowIfNull(journal);
        return JsonSerializer.SerializeToUtf8Bytes(new Envelope(1, journal.OperationId, journal.CatalogHash, journal.Steps.ToArray(), journal.Committed), Options);
    }

    /// <summary>Decodes a journal and checks the supported representation against the catalog.</summary>
    /// <param name="bytes">The serialized journal bytes.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The decoded journal; serialization alone does not establish trust.</returns>
    public static RecoveryJournal Decode(byte[] bytes, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length > 500_000)
        {
            throw new InvalidDataException("Oversized journal.");
        }

        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 12 });
        RejectDuplicates(document.RootElement);
        var value = JsonSerializer.Deserialize<Envelope>(bytes, Options) ?? throw new InvalidDataException("Missing journal.");
        if (value.Schema != 1 || value.Steps is null || value.Steps.Any(s => s is null))
        {
            throw new InvalidDataException("Invalid journal schema.");
        }

        var journal = RecoveryJournal.Capture(value.OperationId, value.CatalogHash, value.Steps.Select(s => s with { Phase = StepPhase.Captured }), catalog);
        bool incomplete = false;
        foreach (var step in value.Steps)
        {
            if (step.Phase == StepPhase.Captured)
            {
                incomplete = true;
                continue;
            }

            if (incomplete || step.Phase is not (StepPhase.IntentRecorded or StepPhase.Verified))
            {
                throw new InvalidDataException("Invalid journal phase sequence.");
            }

            journal = journal.RecordIntent(step.Id, step.BeforeDigest);
            if (step.Phase == StepPhase.Verified)
            {
                journal = journal.RecordVerification(step.Id, step.DesiredDigest);
            }
            else
            {
                incomplete = true;
            }
        }

        return value.Committed ? journal.Commit() : journal;
    }

    private static void RejectDuplicates(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in value.EnumerateObject())
            {
                if (!names.Add(p.Name))
                {
                    throw new InvalidDataException("Duplicate journal property.");
                }

                RejectDuplicates(p.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in value.EnumerateArray())
            {
                RejectDuplicates(item);
            }
        }
    }
}