// <copyright file="MutationEnvelopeWireParser.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Privileged;

using System.Text.Json;

/// <summary>Parses a single bounded, exact-schema request without creating execution authority.</summary>
public static class MutationEnvelopeWireParser
{
    private const int MaximumEnvelopeBytes = 8192;

    /// <summary>Rejects untrusted or ambiguous JSON before structural inspection.</summary>
    /// <param name="encoded">The untrusted UTF-8 request, which is snapshotted before parsing.</param>
    /// <returns>Untrusted intent suitable only for read-only structural inspection.</returns>
    public static MutationEnvelope Parse(byte[] encoded)
    {
        ArgumentNullException.ThrowIfNull(encoded);
        if (encoded.Length is 0 or > MaximumEnvelopeBytes)
        {
            throw new InvalidDataException("Operation envelope has an invalid length.");
        }

        // A caller changing its byte array after invocation cannot modify the parsed message.
        var snapshot = (byte[])encoded.Clone();
        try
        {
            using var document = JsonDocument.Parse(
                snapshot,
                new JsonDocumentOptions { AllowTrailingCommas = false, CommentHandling = JsonCommentHandling.Disallow, MaxDepth = 4 });
            return InspectSchema(document.RootElement);
        }
        catch (Exception ex) when (ex is JsonException or System.Text.DecoderFallbackException or InvalidOperationException { InnerException: System.Text.DecoderFallbackException })
        {
            throw new InvalidDataException("Malformed operation envelope.", ex);
        }
    }

    /// <summary>
    /// Reads exactly one bounded UTF-8 request to end of stream, including
    /// fragmented reads. A four-second internal deadline also applies when
    /// the caller supplies no deadline. Parsing never authenticates or authorizes the request.
    /// </summary>
    /// <param name="source">An untrusted request stream; ownership stays with the caller.</param>
    /// <param name="cancellationToken">An optional earlier caller-enforced cancellation/deadline.</param>
    /// <returns>Untrusted structurally inspected intent, never mutation authority.</returns>
    public static async Task<MutationEnvelope> ParseAsync(Stream source, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        var requestCancellation = deadline.Token;
        var bytes = new byte[MaximumEnvelopeBytes + 1];
        int received = 0;
        while (received < bytes.Length)
        {
            // Do not wait indefinitely when an untrusted transport ignores cancellation.
            int count = await source.ReadAsync(bytes.AsMemory(received), requestCancellation).AsTask().WaitAsync(requestCancellation).ConfigureAwait(false);

            // A reader that ignores either deadline cannot produce an accepted request.
            requestCancellation.ThrowIfCancellationRequested();
            if (count < 0 || count > bytes.Length - received)
            {
                throw new InvalidDataException("Untrusted request stream reported an invalid byte count.");
            }

            if (count == 0)
            {
                return Parse(bytes[..received]);
            }

            received += count;
        }

        throw new InvalidDataException("Operation envelope exceeds its permitted length.");
    }

    private static MutationEnvelope InspectSchema(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Expected an operation object.");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        if (root.EnumerateObject().Any(property =>
            !seen.Add(property.Name) ||
            property.Name is not ("OperationId" or "Action" or "CatalogHash" or "ControlIds")))
        {
            throw new InvalidDataException("Duplicate or unsupported operation field.");
        }

        if (seen.Count != 4)
        {
            throw new InvalidDataException("Missing required operation field.");
        }

        var idField = root.GetProperty("OperationId");
        var actionField = root.GetProperty("Action");
        var hashField = root.GetProperty("CatalogHash");
        var idsField = root.GetProperty("ControlIds");
        if (idField.ValueKind != JsonValueKind.String ||
            !Guid.TryParseExact(idField.GetString(), "D", out var operationId) ||
            actionField.ValueKind != JsonValueKind.String ||
            hashField.ValueKind != JsonValueKind.String ||
            idsField.ValueKind != JsonValueKind.Array ||
            idsField.GetArrayLength() == 0 || idsField.GetArrayLength() > Catalog.LoadEmbedded().Count)
        {
            throw new InvalidDataException("Invalid operation field types or bounds.");
        }

        var controls = new List<string>();
        foreach (var entry in idsField.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException("Invalid control identity field.");
            }

            controls.Add(entry.GetString() ?? string.Empty);
        }

        var intent = new MutationEnvelope(operationId, actionField.GetString(), hashField.GetString(), controls.AsReadOnly());
        if (!MutationEnvelopeInspector.Inspect(intent).StructurallyValid)
        {
            throw new InvalidDataException("Untrusted operation envelope failed structural validation.");
        }

        // Structural validity is not authentication, UAC consent, storage trust or permission to write.
        return intent;
    }
}
