// <copyright file="ManagedIdJournalCodec.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Text;
using System.Text.Json;

/// <summary>
/// Parses minimal typed state without original values. Serialization never establishes trusted
/// installation, protected storage/ACLs, durable writes, recovery or policy mutation authority.
/// </summary>
public static class ManagedIdJournalCodec
{
    private const int MaximumLength = 32_768;
    private static readonly Dictionary<string, int> Indexes = Catalog.LoadEmbedded()
        .Select((row, index) => (row.Id, index))
        .ToDictionary(entry => entry.Id, entry => entry.index, StringComparer.Ordinal);

    /// <summary>Encodes only canonical IDs and bounded operation metadata, never historical settings.</summary>
    /// <param name="state">A proposed typed record, not privileged authorization.</param>
    /// <returns>The bounded serialization of a proposed record.</returns>
    public static byte[] Encode(ManagedIdJournal state)
    {
        ArgumentNullException.ThrowIfNull(state);

        // Snapshot caller-owned enumeration under the exact 342-control cap.
        // LINQ ToArray() on an untrusted IReadOnlyList can enumerate indefinitely
        // when its Count lies, before any journal validation is reached.
        var snapshot = state with
        {
            ManagedIds = SnapshotIdentities(state.ManagedIds, nameof(ManagedIdJournal.ManagedIds)),
            RequestedIds = SnapshotIdentities(state.RequestedIds, nameof(ManagedIdJournal.RequestedIds)),
        };
        Validate(snapshot);
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Schema = 1,
            CatalogHash = Catalog.ExpectedHash,
            snapshot.OperationId,
            snapshot.Sequence,
            snapshot.Phase,
            snapshot.ManagedIds,
            snapshot.RequestedIds,
        });
        if (bytes.Length > MaximumLength)
        {
            throw new InvalidDataException("Managed-ID journal exceeds its maximum size.");
        }

        return bytes;
    }

    /// <summary>Validates a bounded record from an untrusted byte source without granting state trust.</summary>
    /// <param name="bytes">Untrusted encoded record.</param>
    /// <returns>A structurally checked record; the caller must separately validate protected storage and freshness.</returns>
    public static ManagedIdJournal Decode(ReadOnlyMemory<byte> bytes)
    {
        if (bytes.IsEmpty || bytes.Length > MaximumLength)
        {
            throw new InvalidDataException("Managed-ID journal has an invalid length.");
        }

        try
        {
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 8 });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Managed-ID journal must be an object.");
            }

            ValidateProperties(root);
            if (root.GetProperty("Schema").ValueKind != JsonValueKind.Number
                || !root.GetProperty("Schema").TryGetInt32(out int schema) || schema != 1
                || root.GetProperty("CatalogHash").ValueKind != JsonValueKind.String
                || !string.Equals(root.GetProperty("CatalogHash").GetString(), Catalog.ExpectedHash, StringComparison.Ordinal)
                || root.GetProperty("OperationId").ValueKind != JsonValueKind.String
                || !Guid.TryParseExact(root.GetProperty("OperationId").GetString(), "D", out Guid operationId)
                || root.GetProperty("Sequence").ValueKind != JsonValueKind.Number
                || !root.GetProperty("Sequence").TryGetInt64(out long sequence)
                || root.GetProperty("Phase").ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException("Managed-ID journal schema or catalog identity is invalid.");
            }

            var state = new ManagedIdJournal(
                operationId,
                sequence,
                root.GetProperty("Phase").GetString() ?? string.Empty,
                ReadIds(root.GetProperty("ManagedIds")),
                ReadIds(root.GetProperty("RequestedIds")));
            Validate(state);
            return state;
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Malformed managed-ID journal.", ex);
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("Malformed managed-ID journal.", ex);
        }
        catch (InvalidOperationException ex) when (ex.InnerException is DecoderFallbackException)
        {
            throw new InvalidDataException("Malformed managed-ID journal.", ex);
        }
    }

    private static string[] SnapshotIdentities(IReadOnlyList<string>? ids, string memberName)
    {
        if (ids is null)
        {
            throw new ArgumentNullException(memberName);
        }

        try
        {
            int declaredCount = ids.Count;
            if (declaredCount < 0 || declaredCount > Indexes.Count)
            {
                throw new InvalidDataException("Managed-ID journal identity count exceeds the catalog.");
            }

            var snapshot = new List<string>(declaredCount);
            foreach (string id in ids)
            {
                if (snapshot.Count >= Indexes.Count)
                {
                    throw new InvalidDataException("Managed-ID journal identity count exceeds the catalog.");
                }

                snapshot.Add(id);
            }

            if (snapshot.Count != declaredCount || ids.Count != declaredCount)
            {
                throw new InvalidDataException("Managed-ID journal identity count does not match enumerated identities.");
            }

            return snapshot.ToArray();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new InvalidDataException("Managed-ID journal identity list could not be inspected.", ex);
        }
    }

    private static void ValidateProperties(JsonElement root)
    {
        var allowed = new HashSet<string>(StringComparer.Ordinal)
        {
            "Schema", "CatalogHash", "OperationId", "Sequence", "Phase", "ManagedIds", "RequestedIds",
        };
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string name in root.EnumerateObject().Select(static property => property.Name))
        {
            if (allowed.Contains(name) && seen.Add(name))
            {
                continue;
            }

            throw new InvalidDataException("Duplicate or unknown managed-ID journal property.");
        }

        if (seen.Count != allowed.Count)
        {
            throw new InvalidDataException("Managed-ID journal schema or catalog identity is invalid.");
        }
    }

    private static string[] ReadIds(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > Indexes.Count)
        {
            throw new InvalidDataException("Invalid managed-ID journal identity array.");
        }

        var ids = new List<string>();
        foreach (JsonElement item in value.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } id)
            {
                throw new InvalidDataException("Invalid managed-ID journal identity.");
            }

            ids.Add(id);
        }

        return ids.ToArray();
    }

    private static void Validate(ManagedIdJournal state)
    {
        if (state.OperationId == Guid.Empty || state.Sequence <= 0
            || state.Phase is not ("Idle" or "Prepared" or "Incomplete" or "Committed"))
        {
            throw new InvalidDataException("Invalid managed-ID journal operation status.");
        }

        ValidateIds(state.ManagedIds);
        ValidateIds(state.RequestedIds);
        var known = new HashSet<string>(state.ManagedIds, StringComparer.Ordinal);
        if (state.RequestedIds.Any(id => !known.Contains(id))
            || (string.Equals(state.Phase, "Idle", StringComparison.Ordinal) && state.RequestedIds.Count != 0)
            || (state.Phase is "Prepared" or "Incomplete" && state.RequestedIds.Count == 0))
        {
            throw new InvalidDataException("Managed-ID journal request exceeds its managed scope.");
        }
    }

    private static void ValidateIds(IReadOnlyList<string?> ids)
    {
        ArgumentNullException.ThrowIfNull(ids);
        if (ids.Count > Indexes.Count)
        {
            throw new InvalidDataException("Managed-ID journal identity count exceeds the catalog.");
        }

        int previous = -1;
        foreach (string? id in ids)
        {
            if (id is null || !Indexes.TryGetValue(id, out int index) || index <= previous)
            {
                throw new InvalidDataException("Managed-ID journal identities must be unique canonical ordered IDs.");
            }

            previous = index;
        }
    }
}
