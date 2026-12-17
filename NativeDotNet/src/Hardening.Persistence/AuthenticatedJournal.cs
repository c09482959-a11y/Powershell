// <copyright file="AuthenticatedJournal.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Buffers.Binary;
using System.Security.Cryptography;
using Hardening.Domain;

// The caller must supply a protected key and independently trusted operation/generation.
// No key storage or rollback protection is supplied by this codec.

/// <summary>Provides journal envelope authentication with caller-supplied key and expected identity; does not establish storage trust.</summary>
public static class AuthenticatedJournal
{
    private const int HeaderSize = 32;
    private const int TagSize = 32;
    private const int MaxPayload = 500_000;

    /// <summary>Encodes the supplied journal as an authenticated envelope.</summary>
    /// <param name="journal">The journal to encode.</param>
    /// <param name="generation">The supplied generation.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <returns>The encoded envelope.</returns>
    public static byte[] Seal(RecoveryJournal journal, ulong generation, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ValidateKey(key);
        if (generation == 0)
        {
            throw new InvalidDataException("Invalid generation.");
        }

        var payload = JournalCodec.Encode(journal);
        if (payload.Length > MaxPayload)
        {
            throw new InvalidDataException("Oversized journal.");
        }

        var result = new byte[HeaderSize + payload.Length + TagSize];
        "HDJ1"u8.CopyTo(result);
        journal.OperationId.TryWriteBytes(result.AsSpan(4, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(20, 8), generation);
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(28, 4), payload.Length);
        payload.CopyTo(result, HeaderSize);
        HMACSHA256.HashData(key, result.AsSpan(0, result.Length - TagSize), result.AsSpan(result.Length - TagSize));
        return result;
    }

    /// <summary>Validates and decodes an envelope against independently supplied expectations.</summary>
    /// <param name="envelope">The encoded envelope.</param>
    /// <param name="expectedOperation">The expected operation identifier.</param>
    /// <param name="expectedGeneration">The expected generation.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The validated journal representation.</returns>
    public static RecoveryJournal Open(byte[] envelope, Guid expectedOperation, ulong expectedGeneration, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateKey(key);
        if (expectedOperation == Guid.Empty || expectedGeneration == 0 || envelope.Length < HeaderSize + TagSize ||
           envelope.Length > HeaderSize + MaxPayload + TagSize)
        {
            throw new InvalidDataException("Invalid journal envelope.");
        }

        // Snapshot once so caller mutation cannot change data between authentication and decoding.
        var data = (byte[])envelope.Clone();
        if (!data.AsSpan(0, 4).SequenceEqual("HDJ1"u8))
        {
            throw new InvalidDataException("Unsupported envelope.");
        }

        var size = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(28, 4));
        if (size < 1 || size != data.Length - HeaderSize - TagSize)
        {
            throw new InvalidDataException("Invalid envelope length.");
        }

        Span<byte> tag = stackalloc byte[TagSize];
        HMACSHA256.HashData(key, data.AsSpan(0, data.Length - TagSize), tag);
        if (!CryptographicOperations.FixedTimeEquals(tag, data.AsSpan(data.Length - TagSize)))
        {
            throw new InvalidDataException("Journal authentication failed.");
        }

        var operation = new Guid(data.AsSpan(4, 16));
        var generation = BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(20, 8));
        if (operation != expectedOperation || generation != expectedGeneration)
        {
            throw new InvalidDataException("Unexpected operation or generation.");
        }

        var journal = JournalCodec.Decode(data.AsSpan(HeaderSize, size).ToArray(), catalog);
        if (journal.OperationId != operation)
        {
            throw new InvalidDataException("Payload identity mismatch.");
        }

        return journal;
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("Expected a 256-bit key.", nameof(key));
        }
    }
}