// <copyright file="AuthenticatedPolicySnapshot.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Buffers.Binary;
using System.Security.Cryptography;
using Hardening.Domain;

/// <summary>
/// Authenticates and encrypts an exact Registry.pol snapshot with an externally supplied
/// 256-bit key. This codec does not prove backup origin, protect the key, or prevent replay.
/// </summary>
public static class AuthenticatedPolicySnapshot
{
    private const int MaximumPayload = 16 * 1024 * 1024;
    private const int HeaderSize = 76;
    private const int TagSize = 16;
    private const int NonceOffset = 32;
    private const int CatalogOffset = 44;
    private static readonly byte[] CatalogFingerprint = Convert.FromHexString(Catalog.ExpectedHash);
    private static readonly byte[] EnvelopeMagic = System.Text.Encoding.ASCII.GetBytes("HPS1");
    private static readonly byte[] RegistryMagic = System.Text.Encoding.ASCII.GetBytes("PReg");

    /// <summary>Produces a non-durable encrypted envelope for the supplied exact snapshot bytes.</summary>
    /// <param name="snapshot">Untrusted captured Registry.pol bytes, not independently verified originals.</param>
    /// <param name="operationId">Caller-provided operation correlation identity.</param>
    /// <param name="generation">Caller-provided nonzero generation, not an anti-replay guarantee.</param>
    /// <param name="key">Caller-supplied 256-bit key; custody and derivation are external obligations.</param>
    /// <returns>Authenticated ciphertext with caller identities and exact embedded catalog fingerprint.</returns>
    public static byte[] Seal(byte[] snapshot, Guid operationId, ulong generation, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ValidateKey(key);
        ValidateSnapshotHeader(snapshot);
        if (operationId == Guid.Empty || generation == 0)
        {
            throw new InvalidDataException("Missing snapshot operation identity or generation.");
        }

        var result = new byte[HeaderSize + snapshot.Length + TagSize];
        EnvelopeMagic.AsSpan().CopyTo(result);
        operationId.TryWriteBytes(result.AsSpan(4, 16));
        BinaryPrimitives.WriteUInt64LittleEndian(result.AsSpan(20, 8), generation);
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(28, 4), snapshot.Length);
        RandomNumberGenerator.Fill(result.AsSpan(NonceOffset, 12));
        CatalogFingerprint.CopyTo(result, CatalogOffset);
        using var cipher = new AesGcm(key, TagSize);
        cipher.Encrypt(
            result.AsSpan(NonceOffset, 12),
            snapshot,
            result.AsSpan(HeaderSize, snapshot.Length),
            result.AsSpan(HeaderSize + snapshot.Length, TagSize),
            result.AsSpan(0, HeaderSize));
        return result;
    }

    /// <summary>Authenticates and decodes snapshot bytes against externally trusted expectations.</summary>
    /// <param name="envelope">Untrusted encrypted bytes; this buffer is not modified.</param>
    /// <param name="expectedOperation">Independent expected operation identity, not inferred from this envelope.</param>
    /// <param name="expectedGeneration">Independent expected nonzero generation, not inferred from this envelope.</param>
    /// <param name="key">Externally protected 256-bit key.</param>
    /// <returns>An exact copied snapshot; successful decryption never establishes original-state provenance.</returns>
    public static byte[] Open(byte[] envelope, Guid expectedOperation, ulong expectedGeneration, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateKey(key);
        if (expectedOperation == Guid.Empty || expectedGeneration == 0 ||
            envelope.Length < HeaderSize + TagSize + 8 ||
            envelope.Length > HeaderSize + MaximumPayload + TagSize)
        {
            throw new InvalidDataException("Invalid snapshot envelope or expected identity.");
        }

        // Work from one immutable input snapshot to prevent mutation between checks and authentication.
        var data = (byte[])envelope.Clone();
        if (!data.AsSpan(0, 4).SequenceEqual(EnvelopeMagic))
        {
            throw new InvalidDataException("Unsupported snapshot envelope.");
        }

        int size = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(28, 4));
        if (size < 8 || size != data.Length - HeaderSize - TagSize)
        {
            throw new InvalidDataException("Invalid snapshot ciphertext length.");
        }

        var plaintext = new byte[size];
        try
        {
            using var cipher = new AesGcm(key, TagSize);
            cipher.Decrypt(
                data.AsSpan(NonceOffset, 12),
                data.AsSpan(HeaderSize, size),
                data.AsSpan(HeaderSize + size, TagSize),
                plaintext,
                data.AsSpan(0, HeaderSize));
            if (new Guid(data.AsSpan(4, 16)) != expectedOperation ||
                BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(20, 8)) != expectedGeneration ||
                !CryptographicOperations.FixedTimeEquals(data.AsSpan(CatalogOffset, 32), CatalogFingerprint))
            {
                throw new InvalidDataException("Unexpected authenticated snapshot identity.");
            }

            ValidateSnapshotHeader(plaintext);
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidDataException("Snapshot authentication failed.", ex);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
        {
            throw new ArgumentException("Expected a 256-bit snapshot key.", nameof(key));
        }
    }

    private static void ValidateSnapshotHeader(byte[] snapshot)
    {
        if (snapshot.Length < 8 || snapshot.Length > MaximumPayload ||
            !snapshot.AsSpan(0, 4).SequenceEqual(RegistryMagic) ||
            BinaryPrimitives.ReadUInt32LittleEndian(snapshot.AsSpan(4, 4)) != 1)
        {
            throw new InvalidDataException("Invalid policy snapshot header or size.");
        }
    }
}
