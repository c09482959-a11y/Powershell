// <copyright file="OriginalRequirementMarker.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Security.Cryptography;

/// <summary>
/// A write-once engineering indication that a journal requires its initial encrypted
/// original. This unprotected directory is not a production trust boundary.
/// </summary>
internal static class OriginalRequirementMarker
{
    private const int MarkerLength = 88;

    private static ReadOnlySpan<byte> Magic => "ORIGREQ1"u8;

    /// <summary>Writes the keyed indication before the original snapshot becomes visible.</summary>
    /// <param name="path">Existing, independently scoped engineering marker destination.</param>
    /// <param name="operation">The matching journal operation.</param>
    /// <param name="ciphertextDigest">The exact first snapshot ciphertext SHA-256.</param>
    /// <param name="key">Externally provided journal authentication key.</param>
    public static void Store(string path, Guid operation, ReadOnlySpan<byte> ciphertextDigest, ReadOnlySpan<byte> key)
    {
        if (operation == Guid.Empty || ciphertextDigest.Length != 32 || key.Length != 32)
        {
            throw new InvalidDataException("Original requirement identity or cryptographic length invalid.");
        }

        var marker = new byte[MarkerLength];
        Magic.CopyTo(marker);
        if (!operation.TryWriteBytes(marker.AsSpan(8, 16)))
        {
            throw new InvalidDataException("Original requirement operation cannot be encoded.");
        }

        ciphertextDigest.CopyTo(marker.AsSpan(24, 32));
        var signature = HMACSHA256.HashData(key, marker.AsSpan(0, 56));
        signature.CopyTo(marker.AsSpan(56, 32));
        using var file = new FileStream(
            path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        file.Write(marker);
        file.Flush(flushToDisk: true);
    }

    /// <summary>Validates the keyed write-once indication against a separately held snapshot receipt.</summary>
    /// <param name="path">The original requirement file (path type checked by the caller).</param>
    /// <param name="receipt">The independently supplied first snapshot receipt.</param>
    /// <param name="key">The externally supplied journal authentication key.</param>
    public static void Verify(string path, OriginalPolicySnapshotAnchor receipt, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(receipt);
        if (receipt.OperationId == Guid.Empty || receipt.Generation != 1 ||
            receipt.EnvelopeSha256 is null ||
            receipt.EnvelopeSha256.Length != 64 ||
            !receipt.EnvelopeSha256.All(char.IsAsciiHexDigit) ||
            key.Length != 32)
        {
            throw new InvalidDataException("Invalid independently supplied original requirement receipt.");
        }

        // The authenticated marker is fixed-size. Never allocate memory from
        // untrusted evidence length, and keep one read handle through validation.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length != MarkerLength)
        {
            throw new InvalidDataException("Original requirement marker has an invalid length.");
        }

        Span<byte> marker = stackalloc byte[MarkerLength];
        stream.ReadExactly(marker);
        if (stream.ReadByte() != -1 ||
            !marker[..8].SequenceEqual(Magic) ||
            new Guid(marker.Slice(8, 16)) != receipt.OperationId)
        {
            throw new InvalidDataException("Original requirement marker identity invalid.");
        }

        var expectedDigest = Convert.FromHexString(receipt.EnvelopeSha256);
        if (!CryptographicOperations.FixedTimeEquals(marker.Slice(24, 32), expectedDigest))
        {
            throw new InvalidDataException("Original requirement ciphertext digest differs from receipt.");
        }

        var expectedSignature = HMACSHA256.HashData(key, marker[..56]);
        if (!CryptographicOperations.FixedTimeEquals(marker.Slice(56, 32), expectedSignature))
        {
            throw new InvalidDataException("Original requirement authentication failed.");
        }
    }
}
