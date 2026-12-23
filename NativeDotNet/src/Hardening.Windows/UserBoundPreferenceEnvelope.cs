// <copyright file="UserBoundPreferenceEnvelope.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// In-memory user-bound DPAPI + AES-256-GCM envelope for strictly validated, nonprivileged
/// application preferences. No directory, file, registry, service, or security policy IO.
/// </summary>
/// <remarks>
/// This primitive does NOT prove ownership of a persistent artifact, independently protected
/// storage custody, durable anti-rollback generation, cross-user negative qualification, or
/// privileged recovery. Those are mandatory separate gates before Settings Save may be enabled.
/// An untrusted envelope cannot supply its own expected generation identity.
/// </remarks>
public static class UserBoundPreferenceEnvelope
{
    private const int HeaderLength = 55;
    private const int MaximumPlaintext = 4096;
    private const int MaximumWrappedKey = 16384;
    private const int MaximumEnvelope = HeaderLength + MaximumWrappedKey + MaximumPlaintext;
    private const int TagLength = 16;
    private const int NonceLength = 12;
    private const byte Version = 1;
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("HPF1");
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Protects a validated draft for the current Windows DPAPI user only; no persistence.</summary>
    /// <param name="draft">Strictly limited application UI preferences; no policy permissions.</param>
    /// <param name="expectedGeneration">Externally authenticated, nonempty generation; not read from the envelope.</param>
    /// <returns>A bounded, authenticated in-memory envelope.</returns>
    public static byte[] Protect(ApplicationPreferencePreview draft, Guid expectedGeneration)
    {
        RequireGeneration(expectedGeneration);
        byte[] plaintext = StrictUtf8.GetBytes(ApplicationPreferencePreviewCodec.Export(draft));
        byte[] randomKey = RandomNumberGenerator.GetBytes(32);
        byte[]? wrappedKey = null;
        try
        {
            if (plaintext.Length is < 1 or > MaximumPlaintext)
            {
                throw new InvalidDataException("Settings payload exceeds the authenticated envelope limit.");
            }

            wrappedKey = JournalKeyProtection.Protect(randomKey, DeriveProtectionContext(expectedGeneration));
            if (wrappedKey.Length is < 1 or > MaximumWrappedKey)
            {
                throw new CryptographicException("Unexpected Windows DPAPI wrapped-key length.");
            }

            byte[] result = new byte[checked(HeaderLength + wrappedKey.Length + plaintext.Length)];
            Magic.CopyTo(result, 0);
            result[4] = Version;
            if (!expectedGeneration.TryWriteBytes(result.AsSpan(5, 16)))
            {
                throw new InvalidOperationException("Generation could not be serialized.");
            }

            BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(21, 2), checked((ushort)wrappedKey.Length));
            BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(23, 4), plaintext.Length);
            RandomNumberGenerator.Fill(result.AsSpan(27, NonceLength));
            wrappedKey.CopyTo(result, HeaderLength);
            byte[] authenticationData = ComposeAuthenticationData(result.AsSpan(0, 27), wrappedKey);
            try
            {
                using var cipher = new AesGcm(randomKey, TagLength);
                cipher.Encrypt(result.AsSpan(27, NonceLength), plaintext, result.AsSpan(HeaderLength + wrappedKey.Length, plaintext.Length), result.AsSpan(39, TagLength), authenticationData);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(authenticationData);
            }

            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(randomKey);
            if (wrappedKey is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedKey);
            }
        }
    }

    /// <summary>Authenticates exact generation, user-bound key, encrypted content and strict JSON schema.</summary>
    /// <param name="envelope">An untrusted, bounded in-memory binary source.</param>
    /// <param name="expectedGeneration">Trusted external generation identity, never derived from envelope bytes.</param>
    /// <returns>Strict, nonprivileged in-memory settings; never authorizes disk Save.</returns>
    public static ApplicationPreferencePreview Unprotect(ReadOnlySpan<byte> envelope, Guid expectedGeneration)
    {
        RequireGeneration(expectedGeneration);
        if (envelope.Length is < HeaderLength + 2 or > MaximumEnvelope ||
            !envelope[..4].SequenceEqual(Magic) ||
            envelope[4] != Version ||
            !envelope.Slice(5, 16).SequenceEqual(expectedGeneration.ToByteArray()))
        {
            throw new InvalidDataException("Settings envelope version, generation, or size mismatch.");
        }

        int keyLength = BinaryPrimitives.ReadUInt16LittleEndian(envelope.Slice(21, 2));
        int payloadLength = BinaryPrimitives.ReadInt32LittleEndian(envelope.Slice(23, 4));
        if (keyLength is < 1 or > MaximumWrappedKey ||
            payloadLength is < 1 or > MaximumPlaintext ||
            envelope.Length != HeaderLength + keyLength + payloadLength)
        {
            throw new InvalidDataException("Settings envelope framing or bounded lengths are invalid.");
        }

        byte[] wrapped = envelope.Slice(HeaderLength, keyLength).ToArray();
        byte[] authenticationData = ComposeAuthenticationData(envelope[..27], wrapped);
        byte[]? key = null;
        byte[] plaintext = new byte[payloadLength];
        try
        {
            key = JournalKeyProtection.Unprotect(wrapped, DeriveProtectionContext(expectedGeneration));
            using (var cipher = new AesGcm(key, TagLength))
            {
                cipher.Decrypt(envelope.Slice(27, NonceLength), envelope.Slice(HeaderLength + keyLength, payloadLength), envelope.Slice(39, TagLength), plaintext, authenticationData);
            }

            return ApplicationPreferencePreviewCodec.Import(StrictUtf8.GetString(plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(wrapped);
            CryptographicOperations.ZeroMemory(authenticationData);
            if (key is not null)
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
    }

    private static byte[] ComposeAuthenticationData(ReadOnlySpan<byte> header, ReadOnlySpan<byte> wrappedKey)
    {
        if (header.Length != 27 || wrappedKey.Length is < 1 or > MaximumWrappedKey)
        {
            throw new InvalidDataException("Invalid authenticated settings envelope components.");
        }

        byte[] bound = new byte[header.Length + wrappedKey.Length];
        header.CopyTo(bound);
        wrappedKey.CopyTo(bound.AsSpan(header.Length));
        return bound;
    }

    private static Guid DeriveProtectionContext(Guid generation)
    {
        byte[] context = SHA256.HashData(Encoding.ASCII.GetBytes(
            "Hardening.UserPreferenceEnvelope.DPAPI.v1:" + generation.ToString("D")));
        try
        {
            return new Guid(context.AsSpan(0, 16));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(context);
        }
    }

    private static void RequireGeneration(Guid generation)
    {
        if (generation == Guid.Empty)
        {
            throw new ArgumentException("Trusted external preference generation is required.", nameof(generation));
        }
    }
}
