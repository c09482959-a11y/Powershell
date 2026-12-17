// <copyright file="AuthenticatedPolicySnapshotContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Buffers.Binary;
using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;
using Xunit;

/// <summary>Tests the in-memory encrypted snapshot shape without trusted machine keys or policy writes.</summary>
public sealed class AuthenticatedPolicySnapshotContracts
{
    private static readonly CatalogEntry Machine = Catalog.LoadEmbedded().First(
        row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal));

    /// <summary>An exact source policy round-trips without rewriting any original policy bytes.</summary>
    [Fact]
    public void ExactRegistryPolicyRoundTrips()
    {
        var policy = RegistryPolCandidateEncoder.Encode([Machine], "Computer");
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(policy, op, 1, key);
            Assert.Equal(policy, AuthenticatedPolicySnapshot.Open(envelope, op, 1, key));
            Assert.True(envelope.AsSpan(0, 4).SequenceEqual("HPS1"u8));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>An untouched empty policy file is still a valid exact captured input.</summary>
    [Fact]
    public void EmptyRegistryPolicyRoundTrips()
    {
        var original = EmptyPolicy();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            Assert.Equal(original, AuthenticatedPolicySnapshot.Open(
                AuthenticatedPolicySnapshot.Seal(original, op, 9, key), op, 9, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Random 96-bit nonces protect two otherwise equal captures against identical ciphertext.</summary>
    [Fact]
    public void SeparateSealsUseIndependentNonce()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var first = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 3, key);
            var second = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 3, key);
            Assert.NotEqual(first, second);
            Assert.NotEqual(first.AsSpan(32, 12).ToArray(), second.AsSpan(32, 12).ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>A wrong 256-bit key cannot authenticate the captured policy.</summary>
    [Fact]
    public void WrongKeyFailsClosed()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var wrong = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 1, key);
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, op, 1, wrong));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(wrong);
        }
    }

    /// <summary>Independent operation and generation expectations are mandatory.</summary>
    [Fact]
    public void WrongOperationOrGenerationFailsClosed()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 4, key);
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, Guid.NewGuid(), 4, key));
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, op, 5, key));
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, Guid.Empty, 4, key));
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, op, 0, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>All authenticated metadata, nonce and ciphertext bytes are covered by the integrity tag.</summary>
    /// <param name="offset">The byte position modified in the fixture.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(20)]
    [InlineData(32)]
    [InlineData(44)]
    [InlineData(76)]
    public void AuthenticatedEnvelopeTamperingIsRejected(int offset)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 1, key);
            envelope[offset] ^= 1;
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, op, 1, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>A tampered AES-GCM tag cannot be accepted.</summary>
    [Fact]
    public void TamperedAuthenticationTagIsRejected()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 1, key);
            envelope[^1] ^= 1;
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope, op, 1, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Truncated or inconsistent ciphertext lengths fail before decryption.</summary>
    [Fact]
    public void TruncatedEnvelopeAndForgedLengthFailClosed()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), op, 1, key);
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(envelope[..^1], op, 1, key));
            var altered = (byte[])envelope.Clone();
            BinaryPrimitives.WriteInt32LittleEndian(altered.AsSpan(28, 4), 2_000_000);
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(altered, op, 1, key));
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Open(Array.Empty<byte>(), op, 1, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Missing operation identity and zero generation cannot create a backup envelope.</summary>
    [Fact]
    public void MissingOperationOrGenerationCannotSeal()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), Guid.Empty, 1, key));
            Assert.Throws<InvalidDataException>(() => AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), Guid.NewGuid(), 0, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Rejects invalid cryptographic key lengths before storing any ciphertext.</summary>
    [Fact]
    public void InvalidKeyLengthIsRejected()
    {
        var wrong = new byte[31];
        Assert.Throws<ArgumentException>(() => AuthenticatedPolicySnapshot.Seal(EmptyPolicy(), Guid.NewGuid(), 1, wrong));
        Assert.Throws<ArgumentException>(() =>
            AuthenticatedPolicySnapshot.Open(new byte[100], Guid.NewGuid(), 1, wrong));
    }

    /// <summary>Malformed or unsupported policy headers cannot be sealed as trusted snapshots.</summary>
    [Fact]
    public void InvalidPolicyHeaderCannotSeal()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            Assert.Throws<InvalidDataException>(() =>
                AuthenticatedPolicySnapshot.Seal([1, 2, 3], Guid.NewGuid(), 1, key));
            var badVersion = EmptyPolicy();
            BinaryPrimitives.WriteUInt32LittleEndian(badVersion.AsSpan(4, 4), 2);
            Assert.Throws<InvalidDataException>(() =>
                AuthenticatedPolicySnapshot.Seal(badVersion, Guid.NewGuid(), 1, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Sealing and opening never mutate the caller's plaintext, ciphertext or key.</summary>
    [Fact]
    public void SourceArraysRemainUnchanged()
    {
        var original = RegistryPolCandidateEncoder.Encode([Machine], "Computer");
        var saved = (byte[])original.Clone();
        var key = RandomNumberGenerator.GetBytes(32);
        var savedKey = (byte[])key.Clone();
        try
        {
            var op = Guid.NewGuid();
            var envelope = AuthenticatedPolicySnapshot.Seal(original, op, 1, key);
            var savedEnvelope = (byte[])envelope.Clone();
            var decrypted = AuthenticatedPolicySnapshot.Open(envelope, op, 1, key);
            decrypted[0] ^= 1;
            Assert.Equal(saved, original);
            Assert.Equal(savedKey, key);
            Assert.Equal(savedEnvelope, envelope);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Neither the cryptographic envelope nor successful decryption proves baseline provenance.</summary>
    [Fact]
    public void CallerCanEncryptDifferentPolicyUnderSameIdentity()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var op = Guid.NewGuid();
            var source = EmptyPolicy();
            var alternate = RegistryPolCandidateEncoder.Encode([Machine], "Computer");
            var first = AuthenticatedPolicySnapshot.Seal(source, op, 1, key);
            var second = AuthenticatedPolicySnapshot.Seal(alternate, op, 1, key);
            Assert.Equal(source, AuthenticatedPolicySnapshot.Open(first, op, 1, key));
            Assert.Equal(alternate, AuthenticatedPolicySnapshot.Open(second, op, 1, key));
            Assert.NotEqual(first, second);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static byte[] EmptyPolicy() => [80, 82, 101, 103, 1, 0, 0, 0];
}
