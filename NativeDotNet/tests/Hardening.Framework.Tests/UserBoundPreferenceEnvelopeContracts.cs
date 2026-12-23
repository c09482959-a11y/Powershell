// <copyright file="UserBoundPreferenceEnvelopeContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using System.Text;
using Xunit;

/// <summary>Same-user DPAPI fixture and authenticated nonprivileged preferences; never tests policy writes.</summary>
public sealed class UserBoundPreferenceEnvelopeContracts
{
    /// <summary>Verifies windows user bound random key round trip requires external generation.</summary>
    [Fact]
    public void WindowsUserBoundRandomKeyRoundTripRequiresExternalGeneration()
    {
        Guid id = Guid.NewGuid();
        ApplicationPreferencePreview source = ApplicationPreferencePreviewCodec.Defaults() with
        {
            Theme = "Enterprise Light",
            Density = "Compact",
            MaxParallelAssessments = 3,
            AssessmentTimeoutSeconds = 72,
            ReducedMotion = true,
        };
        byte[] protectedBytes = UserBoundPreferenceEnvelope.Protect(source, id);
        Assert.True(protectedBytes.Length > 80);
        Assert.True(protectedBytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes("Enterprise Light")) < 0);
        Assert.Equal(source, UserBoundPreferenceEnvelope.Unprotect(protectedBytes, id));
        Assert.False(source.NotificationsEnabled);
    }

    /// <summary>Verifies distinct user bound keys yield distinct envelopes even for same generation.</summary>
    [Fact]
    public void DistinctUserBoundKeysYieldDistinctEnvelopesEvenForSameGeneration()
    {
        Guid id = Guid.NewGuid();
        var original = ApplicationPreferencePreviewCodec.Defaults();
        byte[] first = UserBoundPreferenceEnvelope.Protect(original, id);
        byte[] second = UserBoundPreferenceEnvelope.Protect(original, id);
        Assert.False(first.AsSpan().SequenceEqual(second));
        Assert.Equal(original, UserBoundPreferenceEnvelope.Unprotect(first, id));
        Assert.Equal(original, UserBoundPreferenceEnvelope.Unprotect(second, id));
    }

    /// <summary>Verifies generation is never inferred from untrusted header.</summary>
    [Fact]
    public void GenerationIsNeverInferredFromUntrustedHeader()
    {
        var source = UserBoundPreferenceEnvelope.Protect(
            ApplicationPreferencePreviewCodec.Defaults(), Guid.NewGuid());
        Assert.Throws<InvalidDataException>(() =>
            UserBoundPreferenceEnvelope.Unprotect(source, Guid.NewGuid()));
        Assert.Throws<ArgumentException>(() =>
            UserBoundPreferenceEnvelope.Unprotect(source, Guid.Empty));
        Assert.Throws<ArgumentException>(() =>
            UserBoundPreferenceEnvelope.Protect(ApplicationPreferencePreviewCodec.Defaults(), Guid.Empty));
    }

    /// <summary>Verifies single byte corruption never produces trusted preferences.</summary>
    /// <param name="index">Input used by this test contract.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(21)]
    [InlineData(22)]
    [InlineData(23)]
    [InlineData(26)]
    [InlineData(27)]
    [InlineData(38)]
    [InlineData(39)]
    [InlineData(54)]
    [InlineData(60)]
    public void SingleByteCorruptionNeverProducesTrustedPreferences(int index)
    {
        Guid id = Guid.NewGuid();
        byte[] source = UserBoundPreferenceEnvelope.Protect(ApplicationPreferencePreviewCodec.Defaults(), id);
        source[index] ^= 1;
        Exception? failure = Record.Exception(() => UserBoundPreferenceEnvelope.Unprotect(source, id));
        Assert.NotNull(failure);
        Assert.True(failure is InvalidDataException or CryptographicException);
    }

    /// <summary>Verifies ciphertext and wrapped key mutations fail authentication.</summary>
    [Fact]
    public void CiphertextAndWrappedKeyMutationsFailAuthentication()
    {
        Guid id = Guid.NewGuid();
        byte[] source = UserBoundPreferenceEnvelope.Protect(ApplicationPreferencePreviewCodec.Defaults(), id);
        byte[] keyTamper = (byte[])source.Clone();
        keyTamper[57] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => UserBoundPreferenceEnvelope.Unprotect(keyTamper, id));
        byte[] payloadTamper = (byte[])source.Clone();
        payloadTamper[^1] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() => UserBoundPreferenceEnvelope.Unprotect(payloadTamper, id));
    }

    /// <summary>Verifies empty truncated extra and oversize frames are rejected.</summary>
    [Fact]
    public void EmptyTruncatedExtraAndOversizeFramesAreRejected()
    {
        Guid id = Guid.NewGuid();
        byte[] source = UserBoundPreferenceEnvelope.Protect(ApplicationPreferencePreviewCodec.Defaults(), id);
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Unprotect([], id));
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Unprotect(source.AsSpan(0, 54), id));
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Unprotect(source.AsSpan(0, source.Length - 1), id));
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Unprotect([.. source, (byte)1], id));
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Unprotect(new byte[20736], id));
    }

    /// <summary>Verifies unsupported preferences cannot be encrypted as authority.</summary>
    [Fact]
    public void UnsupportedPreferencesCannotBeEncryptedAsAuthority()
    {
        var unsafeSettings = ApplicationPreferencePreviewCodec.Defaults() with { NotificationsEnabled = true };
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Protect(unsafeSettings, Guid.NewGuid()));
        var futureSchema = ApplicationPreferencePreviewCodec.Defaults() with { SchemaVersion = 999 };
        Assert.Throws<InvalidDataException>(() => UserBoundPreferenceEnvelope.Protect(futureSchema, Guid.NewGuid()));
    }

    /// <summary>Verifies no preference root or windows policy is required for memory round trip.</summary>
    [Fact]
    public void NoPreferenceRootOrWindowsPolicyIsRequiredForMemoryRoundTrip()
    {
        Guid id = Guid.NewGuid();
        string absent = Path.Combine(
            AppContext.BaseDirectory, "never-create-preference-root-" + Guid.NewGuid().ToString("N"));
        Assert.False(Directory.Exists(absent));
        var preview = UserBoundPreferenceEnvelope.Unprotect(
            UserBoundPreferenceEnvelope.Protect(ApplicationPreferencePreviewCodec.Defaults(), id), id);
        Assert.Equal("Refined Indigo", preview.Theme);
        Assert.False(Directory.Exists(absent));
    }
}
