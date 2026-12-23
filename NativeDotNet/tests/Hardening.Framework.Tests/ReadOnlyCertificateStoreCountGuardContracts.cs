// <copyright file="ReadOnlyCertificateStoreCountGuardContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.IO;
using System.Security;
using System.Security.Cryptography;
using Xunit;

/// <summary>Nonprivileged native store-count fault injection and strict data bounds.</summary>
public sealed class ReadOnlyCertificateStoreCountGuardContracts
{
    /// <summary>Only bounded anonymous values survive admission.</summary>
    /// <param name="count">Synthetic read-only source value.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4095)]
    [InlineData(4096)]
    public void AdmitsOnlyBoundedAnonymousCounts(int count)
    {
        int? observed = ReadOnlyCertificateStoreCountGuard.TryReadCount(() => count);
        Assert.Equal(count, observed);
        Assert.Contains(
            "registered=" + count.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ReadOnlyExploitCertificateObservations.SummarizeIntermediateCaPopulation(observed),
            StringComparison.Ordinal);
        Assert.Contains(
            "registered=" + count.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ReadOnlyExploitCertificateObservations.SummarizeDisallowedCertificatePopulation(observed),
            StringComparison.Ordinal);
    }

    /// <summary>Negative and oversized values must never appear as success.</summary>
    /// <param name="count">Invalid provider count.</param>
    [Theory]
    [InlineData(-1)]
    [InlineData(4097)]
    [InlineData(int.MaxValue)]
    public void InvalidCountFailsClosed(int count) =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(() => count));

    /// <summary>No source must mean unknown, not empty.</summary>
    [Fact]
    public void MissingSourceFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(null));

    /// <summary>Unsupported host providers do not crash the unprivileged UI.</summary>
    [Fact]
    public void UnsupportedProviderFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => throw new NotSupportedException("Simulated provider unsupported")));

    /// <summary>Untrusted provider failures must remain unknown.</summary>
    [Fact]
    public void IoFailureFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => throw new IOException("Simulated certificate-store failure")));

    /// <summary>Native cryptographic failure cannot imply compliance.</summary>
    [Fact]
    public void CryptoFailureFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => throw new CryptographicException("Simulated certificate provider failure")));

    /// <summary>Read-only access denial remains unknown.</summary>
    [Fact]
    public void AccessDeniedFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => throw new UnauthorizedAccessException("Simulated access denial")));

    /// <summary>Security boundaries may reject nonprivileged read access.</summary>
    [Fact]
    public void SecurityFailureFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => throw new SecurityException("Simulated security boundary")));

    /// <summary>Provider state changes do not imply a registered count.</summary>
    [Fact]
    public void InvalidStateFailsClosed() =>
        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => throw new InvalidOperationException("Provider unavailable")));

    /// <summary>Malformed provider requests are reported unknown.</summary>
    [Fact]
    public void InvalidArgumentFailsClosed()
    {
        static int InvalidProviderRead(string provider)
        {
            ArgumentException.ThrowIfNullOrEmpty(provider);
            throw new ArgumentException("Provider argument malformed", nameof(provider));
        }

        Assert.Null(ReadOnlyCertificateStoreCountGuard.TryReadCount(
            () => InvalidProviderRead("provider")));
    }

    /// <summary>Source is evaluated at most once; no hidden retry.</summary>
    [Fact]
    public void CaptureIsSinglePass()
    {
        int attempts = 0;
        int? value = ReadOnlyCertificateStoreCountGuard.TryReadCount(() =>
        {
            attempts++;
            return 2;
        });
        Assert.Equal(2, value);
        Assert.Equal(1, attempts);
    }
}
