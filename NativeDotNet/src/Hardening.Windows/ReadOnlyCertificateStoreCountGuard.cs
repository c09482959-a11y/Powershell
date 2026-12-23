// <copyright file="ReadOnlyCertificateStoreCountGuard.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.IO;
using System.Security;
using System.Security.Cryptography;

/// <summary>Bounded native read-only certificate-store capture. No policy modifications or trust verdicts.</summary>
public static class ReadOnlyCertificateStoreCountGuard
{
    /// <summary>Maps missing, corrupt or unsupported read-only provider information to Unknown.</summary>
    /// <param name="readCount">One read-only store callback, not an authorization source.</param>
    /// <returns>Anonymous registered count in [0,4096], otherwise null (Unknown).</returns>
    public static int? TryReadCount(Func<int>? readCount)
    {
        if (readCount is null)
        {
            return null;
        }

        try
        {
            int count = readCount();
            return count is >= 0 and <= 4096 ? count : null;
        }
        catch (Exception error) when (error is CryptographicException or IOException or
            UnauthorizedAccessException or SecurityException or ArgumentException or
            InvalidOperationException or NotSupportedException)
        {
            return null;
        }
    }
}
