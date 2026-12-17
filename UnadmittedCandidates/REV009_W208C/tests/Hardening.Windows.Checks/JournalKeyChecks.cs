// <copyright file="JournalKeyChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Security.Cryptography;
using Hardening.Windows;

/// <summary>Contains checks for same-user DPAPI round trip using fixture material.</summary>
internal static class JournalKeyChecks
{
    /// <summary>Executes the checks for same-user DPAPI round trip using fixture material.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        void Reject(Action action, string label)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var key = RandomNumberGenerator.GetBytes(32);
        var id = Guid.NewGuid();
        byte[]? recovered = null;
        try
        {
            var blob = JournalKeyProtection.Protect(key, id);
            Check(!blob.AsSpan().SequenceEqual(key), "DPAPI ciphertext differs from fixture key");
            recovered = JournalKeyProtection.Unprotect(blob, id);
            Check(CryptographicOperations.FixedTimeEquals(key, recovered), "DPAPI same-user roundtrip");
            Reject(() => JournalKeyProtection.Unprotect(blob, Guid.NewGuid()), "DPAPI operation binding");
            var altered = (byte[])blob.Clone();
            altered[altered.Length / 2] ^= 1;
            Reject(() => JournalKeyProtection.Unprotect(altered, id), "DPAPI tampered fixture");
            Reject(() => JournalKeyProtection.Protect(new byte[16], id), "DPAPI invalid key length");
            Reject(() => JournalKeyProtection.Protect(key, Guid.Empty), "DPAPI empty operation");
            Reject(() => JournalKeyProtection.Unprotect(Array.Empty<byte>(), id), "DPAPI empty blob");
            Reject(() => JournalKeyProtection.Unprotect(new byte[16385], id), "DPAPI oversized blob");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (recovered is not null)
            {
                CryptographicOperations.ZeroMemory(recovered);
            }
        }

        return count;
    }
}