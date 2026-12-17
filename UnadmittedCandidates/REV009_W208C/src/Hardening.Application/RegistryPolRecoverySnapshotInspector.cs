// <copyright file="RegistryPolRecoverySnapshotInspector.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

using System.Security.Cryptography;
using Hardening.Persistence;
using Hardening.Windows;

/// <summary>
/// Correlates a caller-authenticated in-memory policy snapshot with the exact captured
/// baseline of a read-only rehearsal. It cannot authorize or execute policy recovery.
/// </summary>
public static class RegistryPolRecoverySnapshotInspector
{
    /// <summary>
    /// Verifies that an authenticated envelope contains the precise bytes previously
    /// captured by the rehearsal, then classifies caller-supplied observed policy bytes.
    /// </summary>
    /// <param name="rehearsal">The independently captured in-memory transaction rehearsal.</param>
    /// <param name="envelope">The untrusted AES-GCM snapshot envelope.</param>
    /// <param name="generation">The independently expected nonzero generation.</param>
    /// <param name="key">The externally managed 256-bit snapshot key.</param>
    /// <param name="observed">Untrusted current policy bytes, or null when unavailable.</param>
    /// <returns>An untrusted diagnostic state, never authorization to restore or apply policy.</returns>
    public static RegistryPolObservedState Assess(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] envelope,
        ulong generation,
        ReadOnlySpan<byte> key,
        byte[]? observed)
    {
        ArgumentNullException.ThrowIfNull(rehearsal);
        ArgumentNullException.ThrowIfNull(envelope);
        var recovered = AuthenticatedPolicySnapshot.Open(
            envelope,
            rehearsal.CapturedJournal.OperationId,
            generation,
            key);
        try
        {
            var captured = rehearsal.CopyCapturedPolicy();
            try
            {
                // Structural validation is separate from AES-GCM authentication:
                // caller-controlled plaintext can be authentic yet malformed.
                _ = RegistryPolicy.Parse(recovered);
                if (!CryptographicOperations.FixedTimeEquals(recovered, captured))
                {
                    throw new InvalidDataException("Encrypted policy snapshot differs from captured original.");
                }

                // Observations can change after reading and can never grant write authority.
                return rehearsal.InspectObservedPolicy(observed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(captured);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recovered);
        }
    }
}
