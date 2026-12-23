// <copyright file="ReadOnlyPreferenceCryptoDiagnostic.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.Cryptography;

/// <summary>Real current-user DPAPI + AES-GCM validation, always non-authorizing.</summary>
/// <remarks>
/// A same-user diagnostic does not prove cross-account denial, trusted durable generation,
/// path/ACL custody, atomic file replace, crash-safe recovery or safe settings migration.
/// </remarks>
public static class ReadOnlyPreferenceCryptoDiagnostic
{
    /// <summary>Runs entirely on transient memory and returns no sensitive settings or ciphertext.</summary>
    /// <returns>In-memory-only diagnostic result without policy or storage authority.</returns>
    public static PreferenceCryptoDiagnosticReport RunCurrentUser()
    {
        byte[]? envelope = null;
        byte[]? tagCorruption = null;
        byte[]? wrappedCorruption = null;
        try
        {
            var draft = ApplicationPreferencePreviewCodec.Defaults() with
            {
                Theme = "Enterprise Light",
                Density = "Compact",
                ReducedMotion = true,
                AssessmentTimeoutSeconds = 77,
            };
            Guid generation = Guid.NewGuid();
            envelope = UserBoundPreferenceEnvelope.Protect(draft, generation);
            bool valid = UserBoundPreferenceEnvelope.Unprotect(envelope, generation) == draft;

            tagCorruption = (byte[])envelope.Clone();
            tagCorruption[39] ^= 1;
            bool tagRejected = Reject(() =>
                UserBoundPreferenceEnvelope.Unprotect(tagCorruption, generation));

            wrappedCorruption = (byte[])envelope.Clone();
            wrappedCorruption[60] ^= 1;
            bool wrappedRejected = Reject(() =>
                UserBoundPreferenceEnvelope.Unprotect(wrappedCorruption, generation));

            bool generationRejected = Reject(() =>
                UserBoundPreferenceEnvelope.Unprotect(envelope, Guid.NewGuid()));

            return new(valid, tagRejected, wrappedRejected, generationRejected, false);
        }
        catch (Exception error) when (error is IOException or InvalidDataException or
            CryptographicException or UnauthorizedAccessException or
            ArgumentException or InvalidOperationException or
            System.Security.SecurityException)
        {
            return new(false, false, false, false, false);
        }
        finally
        {
            if (envelope is not null)
            {
                CryptographicOperations.ZeroMemory(envelope);
            }

            if (tagCorruption is not null)
            {
                CryptographicOperations.ZeroMemory(tagCorruption);
            }

            if (wrappedCorruption is not null)
            {
                CryptographicOperations.ZeroMemory(wrappedCorruption);
            }
        }
    }

    /// <summary>Fail-closed status text. An injected report can never authorize persistent Save.</summary>
    /// <param name="report">Non-authorizing, potentially incomplete test report.</param>
    /// <returns>Bounded status that never grants persistence authority.</returns>
    public static string Format(PreferenceCryptoDiagnosticReport? report)
    {
        const string limits = "This memory-only test never permits Settings Save, migration, " +
            "Windows policy Apply/Reset, or persistent storage. ";
        if (report is null || report.PersistenceAuthorized)
        {
            return limits + "No qualifying current-user encryption diagnostic evidence.";
        }

        if (!report.SameUserRoundtripPassed || !report.CorruptedCiphertextRejected ||
            !report.CorruptedWrappedKeyRejected || !report.IncorrectGenerationRejected)
        {
            return limits + "One or more required same-user protection checks failed.";
        }

        return limits + "Current-user DPAPI roundtrip and three negative checks passed. " +
            "Cross-user access and durable custody have NOT been qualified.";
    }

    private static bool Reject(Func<ApplicationPreferencePreview> action)
    {
        try
        {
            _ = action();
            return false;
        }
        catch (Exception e) when (e is InvalidDataException or CryptographicException)
        {
            return true;
        }
    }
}
