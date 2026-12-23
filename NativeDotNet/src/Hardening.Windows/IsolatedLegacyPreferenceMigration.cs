// <copyright file="IsolatedLegacyPreferenceMigration.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Strict copy-only migration from legacy JSON into Windows DPAPI-protected preference envelopes,
/// confined to disposable native build-output test directories.
/// </summary>
/// <remarks>
/// The source legacy file is held with deny-write/delete sharing while the encrypted copy commits.
/// The original plaintext source is NEVER removed or modified by this component. Fingerprints
/// prove source consistency, not identity, provenance, generation custody or production authority.
/// This is not a production profile migration mechanism or a privileged policy operation.
/// </remarks>
public static class IsolatedLegacyPreferenceMigration
{
    private const int MaximumLegacyBytes = 4096;
    private const string LegacyName = "application-preferences.json";
    private const string EncryptedName = "isolated-preferences.envelope";
    private static readonly UTF8Encoding Utf8 = new(false, true);

    /// <summary>Read-only bounded legacy source preview; never creates encrypted or migration artifacts.</summary>
    /// <param name="isolatedDirectory">Existing disposable test-output directory.</param>
    /// <returns>Non-authorizing source fingerprint and validated draft.</returns>
    public static LegacyPreferenceMigrationSnapshot Preview(string isolatedDirectory)
    {
        _ = new IsolatedProtectedPreferenceDraftStore(isolatedDirectory);
        using FileStream legacy = OpenLegacy(isolatedDirectory);
        string sourcePath = Path.Combine(isolatedDirectory, LegacyName);
        return ReadHeldVerifiedSnapshot(legacy, sourcePath);
    }

    /// <summary>
    /// Copy into a new, independently supplied generation, retaining the original source byte-for-byte.
    /// A matching snapshot hash is required to prevent unintended migration of a changed source.
    /// </summary>
    /// <param name="isolatedDirectory">Existing disposable migration test directory.</param>
    /// <param name="previouslyInspectedSha256">Expected fingerprint of the held original source.</param>
    /// <param name="externallyTrustedNewGeneration">Caller-validated test generation.</param>
    /// <param name="afterFlushBeforeReplace">Optional isolated interruption test hook.</param>
    /// <returns>Read-only source snapshot metadata; never persistent Save authority.</returns>
    public static LegacyPreferenceMigrationSnapshot MigrateCopy(
        string isolatedDirectory,
        string previouslyInspectedSha256,
        Guid externallyTrustedNewGeneration,
        Action? afterFlushBeforeReplace = null)
    {
        if (externallyTrustedNewGeneration == Guid.Empty)
        {
            throw new ArgumentException("Trusted nonempty destination generation required.", nameof(externallyTrustedNewGeneration));
        }

        if (!IsCanonicalFingerprint(previouslyInspectedSha256))
        {
            throw new InvalidDataException("A canonical previously inspected legacy fingerprint is required.");
        }

        var encryptedStore = new IsolatedProtectedPreferenceDraftStore(isolatedDirectory);
        string target = Path.Combine(isolatedDirectory, EncryptedName);
        using FileStream legacy = OpenLegacy(isolatedDirectory);
        string sourcePath = Path.Combine(isolatedDirectory, LegacyName);
        OpenedFileInspection initial = ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(
            legacy, sourcePath);
        if (!initial.Accepted)
        {
            throw new InvalidDataException("Held legacy source identity is unqualified.");
        }

        LegacyPreferenceMigrationSnapshot snapshot = ReadHeldVerifiedSnapshot(legacy, sourcePath);
        ReadOnlyHeldLegacyFileIdentity.RequireContinuousIdentity(legacy, sourcePath, initial);
        if (!string.Equals(snapshot.SourceSha256, previouslyInspectedSha256, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Legacy preferences changed since read-only migration preview.");
        }

        if (File.Exists(target))
        {
            throw new InvalidDataException("Existing encrypted preferences cannot be replaced by legacy migration.");
        }

        // Lock on the open legacy FILE is retained for the entire encrypted transaction.
        // The destination Store additionally holds its own exclusive transaction lock.
        encryptedStore.Save(snapshot.Draft, externallyTrustedNewGeneration, Guid.Empty, afterFlushBeforeReplace);
        if (encryptedStore.Load(externallyTrustedNewGeneration) != snapshot.Draft)
        {
            throw new InvalidDataException("Encrypted migration verification failed.");
        }

        ReadOnlyHeldLegacyFileIdentity.RequireContinuousIdentity(legacy, sourcePath, initial);
        return snapshot;
    }

    private static FileStream OpenLegacy(string isolatedDirectory)
    {
        string path = Path.Combine(isolatedDirectory, LegacyName);

        // No symlink/junction reference can be treated as a verified ordinary legacy source.
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != default(FileAttributes))
        {
            throw new InvalidDataException("Legacy preference reparse-point files are rejected.");
        }

        // ShareRead deliberately denies write and delete while this descriptor is held.
        // It is not a cross-reboot or parent-chain namespace custody guarantee.
        var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != default(FileAttributes))
            {
                throw new InvalidDataException("Legacy source identity changed during preflight.");
            }

            OpenedFileInspection held = ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(
                stream, path);
            if (!held.Accepted)
            {
                throw new InvalidDataException("Opened legacy file handle identity is unqualified.");
            }

            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private static LegacyPreferenceMigrationSnapshot ReadHeldVerifiedSnapshot(
        FileStream stream, string localSourcePath)
    {
        OpenedFileInspection before =
            ReadOnlyHeldLegacyFileIdentity.InspectOpenedFile(stream, localSourcePath);
        if (!before.Accepted)
        {
            throw new InvalidDataException("Held legacy file identity unavailable before decoding.");
        }

        LegacyPreferenceMigrationSnapshot snapshot = ReadSnapshot(stream);
        ReadOnlyHeldLegacyFileIdentity.RequireContinuousIdentity(stream, localSourcePath, before);
        return snapshot;
    }

    private static LegacyPreferenceMigrationSnapshot ReadSnapshot(FileStream stream)
    {
        if (stream.Length is < 1 or > MaximumLegacyBytes)
        {
            throw new InvalidDataException("Legacy preference JSON exceeds bounded size.");
        }

        byte[] bytes = new byte[(int)stream.Length];
        try
        {
            stream.ReadExactly(bytes);

            // Strict codec disallows unknown, duplicated or privileged fields and invalid choices.
            ApplicationPreferencePreview draft =
                ApplicationPreferencePreviewCodec.Import(Utf8.GetString(bytes));
            string sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));
            return new(draft, sha256, bytes.Length);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException("Legacy preference JSON is not valid UTF-8.", exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static bool IsCanonicalFingerprint(string? fingerprint) =>
        fingerprint is { Length: 64 } &&
        fingerprint.All(static c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));
}
