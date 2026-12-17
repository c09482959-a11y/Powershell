// <copyright file="RegistryPolEvidenceChainInspector.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>
/// Compares a separately anchored journal and encrypted original policy snapshot to a
/// single in-memory rehearsal. This is read-only and does not establish anchor custody.
/// </summary>
public static class RegistryPolEvidenceChainInspector
{
    /// <summary>Authenticates both envelopes and their complete recorded byte-hash lineage.</summary>
    /// <param name="rehearsal">The independently prepared in-memory transaction evidence.</param>
    /// <param name="journalEnvelope">Untrusted authenticated journal envelope.</param>
    /// <param name="anchor">Independently supplied journal identity/generation/digest expectations.</param>
    /// <param name="journalKey">Externally protected journal authentication key.</param>
    /// <param name="policyEnvelope">Untrusted encrypted captured Registry.pol snapshot.</param>
    /// <param name="policyKey">Externally protected policy encryption key.</param>
    /// <param name="observed">Optional untrusted observed current Registry.pol bytes.</param>
    /// <returns>A diagnostic read-only comparison, never permission to apply or restore.</returns>
    public static RegistryPolObservedState Assess(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journalEnvelope,
        JournalAnchor anchor,
        ReadOnlySpan<byte> journalKey,
        byte[] policyEnvelope,
        ReadOnlySpan<byte> policyKey,
        byte[]? observed)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        return AssessCore(
            rehearsal,
            journalEnvelope,
            anchor,
            journalKey,
            policyEnvelope,
            anchor.Generation,
            policyKey,
            observed);
    }

    /// <summary>Authenticates an immutable original snapshot at its own generation independently of a later journal.</summary>
    /// <param name="rehearsal">The independently captured in-memory transaction evidence.</param>
    /// <param name="journalEnvelope">Untrusted authenticated journal envelope.</param>
    /// <param name="anchor">Separately supplied current journal receipt.</param>
    /// <param name="journalKey">Externally held journal authentication key.</param>
    /// <param name="policyEnvelope">Untrusted encrypted immutable original envelope.</param>
    /// <param name="originalReceipt">Independently supplied original ciphertext receipt and generation.</param>
    /// <param name="policyKey">Externally held snapshot decryption key.</param>
    /// <param name="observed">Untrusted current policy bytes, when present.</param>
    /// <returns>Only a diagnostic state; never authorization to apply or restore.</returns>
    public static RegistryPolObservedState Assess(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journalEnvelope,
        JournalAnchor anchor,
        ReadOnlySpan<byte> journalKey,
        byte[] policyEnvelope,
        OriginalPolicySnapshotAnchor originalReceipt,
        ReadOnlySpan<byte> policyKey,
        byte[]? observed)
    {
        ArgumentNullException.ThrowIfNull(anchor);
        ArgumentNullException.ThrowIfNull(policyEnvelope);
        ArgumentNullException.ThrowIfNull(originalReceipt);
        if (originalReceipt.OperationId != anchor.OperationId ||
            originalReceipt.Generation != 1 ||
            originalReceipt.Generation > anchor.Generation ||
            originalReceipt.EnvelopeSha256 is null ||
            originalReceipt.EnvelopeSha256.Length != 64 ||
            !originalReceipt.EnvelopeSha256.All(char.IsAsciiHexDigit))
        {
            throw new InvalidDataException("Original snapshot receipt does not belong to the anchored journal.");
        }

        var digest = Convert.FromHexString(originalReceipt.EnvelopeSha256);
        if (!CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(policyEnvelope)))
        {
            throw new InvalidDataException("Original snapshot ciphertext differs from the independent receipt.");
        }

        return AssessCore(
            rehearsal,
            journalEnvelope,
            anchor,
            journalKey,
            policyEnvelope,
            originalReceipt.Generation,
            policyKey,
            observed);
    }

    private static RegistryPolObservedState AssessCore(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journalEnvelope,
        JournalAnchor anchor,
        ReadOnlySpan<byte> journalKey,
        byte[] policyEnvelope,
        ulong originalGeneration,
        ReadOnlySpan<byte> policyKey,
        byte[]? observed)
    {
        ArgumentNullException.ThrowIfNull(rehearsal);
        ArgumentNullException.ThrowIfNull(journalEnvelope);
        ArgumentNullException.ThrowIfNull(anchor);
        ArgumentNullException.ThrowIfNull(policyEnvelope);
        if (anchor.OperationId != rehearsal.CapturedJournal.OperationId)
        {
            throw new InvalidDataException("Anchored journal operation differs from captured rehearsal.");
        }

        var journal = JournalAnchorValidation.Open(
            journalEnvelope,
            anchor,
            journalKey,
            Catalog.LoadEmbedded());
        ValidateLineage(rehearsal, journal);

        // The journal and immutable original have separate authenticated generations.
        // The rehearsal's original bytes must match the recovered snapshot exactly.
        return RegistryPolRecoverySnapshotInspector.Assess(
            rehearsal,
            policyEnvelope,
            originalGeneration,
            policyKey,
            observed);
    }

    /// <summary>Checks every recorded step against original and proposed whole-file digest lineage.</summary>
    /// <param name="rehearsal">The independent immutable original transaction rehearsal.</param>
    /// <param name="journal">The separately authenticated journal evidence.</param>
    private static void ValidateLineage(RegistryPolTransactionRehearsal rehearsal, RecoveryJournal journal)
    {
        var original = rehearsal.CapturedJournal.Steps;
        if (journal.Steps.Count != original.Count || journal.Steps.Count == 0)
        {
            throw new InvalidDataException("Journal capture population differs from the original transaction.");
        }

        // Full-file before/after hash lineage is authenticated separately from the policy
        // snapshot. Phase changes are diagnostic; they cannot authorize machine writes.
        var captured = rehearsal.CopyCapturedPolicy();
        var proposed = rehearsal.CopyFinalCandidate();
        try
        {
            string priorDigest = Convert.ToHexString(SHA256.HashData(captured));
            for (int index = 0; index < original.Count; index++)
            {
                var actual = journal.Steps[index];
                var initial = original[index];
                if (!string.Equals(actual.Id, initial.Id, StringComparison.Ordinal) ||
                    !string.Equals(actual.BeforeDigest, initial.BeforeDigest, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(actual.DesiredDigest, initial.DesiredDigest, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(actual.BeforeDigest, priorDigest, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Recovery journal step identity or byte-hash lineage differs.");
                }

                priorDigest = actual.DesiredDigest;
            }

            if (!string.Equals(priorDigest, Convert.ToHexString(SHA256.HashData(proposed)), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Recovery journal does not terminate at the complete proposed policy.");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(captured);
            CryptographicOperations.ZeroMemory(proposed);
        }
    }
}
