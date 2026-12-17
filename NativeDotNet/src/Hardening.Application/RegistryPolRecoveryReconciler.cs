// <copyright file="RegistryPolRecoveryReconciler.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>
/// Correlates independently supplied authenticated policy evidence, journal phase and
/// observed full-file policy state without executing any recovery or security change.
/// </summary>
public static class RegistryPolRecoveryReconciler
{
    private const int MaximumObservationBytes = 16 * 1024 * 1024;

    /// <summary>Inspects independently supplied journal/snapshot/observation evidence.</summary>
    /// <param name="rehearsal">The immutable in-memory transaction capture.</param>
    /// <param name="journalEnvelope">Caller-supplied authenticated journal bytes.</param>
    /// <param name="anchor">An independently supplied expected journal digest and generation.</param>
    /// <param name="journalKey">The caller-supplied journal authentication key.</param>
    /// <param name="policyEnvelope">The caller-supplied encrypted original policy snapshot.</param>
    /// <param name="policyKey">The caller-supplied policy decryption key.</param>
    /// <param name="observed">Optional read-only observed current policy bytes.</param>
    /// <returns>Only a diagnostic classification; no value is an authorization token.</returns>
    public static RegistryPolReconciliationDiagnostic Assess(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journalEnvelope,
        JournalAnchor anchor,
        ReadOnlySpan<byte> journalKey,
        byte[] policyEnvelope,
        ReadOnlySpan<byte> policyKey,
        byte[]? observed)
    {
        return AssessCore(
            rehearsal,
            journalEnvelope,
            anchor,
            journalKey,
            policyEnvelope,
            null,
            policyKey,
            observed);
    }

    /// <summary>Reconciles a current journal against an independently receipted immutable original.</summary>
    /// <param name="rehearsal">The separately captured in-memory transaction evidence.</param>
    /// <param name="journalEnvelope">Caller-supplied current authenticated journal bytes.</param>
    /// <param name="anchor">Independently supplied current journal receipt and generation.</param>
    /// <param name="journalKey">Externally held current journal key.</param>
    /// <param name="policyEnvelope">Caller-supplied immutable original ciphertext.</param>
    /// <param name="originalReceipt">Independently supplied immutable original ciphertext receipt.</param>
    /// <param name="policyKey">Externally held original snapshot key.</param>
    /// <param name="observed">Optional observed whole-file policy bytes.</param>
    /// <returns>An untrusted diagnostic classification, not permission for policy changes.</returns>
    public static RegistryPolReconciliationDiagnostic Assess(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journalEnvelope,
        JournalAnchor anchor,
        ReadOnlySpan<byte> journalKey,
        byte[] policyEnvelope,
        OriginalPolicySnapshotAnchor originalReceipt,
        ReadOnlySpan<byte> policyKey,
        byte[]? observed)
    {
        ArgumentNullException.ThrowIfNull(originalReceipt);
        return AssessCore(
            rehearsal,
            journalEnvelope,
            anchor,
            journalKey,
            policyEnvelope,
            originalReceipt,
            policyKey,
            observed);
    }

    private static RegistryPolReconciliationDiagnostic AssessCore(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journalEnvelope,
        JournalAnchor anchor,
        ReadOnlySpan<byte> journalKey,
        byte[] policyEnvelope,
        OriginalPolicySnapshotAnchor? originalReceipt,
        ReadOnlySpan<byte> policyKey,
        byte[]? observed)
    {
        ArgumentNullException.ThrowIfNull(rehearsal);
        ArgumentNullException.ThrowIfNull(journalEnvelope);
        ArgumentNullException.ThrowIfNull(anchor);
        ArgumentNullException.ThrowIfNull(policyEnvelope);

        // Read each caller-owned input only once before the two authentication passes.
        var journalBytes = (byte[])journalEnvelope.Clone();
        var snapshotBytes = (byte[])policyEnvelope.Clone();
        var observation = observed is null || observed.Length > MaximumObservationBytes
            ? null
            : (byte[])observed.Clone();
        var journalSecret = journalKey.ToArray();
        var policySecret = policyKey.ToArray();
        try
        {
            var state = originalReceipt is null
                ? RegistryPolEvidenceChainInspector.Assess(
                    rehearsal, journalBytes, anchor, journalSecret, snapshotBytes, policySecret, observation)
                : RegistryPolEvidenceChainInspector.Assess(
                    rehearsal,
                    journalBytes,
                    anchor,
                    journalSecret,
                    snapshotBytes,
                    originalReceipt,
                    policySecret,
                    observation);
            var journal = JournalAnchorValidation.Open(
                journalBytes, anchor, journalSecret, Catalog.LoadEmbedded());
            int verified = journal.Steps.TakeWhile(s => s.Phase == StepPhase.Verified).Count();
            var status = Classify(state, journal, verified, observation);
            return new(status, state, verified, journal.Committed, journal.RequiresReconciliation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(journalSecret);
            CryptographicOperations.ZeroMemory(policySecret);
        }
    }

    private static RegistryPolReconciliationStatus Classify(
        RegistryPolObservedState state,
        RecoveryJournal journal,
        int verified,
        byte[]? observed)
    {
        if (journal.Committed)
        {
            return state is RegistryPolObservedState.MatchesProposed or RegistryPolObservedState.MatchesBoth
                ? RegistryPolReconciliationStatus.ReportedCommitMatchesProposal
                : RegistryPolReconciliationStatus.ReportedCommitContradicted;
        }

        return state switch
        {
            RegistryPolObservedState.Unknown => RegistryPolReconciliationStatus.Unavailable,
            RegistryPolObservedState.Diverged => RegistryPolReconciliationStatus.Diverged,
            RegistryPolObservedState.MatchesBoth => RegistryPolReconciliationStatus.AmbiguousNoOp,
            RegistryPolObservedState.MatchesCaptured => verified == 0 &&
                journal.Steps.All(s => s.Phase == StepPhase.Captured)
                    ? RegistryPolReconciliationStatus.OriginalUnchanged
                    : RegistryPolReconciliationStatus.OriginalAfterProgress,
            RegistryPolObservedState.MatchesProposed => RegistryPolReconciliationStatus.ProposedWithoutCommit,
            RegistryPolObservedState.MatchesIntermediate => ClassifyIntermediate(journal, verified, observed),
            _ => throw new InvalidDataException("Unsupported observed policy classification."),
        };
    }

    private static RegistryPolReconciliationStatus ClassifyIntermediate(
        RecoveryJournal journal,
        int verified,
        byte[]? observed)
    {
        if (observed is null)
        {
            return RegistryPolReconciliationStatus.Unavailable;
        }

        string digest = Convert.ToHexString(SHA256.HashData(observed));
        var matchingBoundaries = journal.Steps
            .Take(journal.Steps.Count - 1)
            .Select((step, index) => (step.DesiredDigest, Boundary: index + 1))
            .Where(step => string.Equals(step.DesiredDigest, digest, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        if (matchingBoundaries.Length != 1)
        {
            return RegistryPolReconciliationStatus.AmbiguousIntermediate;
        }

        int boundary = matchingBoundaries[0].Boundary;
        if (boundary == verified)
        {
            return RegistryPolReconciliationStatus.MatchesVerifiedBoundary;
        }

        return boundary > verified
            ? RegistryPolReconciliationStatus.JournalBehindObservation
            : RegistryPolReconciliationStatus.JournalAheadOfObservation;
    }
}
