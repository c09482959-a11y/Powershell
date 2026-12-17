// <copyright file="RegistryPolRecoveryReconcilerContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Hardening.Application;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;
using Xunit;

/// <summary>Tests non-authorizing reconciliation of encrypted and authenticated in-memory policy evidence.</summary>
public sealed class RegistryPolRecoveryReconcilerContracts
{
    private static readonly CatalogEntry[] RegistryControls = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>Captured-only journal and observed original form an unchanged diagnostic.</summary>
    [Fact]
    public void OriginalCapturedOnlyIsUnchanged()
    {
        var context = Make();
        var result = Assess(context, context.Rehearsal.CopyCapturedPolicy());
        Assert.Equal(RegistryPolReconciliationStatus.OriginalUnchanged, result.Status);
        Assert.Equal(0, result.VerifiedPrefixLength);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Uncommitted final bytes require external reconciliation.</summary>
    [Fact]
    public void ProposedPolicyWithoutCommitIsDistinct()
    {
        var context = Make();
        var result = Assess(context, context.Rehearsal.CopyFinalCandidate());
        Assert.Equal(RegistryPolReconciliationStatus.ProposedWithoutCommit, result.Status);
        Assert.False(result.ReportedCommitted);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Unavailable observation cannot establish a completed recovery.</summary>
    [Fact]
    public void MissingObservationIsUnavailable()
    {
        var context = Make();
        Assert.Equal(RegistryPolReconciliationStatus.Unavailable, Assess(context, null).Status);
    }

    /// <summary>An oversized caller observation is not admitted into classification.</summary>
    [Fact]
    public void OversizedObservationIsUnavailable()
    {
        var context = Make();
        Assert.Equal(
            RegistryPolReconciliationStatus.Unavailable,
            Assess(context, new byte[(16 * 1024 * 1024) + 1]).Status);
    }

    /// <summary>External policy drift is reported, not interpreted as a rollback success.</summary>
    [Fact]
    public void ForeignObservationIsDivergent()
    {
        var context = Make();
        var foreign = RegistryPolCandidateEncoder.Encode([RegistryControls[4]], "Computer");
        Assert.Equal(RegistryPolReconciliationStatus.Diverged, Assess(context, foreign).Status);
    }

    /// <summary>A reported intent with original policy bytes requires reconciliation.</summary>
    [Fact]
    public void OriginalAfterIntentIsNotAnUnchangedTransaction()
    {
        var context = Make();
        var first = context.Rehearsal.CapturedJournal.Steps[0];
        var journal = context.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
        var result = Assess(context with { Journal = journal }, context.Rehearsal.CopyCapturedPolicy());
        Assert.Equal(RegistryPolReconciliationStatus.OriginalAfterProgress, result.Status);
        Assert.True(result.JournalRequiresReconciliation);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Even a verified journal prefix cannot establish actual host writes.</summary>
    [Fact]
    public void VerifiedPrefixMatchesIntermediateObservation()
    {
        var context = Make();
        var first = context.Rehearsal.CapturedJournal.Steps[0];
        var journal = context.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest)
            .RecordVerification(first.Id, first.DesiredDigest);
        var intermediate = RegistryPolCandidateEncoder.Encode([RegistryControls[0]], "Computer");
        var result = Assess(context with { Journal = journal }, intermediate);
        Assert.Equal(RegistryPolReconciliationStatus.MatchesVerifiedBoundary, result.Status);
        Assert.Equal(1, result.VerifiedPrefixLength);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Observed intermediate changes with a captured-only journal are ahead of the record.</summary>
    [Fact]
    public void ObservedIntermediateAheadOfJournalIsDetected()
    {
        var context = Make();
        var intermediate = RegistryPolCandidateEncoder.Encode([RegistryControls[0]], "Computer");
        Assert.Equal(
            RegistryPolReconciliationStatus.JournalBehindObservation,
            Assess(context, intermediate).Status);
    }

    /// <summary>A verified two-step journal ahead of a one-step observation must be reconciled.</summary>
    [Fact]
    public void VerifiedJournalAheadOfObservedPolicyIsDetected()
    {
        var context = Make();
        var steps = context.Rehearsal.CapturedJournal.Steps;
        var first = steps[0];
        var second = steps[1];
        var journal = context.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest)
            .RecordVerification(first.Id, first.DesiredDigest)
            .RecordIntent(second.Id, second.BeforeDigest)
            .RecordVerification(second.Id, second.DesiredDigest);
        var observed = RegistryPolCandidateEncoder.Encode([RegistryControls[0]], "Computer");
        var result = Assess(context with { Journal = journal }, observed);
        Assert.Equal(RegistryPolReconciliationStatus.JournalAheadOfObservation, result.Status);
        Assert.Equal(2, result.VerifiedPrefixLength);
    }

    /// <summary>Reported final commitment with final bytes is still not proof of real Windows enforcement.</summary>
    [Fact]
    public void ReportedCommitWithProposedBytesIsNotAuthority()
    {
        var context = Make();
        var journal = CommitAll(context.Rehearsal.CapturedJournal);
        var result = Assess(context with { Journal = journal }, context.Rehearsal.CopyFinalCandidate());
        Assert.Equal(RegistryPolReconciliationStatus.ReportedCommitMatchesProposal, result.Status);
        Assert.True(result.ReportedCommitted);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Reported commitment with original bytes contradicts the journal's final claim.</summary>
    [Fact]
    public void ReportedCommitWithOriginalBytesIsContradictory()
    {
        var context = Make();
        var journal = CommitAll(context.Rehearsal.CapturedJournal);
        var result = Assess(context with { Journal = journal }, context.Rehearsal.CopyCapturedPolicy());
        Assert.Equal(RegistryPolReconciliationStatus.ReportedCommitContradicted, result.Status);
        Assert.True(result.ReportedCommitted);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Reported commit without observed policy is not proof of success.</summary>
    [Fact]
    public void ReportedCommitWithoutObservationIsContradictory()
    {
        var context = Make();
        var journal = CommitAll(context.Rehearsal.CapturedJournal);
        Assert.Equal(
            RegistryPolReconciliationStatus.ReportedCommitContradicted,
            Assess(context with { Journal = journal }, null).Status);
    }

    /// <summary>Equal original and final bytes have ambiguous state before independent commit proof.</summary>
    [Fact]
    public void NoOpOriginalAndProposedAreAmbiguous()
    {
        var original = RegistryPolCandidateEncoder.Encode([RegistryControls[0]], "Computer");
        var context = Make(original, [RegistryControls[0]]);
        var result = Assess(context, original);
        Assert.Equal(RegistryPolReconciliationStatus.AmbiguousNoOp, result.Status);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>A validly authenticated but different original snapshot fails before reconciliation.</summary>
    [Fact]
    public void SwappedEncryptedOriginalFailsClosed()
    {
        var context = Make();
        var foreign = RegistryPolCandidateEncoder.Encode([RegistryControls[4]], "Computer");
        var bad = AuthenticatedPolicySnapshot.Seal(
            foreign, context.Rehearsal.CapturedJournal.OperationId, context.Anchor.Generation, context.PolicyKey);
        Assert.Throws<InvalidDataException>(() => Assess(context with { Policy = bad }, null));
    }

    /// <summary>Wrong generation cannot be treated as evidence of the current transaction.</summary>
    [Fact]
    public void OldGenerationCannotSatisfyAnchor()
    {
        var context = Make();
        Assert.Throws<InvalidDataException>(() => Assess(
            context with { Anchor = context.Anchor with { Generation = context.Anchor.Generation + 1 } }, null));
    }

    /// <summary>Caller-owned ciphertext and observed bytes stay unchanged through classification.</summary>
    [Fact]
    public void ReconciliationDoesNotMutateCallerBuffers()
    {
        var context = Make();
        var observed = context.Rehearsal.CopyFinalCandidate();
        var savedObserved = (byte[])observed.Clone();
        var journal = AuthenticatedJournal.Seal(context.Journal, context.Anchor.Generation, context.JournalKey);
        var savedJournal = (byte[])journal.Clone();
        var policy = (byte[])context.Policy.Clone();
        _ = Assess(context, observed);
        Assert.Equal(savedObserved, observed);
        Assert.Equal(savedJournal, journal);
        Assert.Equal(policy, context.Policy);
    }

    private static RecoveryJournal CommitAll(RecoveryJournal journal)
    {
        foreach (var step in journal.Steps)
        {
            journal = journal.RecordIntent(step.Id, step.BeforeDigest)
                .RecordVerification(step.Id, step.DesiredDigest);
        }

        return journal.Commit();
    }

    private static RegistryPolReconciliationDiagnostic Assess(Context context, byte[]? observed)
    {
        var journalBytes = AuthenticatedJournal.Seal(context.Journal, context.Anchor.Generation, context.JournalKey);
        var anchor = new JournalAnchor(
            context.Anchor.OperationId,
            context.Anchor.Generation,
            Convert.ToHexString(SHA256.HashData(journalBytes)));
        return RegistryPolRecoveryReconciler.Assess(
            context.Rehearsal,
            journalBytes,
            anchor,
            context.JournalKey,
            context.Policy,
            context.PolicyKey,
            observed);
    }

    private static Context Make(byte[]? original = null, CatalogEntry[]? selection = null)
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            original ?? [80, 82, 101, 103, 1, 0, 0, 0],
            selection ?? [RegistryControls[0], RegistryControls[1], RegistryControls[2]],
            "Computer",
            Guid.NewGuid());
        var journalKey = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        const ulong generation = 7;
        var policy = AuthenticatedPolicySnapshot.Seal(
            rehearsal.CopyCapturedPolicy(), rehearsal.CapturedJournal.OperationId, generation, policyKey);
        var anchor = new JournalAnchor(rehearsal.CapturedJournal.OperationId, generation, new string('0', 64));
        return new(rehearsal, rehearsal.CapturedJournal, anchor, journalKey, policyKey, policy);
    }

    private sealed record Context(
        RegistryPolTransactionRehearsal Rehearsal,
        RecoveryJournal Journal,
        JournalAnchor Anchor,
        byte[] JournalKey,
        byte[] PolicyKey,
        byte[] Policy);
}
