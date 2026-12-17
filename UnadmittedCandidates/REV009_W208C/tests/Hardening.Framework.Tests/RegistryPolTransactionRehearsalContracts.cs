// <copyright file="RegistryPolTransactionRehearsalContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Hardening.Application;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;
using Xunit;

/// <summary>Tests immutable in-memory policy rehearsal, journal lineage, interruption and scope safeguards.</summary>
public sealed class RegistryPolTransactionRehearsalContracts
{
    private static readonly CatalogEntry[] Machine = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>Two exact selected controls produce distinct chained captured digests.</summary>
    [Fact]
    public void TwoStepCaptureUsesWholeFileSha256Chain()
    {
        var before = EmptyPolicy();
        var rehearsal = RegistryPolTransactionRehearsal.Create(before, [Machine[0], Machine[1]], "Computer", Guid.NewGuid());
        var steps = rehearsal.CapturedJournal.Steps;
        Assert.Equal(2, steps.Count);
        Assert.Equal(Machine[0].Id, steps[0].Id);
        Assert.Equal(Machine[1].Id, steps[1].Id);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(before)), steps[0].BeforeDigest);
        Assert.Equal(steps[0].DesiredDigest, steps[1].BeforeDigest);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(rehearsal.CopyFinalCandidate())), steps[1].DesiredDigest);
        Assert.Equal(RegistryPolCandidateEncoder.Encode([Machine[0], Machine[1]], "Computer"), rehearsal.CopyFinalCandidate());
        Assert.All(steps, step => Assert.Equal(StepPhase.Captured, step.Phase));
        Assert.False(rehearsal.CapturedJournal.Committed);
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>Captures the digest of unrelated existing policy without discarding its bytes.</summary>
    [Fact]
    public void ExistingUnmanagedPolicyIsRetainedInFinalCandidate()
    {
        var before = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
        var rehearsal = RegistryPolTransactionRehearsal.Create(before, [Machine[1]], "Computer", Guid.NewGuid());
        Assert.Equal(RegistryPolCandidateEncoder.Encode([Machine[0], Machine[1]], "Computer"), rehearsal.CopyFinalCandidate());
        Assert.Equal(Convert.ToHexString(SHA256.HashData(before)), Assert.Single(rehearsal.CapturedJournal.Steps).BeforeDigest);
    }

    /// <summary>Interrupted intent cannot be treated as a committed or verified transaction.</summary>
    [Fact]
    public void InterruptedIntentRequiresReconciliation()
    {
        var snapshot = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        var captured = snapshot.CapturedJournal;
        var step = Assert.Single(captured.Steps);
        Assert.Throws<InvalidOperationException>(() => captured.Commit());
        Assert.Throws<InvalidOperationException>(() => captured.RecordIntent(step.Id, step.DesiredDigest));
        var intended = captured.RecordIntent(step.Id, step.BeforeDigest);
        Assert.True(intended.RequiresReconciliation);
        Assert.Throws<InvalidOperationException>(() => intended.Commit());
        Assert.Throws<InvalidOperationException>(() => intended.RecordVerification(step.Id, step.BeforeDigest));
        Assert.False(snapshot.ExecutionAuthorized);
    }

    /// <summary>Per-step phase observations must be complete before a simulated journal can commit.</summary>
    [Fact]
    public void EveryStepMustBeIntendedAndVerifiedBeforeSimulatedCommit()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0], Machine[1]], "Computer", Guid.NewGuid());
        var first = rehearsal.CapturedJournal.Steps[0];
        var second = rehearsal.CapturedJournal.Steps[1];
        var intent = rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
        var observed = intent.RecordVerification(first.Id, first.DesiredDigest);
        Assert.Throws<InvalidOperationException>(() => observed.Commit());
        var secondIntent = observed.RecordIntent(second.Id, second.BeforeDigest);
        Assert.True(secondIntent.RequiresReconciliation);
        var verified = secondIntent.RecordVerification(second.Id, second.DesiredDigest);
        var committed = verified.Commit();
        Assert.True(committed.Committed);
        Assert.False(committed.RequiresReconciliation);
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>The captured journal and final candidate cannot be externally modified via returned bytes.</summary>
    [Fact]
    public void CandidateAndInputsAreDefensivelyCopied()
    {
        var before = EmptyPolicy();
        var original = (byte[])before.Clone();
        var selection = new[] { Machine[0] };
        var rehearsal = RegistryPolTransactionRehearsal.Create(before, selection, "Computer", Guid.NewGuid());
        var expected = rehearsal.CopyFinalCandidate();
        var mutableCopy = rehearsal.CopyFinalCandidate();
        mutableCopy[0] ^= 4;
        before[0] ^= 8;
        selection[0] = Machine[1];
        Assert.Equal(expected, rehearsal.CopyFinalCandidate());
        Assert.Equal(original, EmptyPolicy());
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>Forged catalog values cannot be converted into transaction evidence.</summary>
    [Fact]
    public void ForgedCatalogControlIsRejected()
    {
        var forged = Machine[0] with { Value = "DWORD:999999" };
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [forged], "Computer", Guid.NewGuid()));
    }

    /// <summary>Mixed computer/user scopes are rejected before simulated journal capture.</summary>
    [Fact]
    public void MixedScopeIsRejected()
    {
        var user = Catalog.LoadEmbedded().First(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "User", StringComparison.Ordinal));
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0], user], "Computer", Guid.NewGuid()));
    }

    /// <summary>Operation ID is correlation only, and an absent correlation ID fails closed.</summary>
    [Fact]
    public void EmptyOperationIdIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.Empty));
    }

    /// <summary>Unexpected duplicate and out-of-order targets cannot form a recovery capture.</summary>
    [Fact]
    public void DuplicatesOrOutOfOrderTargetsAreRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0], Machine[0]], "Computer", Guid.NewGuid()));
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[1], Machine[0]], "Computer", Guid.NewGuid()));
    }

    /// <summary>Read-only journal capture refuses opaque or unsupported legacy deletion directives.</summary>
    [Fact]
    public void MalformedInputCannotProduceRecoveryJournal()
    {
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(new byte[] { 1, 2, 3 }, [Machine[0]], "Computer", Guid.NewGuid()));
    }

    /// <summary>No selected controls means no transaction capture, not an empty authorized operation.</summary>
    [Fact]
    public void EmptySelectionIsRejected()
    {
        Assert.Throws<InvalidDataException>(() =>
            RegistryPolTransactionRehearsal.Create(EmptyPolicy(), Array.Empty<CatalogEntry>(), "Computer", Guid.NewGuid()));
    }

    /// <summary>Untrusted file bytes can match a desired digest without granting write authority.</summary>
    [Fact]
    public void SelfReportedDesiredDigestDoesNotAuthorizeExecution()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        var step = Assert.Single(rehearsal.CapturedJournal.Steps);
        var fakeIntent = rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
        var fakeVerified = fakeIntent.RecordVerification(step.Id, step.DesiredDigest);
        Assert.True(fakeVerified.Commit().Committed);
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>The captured original bytes are retained exactly for read-only recovery inspection.</summary>
    [Fact]
    public void CapturedPolicyIsAnExactIndependentSnapshot()
    {
        var baseline = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
        var copy = (byte[])baseline.Clone();
        var rehearsal = RegistryPolTransactionRehearsal.Create(baseline, [Machine[1]], "Computer", Guid.NewGuid());
        baseline[0] ^= 7;
        var returned = rehearsal.CopyCapturedPolicy();
        Assert.Equal(copy, returned);
        returned[1] ^= 7;
        Assert.Equal(copy, rehearsal.CopyCapturedPolicy());
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>Distinguishes exact original and final observations without trusting them.</summary>
    [Fact]
    public void OriginalAndFinalObservationsAreDistinct()
    {
        var before = EmptyPolicy();
        var rehearsal = RegistryPolTransactionRehearsal.Create(before, [Machine[0]], "Computer", Guid.NewGuid());
        Assert.Equal(RegistryPolObservedState.MatchesCaptured, rehearsal.InspectObservedPolicy(before));
        Assert.Equal(RegistryPolObservedState.MatchesProposed, rehearsal.InspectObservedPolicy(rehearsal.CopyFinalCandidate()));
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>When the proposed policy already matches the original, classify it as both states.</summary>
    [Fact]
    public void NoOpProposalMatchesBothStates()
    {
        var before = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
        var rehearsal = RegistryPolTransactionRehearsal.Create(before, [Machine[0]], "Computer", Guid.NewGuid());
        Assert.Equal(before, rehearsal.CopyFinalCandidate());
        Assert.Equal(RegistryPolObservedState.MatchesBoth, rehearsal.InspectObservedPolicy(before));
    }

    /// <summary>Identifies only journal-recorded intermediate policy bytes.</summary>
    [Fact]
    public void IntermediateStepIsDetectedWithoutClaimingCommit()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(), [Machine[0], Machine[1], Machine[2]], "Computer", Guid.NewGuid());
        var firstStep = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
        var secondStep = RegistryPolCandidateEncoder.Encode([Machine[0], Machine[1]], "Computer");
        Assert.Equal(RegistryPolObservedState.MatchesIntermediate, rehearsal.InspectObservedPolicy(firstStep));
        Assert.Equal(RegistryPolObservedState.MatchesIntermediate, rehearsal.InspectObservedPolicy(secondStep));
        Assert.Equal(RegistryPolObservedState.MatchesProposed, rehearsal.InspectObservedPolicy(rehearsal.CopyFinalCandidate()));
        Assert.False(rehearsal.CapturedJournal.Committed);
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>Foreign or unexpectedly modified policy content is classified as divergence.</summary>
    [Fact]
    public void UnexpectedExistingRecordIsDivergence()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        var foreign = RegistryPolCandidateEncoder.Encode([Machine[1]], "Computer");
        Assert.Equal(RegistryPolObservedState.Diverged, rehearsal.InspectObservedPolicy(foreign));
    }

    /// <summary>One changed byte of an otherwise exact policy is not treated as a trusted record.</summary>
    [Fact]
    public void TamperedProposedBytesAreDiverged()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        var fake = rehearsal.CopyFinalCandidate();
        fake[^3] ^= 3;
        Assert.Equal(RegistryPolObservedState.Diverged, rehearsal.InspectObservedPolicy(fake));
        Assert.Equal(RegistryPolObservedState.MatchesProposed, rehearsal.InspectObservedPolicy(rehearsal.CopyFinalCandidate()));
    }

    /// <summary>Absent or oversized observation buffers are never treated as known policy states.</summary>
    [Fact]
    public void MissingOrOversizedObservationsAreUnknown()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        Assert.Equal(RegistryPolObservedState.Unknown, rehearsal.InspectObservedPolicy(null));
        Assert.Equal(RegistryPolObservedState.Unknown, rehearsal.InspectObservedPolicy(new byte[(16 * 1024 * 1024) + 1]));
        Assert.False(rehearsal.ExecutionAuthorized);
    }

    /// <summary>Empty or malformed observations do not match a valid original policy file.</summary>
    [Fact]
    public void MalformedObservationsAreDiverged()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        Assert.Equal(RegistryPolObservedState.Diverged, rehearsal.InspectObservedPolicy([]));
        Assert.Equal(RegistryPolObservedState.Diverged, rehearsal.InspectObservedPolicy([1, 2, 3]));
    }

    /// <summary>Even a matching observed intermediate step cannot authorize policy writing.</summary>
    [Fact]
    public void InterruptedIntermediateObservationNeverGrantsAuthority()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(), [Machine[0], Machine[1]], "Computer", Guid.NewGuid());
        var first = RegistryPolCandidateEncoder.Encode([Machine[0]], "Computer");
        Assert.Equal(RegistryPolObservedState.MatchesIntermediate, rehearsal.InspectObservedPolicy(first));
        var capture = rehearsal.CapturedJournal;
        Assert.All(capture.Steps, step => Assert.Equal(StepPhase.Captured, step.Phase));
        Assert.False(rehearsal.ExecutionAuthorized);
        Assert.Throws<InvalidOperationException>(() => capture.Commit());
    }

    /// <summary>Classification does not mutate caller-owned observed policy buffers.</summary>
    [Fact]
    public void ObservationsAreNotModified()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(EmptyPolicy(), [Machine[0]], "Computer", Guid.NewGuid());
        var observed = rehearsal.CopyFinalCandidate();
        var saved = (byte[])observed.Clone();
        Assert.Equal(RegistryPolObservedState.MatchesProposed, rehearsal.InspectObservedPolicy(observed));
        Assert.Equal(saved, observed);
    }

    private static byte[] EmptyPolicy() => [80, 82, 101, 103, 1, 0, 0, 0];
}
