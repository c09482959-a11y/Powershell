// <copyright file="RegistryPolEvidenceChainInspectorContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Hardening.Application;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;
using Xunit;

/// <summary>Validates separately authenticated journal and snapshot evidence without host mutation.</summary>
public sealed class RegistryPolEvidenceChainInspectorContracts
{
    private static readonly CatalogEntry[] RegistryControls = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>Two matching authenticated envelopes describe a captured original.</summary>
    [Fact]
    public void ExactOriginalIsRecognizedWithBothEnvelopes()
    {
        var context = Context();
        Assert.Equal(
            RegistryPolObservedState.MatchesCaptured,
            Assess(context, context.Rehearsal.CopyCapturedPolicy()));
        Assert.False(context.Rehearsal.ExecutionAuthorized);
    }

    /// <summary>An authenticated final candidate is still read-only evidence.</summary>
    [Fact]
    public void ProposedPolicyIsOnlyADiagnostic()
    {
        var context = Context();
        Assert.Equal(
            RegistryPolObservedState.MatchesProposed,
            Assess(context, context.Rehearsal.CopyFinalCandidate()));
        Assert.False(context.Rehearsal.CapturedJournal.Committed);
        Assert.False(context.Rehearsal.ExecutionAuthorized);
    }

    /// <summary>Intermediate state never grants permission to continue an interrupted transaction.</summary>
    [Fact]
    public void IntermediatePolicyRequiresExternalReconciliation()
    {
        var context = Context();
        var intermediate = RegistryPolCandidateEncoder.Encode([RegistryControls[0]], "Computer");
        Assert.Equal(
            RegistryPolObservedState.MatchesIntermediate,
            Assess(context, intermediate));
        Assert.False(context.Rehearsal.ExecutionAuthorized);
    }

    /// <summary>An unknown observation is not treated as a completed policy operation.</summary>
    [Fact]
    public void MissingObservationRemainsUnknown()
    {
        var context = Context();
        Assert.Equal(RegistryPolObservedState.Unknown, Assess(context, null));
    }

    /// <summary>An unrecorded policy modification remains divergent despite two valid envelopes.</summary>
    [Fact]
    public void ForeignObservationIsDiverged()
    {
        var context = Context();
        var foreign = RegistryPolCandidateEncoder.Encode([RegistryControls[2]], "Computer");
        Assert.Equal(RegistryPolObservedState.Diverged, Assess(context, foreign));
    }

    /// <summary>Validly signed evidence from another operation cannot join this snapshot.</summary>
    [Fact]
    public void CrossOperationJournalIsRejected()
    {
        var context = Context();
        var anchor = context.Anchor with { OperationId = Guid.NewGuid() };
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, context.Journal, anchor, context.JournalKey, context.Policy, context.PolicyKey));
    }

    /// <summary>An old generation with a valid key cannot satisfy a different expected generation.</summary>
    [Fact]
    public void CrossGenerationJournalIsRejected()
    {
        var context = Context();
        var anchor = context.Anchor with { Generation = context.Anchor.Generation + 1 };
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, context.Journal, anchor, context.JournalKey, context.Policy, context.PolicyKey));
    }

    /// <summary>A journal byte changed after HMAC cannot pass the expected digest or authentication.</summary>
    [Fact]
    public void ModifiedJournalEnvelopeIsRejected()
    {
        var context = Context();
        var altered = (byte[])context.Journal.Clone();
        altered[^1] ^= 3;
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, altered, context.Anchor, context.JournalKey, context.Policy, context.PolicyKey));
    }

    /// <summary>Encrypted original policy with a different generation cannot satisfy the journal anchor.</summary>
    [Fact]
    public void CrossGenerationPolicySnapshotIsRejected()
    {
        var context = Context();
        var wrong = AuthenticatedPolicySnapshot.Seal(
            context.Rehearsal.CopyCapturedPolicy(),
            context.Rehearsal.CapturedJournal.OperationId,
            context.Anchor.Generation + 1,
            context.PolicyKey);
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, context.Journal, context.Anchor, context.JournalKey, wrong, context.PolicyKey));
    }

    /// <summary>An authenticated but different original cannot replace this transaction's prior bytes.</summary>
    [Fact]
    public void AuthenticDifferentOriginalIsRejected()
    {
        var context = Context();
        var alternate = RegistryPolCandidateEncoder.Encode([RegistryControls[2]], "Computer");
        var wrong = AuthenticatedPolicySnapshot.Seal(
            alternate,
            context.Rehearsal.CapturedJournal.OperationId,
            context.Anchor.Generation,
            context.PolicyKey);
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, context.Journal, context.Anchor, context.JournalKey, wrong, context.PolicyKey));
    }

    /// <summary>Swapping the journal authentication key fails independently of the policy key.</summary>
    [Fact]
    public void WrongJournalAuthenticationKeyIsRejected()
    {
        var context = Context();
        var wrong = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, context.Journal, context.Anchor, wrong, context.Policy, context.PolicyKey));
    }

    /// <summary>Swapping the policy decryption key fails independently of the journal key.</summary>
    [Fact]
    public void WrongPolicyDecryptionKeyIsRejected()
    {
        var context = Context();
        var wrong = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, context.Journal, context.Anchor, context.JournalKey, context.Policy, wrong));
    }

    /// <summary>A validly authenticated journal for different admitted controls fails the step comparison.</summary>
    [Fact]
    public void AuthenticDifferentJournalPopulationIsRejected()
    {
        var context = Context();
        var other = RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(),
            [RegistryControls[0]],
            "Computer",
            context.Rehearsal.CapturedJournal.OperationId);
        var alteredJournal = AuthenticatedJournal.Seal(other.CapturedJournal, context.Anchor.Generation, context.JournalKey);
        var anchor = new JournalAnchor(
            context.Anchor.OperationId,
            context.Anchor.Generation,
            Convert.ToHexString(SHA256.HashData(alteredJournal)));
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, alteredJournal, anchor, context.JournalKey, context.Policy, context.PolicyKey));
    }

    /// <summary>A validly authenticated but reordered journal cannot alter the recorded step sequence.</summary>
    [Fact]
    public void AuthenticDifferentStepDigestIsRejected()
    {
        var context = Context();
        var first = context.Rehearsal.CapturedJournal.Steps[0];
        var second = context.Rehearsal.CapturedJournal.Steps[1];
        var forged = RecoveryJournal.Capture(
            context.Rehearsal.CapturedJournal.OperationId,
            Catalog.ExpectedHash,
            [first, second with { BeforeDigest = first.BeforeDigest }],
            Catalog.LoadEmbedded());
        var journal = AuthenticatedJournal.Seal(forged, context.Anchor.Generation, context.JournalKey);
        var anchor = new JournalAnchor(
            context.Anchor.OperationId,
            context.Anchor.Generation,
            Convert.ToHexString(SHA256.HashData(journal)));
        Assert.Throws<InvalidDataException>(() => Inspect(
            context.Rehearsal, journal, anchor, context.JournalKey, context.Policy, context.PolicyKey));
    }

    /// <summary>Validly signed phase updates are observations, not proof of a Windows write or permission.</summary>
    [Fact]
    public void ValidlySignedInterruptedIntentNeverGrantsAuthority()
    {
        var context = Context();
        var initial = context.Rehearsal.CapturedJournal.Steps[0];
        var intended = context.Rehearsal.CapturedJournal.RecordIntent(initial.Id, initial.BeforeDigest);
        var journal = AuthenticatedJournal.Seal(intended, context.Anchor.Generation, context.JournalKey);
        var anchor = new JournalAnchor(
            context.Anchor.OperationId,
            context.Anchor.Generation,
            Convert.ToHexString(SHA256.HashData(journal)));
        Assert.Equal(
            RegistryPolObservedState.Unknown,
            Inspect(context.Rehearsal, journal, anchor, context.JournalKey, context.Policy, context.PolicyKey));
        Assert.True(intended.RequiresReconciliation);
        Assert.False(context.Rehearsal.ExecutionAuthorized);
    }

    /// <summary>Reading evidence does not modify the caller's journal, policy or observation buffers.</summary>
    [Fact]
    public void InspectingEvidenceLeavesInputsUntouched()
    {
        var context = Context();
        var initialJournal = (byte[])context.Journal.Clone();
        var initialPolicy = (byte[])context.Policy.Clone();
        var observed = context.Rehearsal.CopyFinalCandidate();
        var saved = (byte[])observed.Clone();
        Assert.Equal(RegistryPolObservedState.MatchesProposed, Assess(context, observed));
        Assert.Equal(initialJournal, context.Journal);
        Assert.Equal(initialPolicy, context.Policy);
        Assert.Equal(saved, observed);
    }

    private static RegistryPolObservedState Assess(
        EvidenceContext context,
        byte[]? observed) =>
        Inspect(context.Rehearsal, context.Journal, context.Anchor, context.JournalKey, context.Policy, context.PolicyKey, observed);

    private static RegistryPolObservedState Inspect(
        RegistryPolTransactionRehearsal rehearsal,
        byte[] journal,
        JournalAnchor anchor,
        byte[] journalKey,
        byte[] policy,
        byte[] policyKey,
        byte[]? observed = null) =>
        RegistryPolEvidenceChainInspector.Assess(rehearsal, journal, anchor, journalKey, policy, policyKey, observed);

    private static EvidenceContext Context()
    {
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            EmptyPolicy(), [RegistryControls[0], RegistryControls[1]], "Computer", Guid.NewGuid());
        var journalKey = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        const ulong generation = 5;
        var journal = AuthenticatedJournal.Seal(rehearsal.CapturedJournal, generation, journalKey);
        var policy = AuthenticatedPolicySnapshot.Seal(
            rehearsal.CopyCapturedPolicy(), rehearsal.CapturedJournal.OperationId, generation, policyKey);
        var anchor = new JournalAnchor(
            rehearsal.CapturedJournal.OperationId, generation, Convert.ToHexString(SHA256.HashData(journal)));
        return new(rehearsal, journal, anchor, journalKey, policy, policyKey);
    }

    private static byte[] EmptyPolicy() => [80, 82, 101, 103, 1, 0, 0, 0];

    private sealed record EvidenceContext(
        RegistryPolTransactionRehearsal Rehearsal,
        byte[] Journal,
        JournalAnchor Anchor,
        byte[] JournalKey,
        byte[] Policy,
        byte[] PolicyKey);
}
