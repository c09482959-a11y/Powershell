// <copyright file="RegistryPolSplitGenerationEvidenceContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Xunit;

/// <summary>
/// Tests immutable generation-one originals against later separately anchored journals.
/// All persisted tests use disposable engineering directories, never live Windows policies.
/// </summary>
public sealed class RegistryPolSplitGenerationEvidenceContracts
{
    private static readonly CatalogEntry[] RegistryControls = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>The original envelope remains valid after a separately authenticated journal advances.</summary>
    [Fact]
    public void InitialOriginalCanBeInspectedWithLaterJournal()
    {
        var evidence = MakeEvidence();
        Assert.Equal(RegistryPolObservedState.MatchesCaptured, Inspect(evidence, evidence.Original));
        Assert.False(evidence.Rehearsal.ExecutionAuthorized);
    }

    /// <summary>The journal phase and original snapshot can be reconciled at different generations.</summary>
    [Fact]
    public void LaterJournalIntentWithOriginalIsReconciliationEvidence()
    {
        var evidence = MakeEvidence();
        var result = Reconcile(evidence, evidence.Original);
        Assert.Equal(RegistryPolReconciliationStatus.OriginalAfterProgress, result.Status);
        Assert.True(result.JournalRequiresReconciliation);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>Proposed policy with uncommitted journal remains an untrusted diagnostic.</summary>
    [Fact]
    public void ProposedStateWithLaterJournalIsNotAuthority()
    {
        var evidence = MakeEvidence();
        var observed = evidence.Rehearsal.CopyFinalCandidate();
        var result = Reconcile(evidence, observed);
        Assert.Equal(RegistryPolReconciliationStatus.ProposedWithoutCommit, result.Status);
        Assert.False(result.ExecutionAuthorized);
    }

    /// <summary>The former single-generation signature rejects a generation-one immutable original.</summary>
    [Fact]
    public void LegacySingleGenerationDoesNotSilentlyAcceptAnOlderSnapshot()
    {
        var evidence = MakeEvidence();
        Assert.Throws<InvalidDataException>(() => RegistryPolEvidenceChainInspector.Assess(
            evidence.Rehearsal,
            evidence.Journal,
            evidence.JournalAnchor,
            evidence.JournalKey,
            evidence.Policy,
            evidence.PolicyKey,
            null));
    }

    /// <summary>An independent original receipt cannot substitute a later journal generation.</summary>
    [Fact]
    public void ForgedOriginalGenerationIsRejected()
    {
        var evidence = MakeEvidence();
        var wrong = evidence.OriginalReceipt with { Generation = evidence.JournalAnchor.Generation };
        Assert.Throws<InvalidDataException>(() => Inspect(evidence with { OriginalReceipt = wrong }, null));
    }

    /// <summary>Even authentic ciphertext from journal generation two cannot impersonate a captured immutable original.</summary>
    [Fact]
    public void AuthenticLaterGenerationOriginalIsRejected()
    {
        var evidence = MakeEvidence();
        var later = AuthenticatedPolicySnapshot.Seal(
            evidence.Original,
            evidence.JournalAnchor.OperationId,
            evidence.JournalAnchor.Generation,
            evidence.PolicyKey);
        var receipt = new OriginalPolicySnapshotAnchor(
            evidence.JournalAnchor.OperationId,
            evidence.JournalAnchor.Generation,
            Convert.ToHexString(SHA256.HashData(later)));
        Assert.Throws<InvalidDataException>(() => Inspect(
            evidence with { Policy = later, OriginalReceipt = receipt }, null));
    }

    /// <summary>Reconciliation also rejects the authenticated but noncaptured original generation.</summary>
    [Fact]
    public void AuthenticLaterGenerationCannotBeReconciledAsTheOriginal()
    {
        var evidence = MakeEvidence();
        var later = AuthenticatedPolicySnapshot.Seal(
            evidence.Original,
            evidence.JournalAnchor.OperationId,
            evidence.JournalAnchor.Generation,
            evidence.PolicyKey);
        var receipt = new OriginalPolicySnapshotAnchor(
            evidence.JournalAnchor.OperationId,
            evidence.JournalAnchor.Generation,
            Convert.ToHexString(SHA256.HashData(later)));
        Assert.Throws<InvalidDataException>(() => Reconcile(
            evidence with { Policy = later, OriginalReceipt = receipt }, evidence.Original));
    }

    /// <summary>A receipt with no original generation is never admitted.</summary>
    [Fact]
    public void MissingOriginalGenerationIsRejected()
    {
        var evidence = MakeEvidence();
        var wrong = evidence.OriginalReceipt with { Generation = 0 };
        Assert.Throws<InvalidDataException>(() => Inspect(evidence with { OriginalReceipt = wrong }, null));
    }

    /// <summary>An original receipt from a different operation cannot join a journal.</summary>
    [Fact]
    public void ForeignOriginalOperationIsRejected()
    {
        var evidence = MakeEvidence();
        var wrong = evidence.OriginalReceipt with { OperationId = Guid.NewGuid() };
        Assert.Throws<InvalidDataException>(() => Inspect(evidence with { OriginalReceipt = wrong }, null));
    }

    /// <summary>Changing the independently supplied ciphertext digest invalidates the original.</summary>
    [Fact]
    public void ForgedOriginalCiphertextDigestIsRejected()
    {
        var evidence = MakeEvidence();
        var wrong = evidence.OriginalReceipt with { EnvelopeSha256 = new string('f', 64) };
        Assert.Throws<InvalidDataException>(() => Inspect(evidence with { OriginalReceipt = wrong }, null));
    }

    /// <summary>Malformed external original-snapshot digest metadata can never authorize recovery.</summary>
    /// <param name="digest">The missing or malformed untrusted receipt digest.</param>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    public void MissingOrMalformedOriginalReceiptDigestFailsClosed(string? digest)
    {
        var evidence = MakeEvidence();
        var receipt = evidence.OriginalReceipt with { EnvelopeSha256 = digest };
        var changed = evidence with { OriginalReceipt = receipt };
        Assert.Throws<InvalidDataException>(() => Inspect(changed, null));
        Assert.Throws<InvalidDataException>(() => Reconcile(changed, evidence.Original));
    }

    /// <summary>Changing the encrypted bytes invalidates the immutable receipt.</summary>
    [Fact]
    public void TamperedOriginalCiphertextIsRejected()
    {
        var evidence = MakeEvidence();
        var tampered = (byte[])evidence.Policy.Clone();
        tampered[^1] ^= 1;
        Assert.Throws<InvalidDataException>(() => Inspect(evidence with { Policy = tampered }, null));
    }

    /// <summary>A changed journal generation cannot satisfy the independently anchored journal.</summary>
    [Fact]
    public void TamperedJournalGenerationIsRejected()
    {
        var evidence = MakeEvidence();
        var wrong = evidence.JournalAnchor with { Generation = evidence.JournalAnchor.Generation + 1 };
        Assert.Throws<InvalidDataException>(() => Inspect(evidence with { JournalAnchor = wrong }, null));
    }

    /// <summary>Incorrect original policy key cannot decrypt the separately authenticated ciphertext.</summary>
    [Fact]
    public void WrongOriginalDecryptionKeyIsRejected()
    {
        var evidence = MakeEvidence();
        var wrong = RandomNumberGenerator.GetBytes(32);
        try
        {
            Assert.Throws<InvalidDataException>(() => RegistryPolEvidenceChainInspector.Assess(
                evidence.Rehearsal,
                evidence.Journal,
                evidence.JournalAnchor,
                evidence.JournalKey,
                evidence.Policy,
                evidence.OriginalReceipt,
                wrong,
                null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrong);
        }
    }

    /// <summary>Read-only cross-generation inspection does not mutate any evidence buffers.</summary>
    [Fact]
    public void CrossGenerationInspectionPreservesCallerBuffers()
    {
        var evidence = MakeEvidence();
        var journal = (byte[])evidence.Journal.Clone();
        var policy = (byte[])evidence.Policy.Clone();
        var observed = (byte[])evidence.Original.Clone();
        _ = Reconcile(evidence, observed);
        Assert.Equal(journal, evidence.Journal);
        Assert.Equal(policy, evidence.Policy);
        Assert.Equal(evidence.Original, observed);
    }

    /// <summary>Actual stored generation-one original and advanced journal are read and reconciled.</summary>
    [Fact]
    public void PersistedOriginalAndAdvancedJournalReconcileInScratchDirectory()
    {
        var directory = Path.Combine(Path.GetTempPath(), "Hardening-SplitGen-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var evidence = MakeEvidence();
            using var store = new JournalFileStore(directory);
            var firstAnchor = store.InitializeAnchored(evidence.Rehearsal.CapturedJournal, evidence.JournalKey);
            var originalReceipt = store.StoreOriginalSnapshot(
                evidence.Original, firstAnchor, evidence.JournalKey, evidence.PolicyKey, Catalog.LoadEmbedded());
            var next = store.AdvanceWithVerifiedOriginal(
                evidence.AdvancedJournal,
                firstAnchor,
                originalReceipt,
                evidence.JournalKey,
                evidence.PolicyKey,
                Catalog.LoadEmbedded());
            var files = evidence with
            {
                Journal = File.ReadAllBytes(Path.Combine(directory, "journal.bin")),
                JournalAnchor = next,
                Policy = File.ReadAllBytes(Path.Combine(directory, "original.snapshot")),
                OriginalReceipt = originalReceipt,
            };
            var result = Reconcile(files, files.Original);
            Assert.Equal(RegistryPolReconciliationStatus.OriginalAfterProgress, result.Status);
            Assert.False(result.ExecutionAuthorized);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static RegistryPolObservedState Inspect(Evidence evidence, byte[]? observed) =>
        RegistryPolEvidenceChainInspector.Assess(
            evidence.Rehearsal,
            evidence.Journal,
            evidence.JournalAnchor,
            evidence.JournalKey,
            evidence.Policy,
            evidence.OriginalReceipt,
            evidence.PolicyKey,
            observed);

    private static RegistryPolReconciliationDiagnostic Reconcile(Evidence evidence, byte[]? observed) =>
        RegistryPolRecoveryReconciler.Assess(
            evidence.Rehearsal,
            evidence.Journal,
            evidence.JournalAnchor,
            evidence.JournalKey,
            evidence.Policy,
            evidence.OriginalReceipt,
            evidence.PolicyKey,
            observed);

    private static Evidence MakeEvidence()
    {
        byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];
        var rehearsal = RegistryPolTransactionRehearsal.Create(
            original, [RegistryControls[0], RegistryControls[1]], "Computer", Guid.NewGuid());
        var journalKey = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        var first = rehearsal.CapturedJournal.Steps[0];
        var advanced = rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
        const ulong laterJournalGeneration = 2;
        var journal = AuthenticatedJournal.Seal(advanced, laterJournalGeneration, journalKey);
        var anchor = new JournalAnchor(
            advanced.OperationId,
            laterJournalGeneration,
            Convert.ToHexString(SHA256.HashData(journal)));
        const ulong originalGeneration = 1;
        var policy = AuthenticatedPolicySnapshot.Seal(original, advanced.OperationId, originalGeneration, policyKey);
        var receipt = new OriginalPolicySnapshotAnchor(
            advanced.OperationId,
            originalGeneration,
            Convert.ToHexString(SHA256.HashData(policy)));
        return new(rehearsal, advanced, journal, anchor, policy, receipt, journalKey, policyKey, original);
    }

    private sealed record Evidence(
        RegistryPolTransactionRehearsal Rehearsal,
        RecoveryJournal AdvancedJournal,
        byte[] Journal,
        JournalAnchor JournalAnchor,
        byte[] Policy,
        OriginalPolicySnapshotAnchor OriginalReceipt,
        byte[] JournalKey,
        byte[] PolicyKey,
        byte[] Original);
}
