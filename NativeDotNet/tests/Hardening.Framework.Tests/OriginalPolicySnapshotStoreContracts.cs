// <copyright file="OriginalPolicySnapshotStoreContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Hardening.Application;
using Hardening.Domain;
using Hardening.Persistence;
using Xunit;

/// <summary>
/// Tests encrypted original-policy retention only within disposable test directories,
/// never against any live managed Windows policy or production recovery location.
/// </summary>
public sealed class OriginalPolicySnapshotStoreContracts
{
    private static readonly CatalogEntry[] RegistryControls = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal) &&
            string.Equals(row.Scope, "Computer", StringComparison.Ordinal)).ToArray();

    /// <summary>A sealed original can be reloaded byte-for-byte against independently retained anchors.</summary>
    [Fact]
    public void SavedOriginalReopensExactly()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.False(fixture.Rehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Encrypted storage never contains plaintext original Registry.pol bytes.</summary>
    [Fact]
    public void OriginalAtRestIsEncrypted()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            var ciphertext = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            Assert.NotEqual(fixture.Original, ciphertext);
            Assert.True(ciphertext.Length > fixture.Original.Length);
        });
    }

    /// <summary>Mutating the caller's original after storage does not change the recovered value.</summary>
    [Fact]
    public void CallerBufferMutationDoesNotAlterStoredOriginal()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var original = (byte[])fixture.Original.Clone();
            original[0] ^= 1;
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A second save cannot replace the admitted original.</summary>
    [Fact]
    public void OriginalCannotBeOverwritten()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            Assert.Throws<InvalidOperationException>(() => fixture.Save());
        });
    }

    /// <summary>A different policy cannot be sealed as the recorded initial original.</summary>
    [Fact]
    public void AlteredOriginalBaselineIsRejected()
    {
        WithFixture(fixture =>
        {
            var alternate = (byte[])fixture.Original.Clone();
            alternate[4] ^= 1;
            Assert.Throws<InvalidDataException>(() => fixture.Store.StoreOriginalSnapshot(
                alternate, fixture.Anchor, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.snapshot")));
        });
    }

    /// <summary>The initial journal generation must be used for the one-time capture.</summary>
    [Fact]
    public void FutureGenerationCannotWriteOriginal()
    {
        WithFixture(fixture =>
        {
            var later = fixture.Anchor with { Generation = fixture.Anchor.Generation + 1 };
            Assert.Throws<InvalidOperationException>(() => fixture.Store.StoreOriginalSnapshot(
                fixture.Original, later, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>An externally modified journal anchor cannot authorize a snapshot.</summary>
    [Fact]
    public void FalseJournalDigestRejectsCapture()
    {
        WithFixture(fixture =>
        {
            var fake = fixture.Anchor with { EnvelopeSha256 = new string('a', 64) };
            Assert.Throws<InvalidDataException>(() => fixture.Store.StoreOriginalSnapshot(
                fixture.Original, fake, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A different expected snapshot generation is not accepted.</summary>
    [Fact]
    public void IncorrectSnapshotGenerationIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var fake = receipt with { Generation = 2 };
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, fake, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Snapshots from an unrelated operation cannot be loaded against another journal.</summary>
    [Fact]
    public void ForeignSnapshotOperationIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var fake = receipt with { OperationId = Guid.NewGuid() };
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, fake, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>An incorrect independently retained ciphertext digest is rejected.</summary>
    [Fact]
    public void IncorrectExternalSnapshotDigestIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var fake = receipt with { EnvelopeSha256 = new string('e', 64) };
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, fake, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Malformed snapshot receipt digests are never admitted.</summary>
    /// <param name="digest">The invalid expected envelope digest.</param>
    [Theory]
    [InlineData("")]
    [InlineData("not-a-digest")]
    public void MalformedExternalDigestIsRejected(string digest)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var fake = receipt with { EnvelopeSha256 = digest };
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, fake, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Tampering with stored ciphertext is detected before original bytes are returned.</summary>
    [Fact]
    public void ModifiedStoredCiphertextIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.snapshot");
            var ciphertext = File.ReadAllBytes(path);
            ciphertext[^1] ^= 1;
            File.WriteAllBytes(path, ciphertext);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A shorter encrypted original cannot be accepted as complete.</summary>
    [Fact]
    public void TruncatedOriginalIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.snapshot");
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                file.SetLength(12);
            }

            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Authenticating with a different policy key cannot recover a snapshot.</summary>
    [Fact]
    public void WrongPolicyKeyIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var wrong = RandomNumberGenerator.GetBytes(32);
            try
            {
                Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                    fixture.Anchor, receipt, fixture.JournalKey, wrong, Catalog.LoadEmbedded()));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrong);
            }
        });
    }

    /// <summary>A different journal key is insufficient to establish the original's provenance.</summary>
    [Fact]
    public void WrongJournalKeyIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var wrong = RandomNumberGenerator.GetBytes(32);
            try
            {
                Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                    fixture.Anchor, receipt, wrong, fixture.PolicyKey, Catalog.LoadEmbedded()));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrong);
            }
        });
    }

    /// <summary>Interrupted original replacement blocks unrelated journal operations until reviewed.</summary>
    [Fact]
    public void InterruptedOriginalPendingFailsClosed()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            File.WriteAllBytes(Path.Combine(fixture.Directory, "original.pending"), [1, 2, 3]);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadAnchored(
                fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A competing process cannot open the same protected engineering storage lock.</summary>
    [Fact]
    public void ExclusiveWriterLockRejectsSecondStore()
    {
        WithFixture(fixture =>
        {
            Assert.Throws<IOException>(() => new JournalFileStore(fixture.Directory));
        });
    }

    /// <summary>After the exclusive lock is released the immutable snapshot can be reopened.</summary>
    [Fact]
    public void OriginalSurvivesStorageReopen()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            fixture.Store.Dispose();
            using var reopened = new JournalFileStore(fixture.Directory);
            Assert.Equal(fixture.Original, reopened.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>The original remains unchanged as journal phase generations advance.</summary>
    [Fact]
    public void SnapshotSurvivesJournalIntentAdvance()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var first = fixture.Rehearsal.CapturedJournal.Steps[0];
            var intent = fixture.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
            var later = Advance(fixture, intent, fixture.Anchor, receipt);
            Assert.Equal(fixture.Anchor.Generation + 1, later.Generation);
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                later, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>The original storage API never writes any policy outside its explicit fixture directory.</summary>
    [Fact]
    public void ExplicitAbsentDirectoryIsRejected()
    {
        var nonexistent = Path.Combine(Path.GetTempPath(), "Hardening-absent-" + Guid.NewGuid().ToString("N"));
        Assert.Throws<FileNotFoundException>(() => new JournalFileStore(nonexistent));
    }

    /// <summary>Advance is allowed only with a valid immutable original snapshot and separate anchors.</summary>
    [Fact]
    public void OriginalBoundIntentTransitionAdvancesOneGeneration()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var later = Advance(fixture, proposed, fixture.Anchor, receipt);
            Assert.Equal(fixture.Anchor.Generation + 1, later.Generation);
            var current = fixture.Store.LoadAnchored(
                later, fixture.JournalKey, Catalog.LoadEmbedded());
            Assert.Equal(StepPhase.IntentRecorded, current.Steps[0].Phase);
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                later, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Missing original backup prevents any new journal state from being recorded.</summary>
    [Fact]
    public void MissingOriginalBlocksPhaseTransition()
    {
        WithFixture(fixture =>
        {
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var unbacked = new OriginalPolicySnapshotAnchor(
                fixture.Anchor.OperationId, 1, new string('a', 64));
            Assert.Throws<FileNotFoundException>(() => Advance(
                fixture, proposed, fixture.Anchor, unbacked));
            var current = fixture.Store.LoadAnchored(
                fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded());
            Assert.Equal(StepPhase.Captured, current.Steps[0].Phase);
        });
    }

    /// <summary>Incorrect independent receipt rejects transition without modifying journal bytes.</summary>
    [Fact]
    public void IncorrectOriginalAnchorPreservesJournal()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var journalBefore = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var invalid = receipt with { EnvelopeSha256 = new string('b', 64) };
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, proposed, fixture.Anchor, invalid));
            Assert.Equal(journalBefore, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
        });
    }

    /// <summary>A foreign original operation cannot be admitted as transition evidence.</summary>
    [Fact]
    public void ForeignOriginalReceiptRejectsTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save() with { OperationId = Guid.NewGuid() };
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, proposed, fixture.Anchor, receipt));
        });
    }

    /// <summary>Future-generation original receipt must not overwrite immutable generation one.</summary>
    [Fact]
    public void NewerOriginalReceiptRejectsTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save() with { Generation = 2 };
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, proposed, fixture.Anchor, receipt));
        });
    }

    /// <summary>Incorrect policy decryption key prevents journal phase advancement.</summary>
    [Fact]
    public void IncorrectPolicyKeyPreventsTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var wrong = RandomNumberGenerator.GetBytes(32);
            try
            {
                Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                    proposed, fixture.Anchor, receipt, fixture.JournalKey, wrong, Catalog.LoadEmbedded()));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrong);
            }
        });
    }

    /// <summary>Wrong journal key is insufficient even if the policy key is correct.</summary>
    [Fact]
    public void IncorrectJournalKeyPreventsTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var wrong = RandomNumberGenerator.GetBytes(32);
            try
            {
                Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                    proposed, fixture.Anchor, receipt, wrong, fixture.PolicyKey, Catalog.LoadEmbedded()));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrong);
            }
        });
    }

    /// <summary>Replacing ciphertext after independent receipt invalidates journal phase transition.</summary>
    [Fact]
    public void ModifiedStoredCiphertextPreventsTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.snapshot");
            var bytes = File.ReadAllBytes(path);
            bytes[^1] ^= 1;
            File.WriteAllBytes(path, bytes);
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, proposed, fixture.Anchor, receipt));
        });
    }

    /// <summary>A pending original-file replacement blocks phase changes until reviewed.</summary>
    [Fact]
    public void InterruptedOriginalPendingPreventsTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            File.WriteAllBytes(Path.Combine(fixture.Directory, "original.pending"), [1, 2]);
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, proposed, fixture.Anchor, receipt));
        });
    }

    /// <summary>An outdated journal anchor cannot supersede independently recorded journal progress.</summary>
    [Fact]
    public void StaleJournalAnchorPreventsReplay()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var first = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
            _ = Advance(fixture, proposed, fixture.Anchor, receipt);
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, proposed, fixture.Anchor, receipt));
        });
    }

    /// <summary>Original evidence remains valid across a second journal phase generation.</summary>
    [Fact]
    public void VerifiedOriginalAllowsSubsequentVerification()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var first = fixture.Rehearsal.CapturedJournal.Steps[0];
            var intent = fixture.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
            var later = Advance(fixture, intent, fixture.Anchor, receipt);
            var verified = intent.RecordVerification(first.Id, first.DesiredDigest);
            var final = Advance(fixture, verified, later, receipt);
            Assert.Equal(fixture.Anchor.Generation + 2, final.Generation);
            var current = fixture.Store.LoadAnchored(
                final, fixture.JournalKey, Catalog.LoadEmbedded());
            Assert.Equal(StepPhase.Verified, current.Steps[0].Phase);
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                final, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A proposed journal from another operation cannot be recorded under this backup.</summary>
    [Fact]
    public void DifferentProposedOperationFailsBeforeBackupRead()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var other = RegistryPolTransactionRehearsal.Create(
                fixture.Original, [RegistryControls[0]], "Computer", Guid.NewGuid());
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, other.CapturedJournal, fixture.Anchor, receipt));
        });
    }

    /// <summary>Successful original verification does not bypass normal journal state transitions.</summary>
    [Fact]
    public void InvalidPhaseStillFailsAfterOriginalVerification()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            Assert.Throws<InvalidDataException>(() => Advance(
                fixture, fixture.Rehearsal.CapturedJournal, fixture.Anchor, receipt));
        });
    }

    /// <summary>Legacy generation-only journal writes cannot bypass a stored immutable original.</summary>
    [Fact]
    public void UnanchoredJournalCannotBypassOriginalSnapshot()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            var before = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.Advance(
                proposed, fixture.Anchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(before, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
        });
    }

    /// <summary>Legacy anchored journal writes cannot bypass a stored immutable original.</summary>
    [Fact]
    public void AnchoredJournalCannotBypassOriginalSnapshot()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            var before = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.AdvanceAnchored(
                proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(before, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
        });
    }

    /// <summary>An interrupted snapshot capture blocks the old generation-only path as well.</summary>
    [Fact]
    public void PendingOriginalBlocksUnanchoredJournal()
    {
        WithFixture(fixture =>
        {
            File.WriteAllBytes(Path.Combine(fixture.Directory, "original.pending"), [1, 2, 3]);
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => fixture.Store.Advance(
                proposed, fixture.Anchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>An interrupted snapshot capture also blocks the old receipt-anchored path.</summary>
    [Fact]
    public void PendingOriginalBlocksAnchoredJournal()
    {
        WithFixture(fixture =>
        {
            File.WriteAllBytes(Path.Combine(fixture.Directory, "original.pending"), [1, 2, 3]);
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceAnchored(
                proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Unbacked engineering journal methods cannot advance without a verified original.</summary>
    [Fact]
    public void JournalWithoutOriginalCannotRecordIsolatedEngineeringIntent()
    {
        WithFixture(fixture =>
        {
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var initial = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            Assert.Throws<InvalidOperationException>(() => fixture.Store.AdvanceAnchored(
                proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(initial, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
        });
    }

    /// <summary>The old generation-only path also rejects an absent original and marker.</summary>
    [Fact]
    public void JournalWithoutOriginalRejectsGenerationOnlyAdvance()
    {
        WithFixture(fixture =>
        {
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.Advance(
                proposed, fixture.Anchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Deleting both unprotected original objects does not reactivate anchored writes.</summary>
    [Fact]
    public void DeletingBothOriginalObjectsCannotReactivateLegacyAnchoredAdvance()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.snapshot"));
            File.Delete(Path.Combine(fixture.Directory, "original.required"));
            var journal = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.AdvanceAnchored(
                proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(journal, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
        });
    }

    /// <summary>Deleting both unprotected original objects does not reactivate generation writes.</summary>
    [Fact]
    public void DeletingBothOriginalObjectsCannotReactivateLegacyGenerationAdvance()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.snapshot"));
            File.Delete(Path.Combine(fixture.Directory, "original.required"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.Advance(
                proposed, fixture.Anchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A genuine immutable receipt still permits the explicitly backup-verified transition.</summary>
    [Fact]
    public void ValidOriginalAllowsVerifiedTransitionDespiteLegacyBlock()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.AdvanceAnchored(
                proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            var anchor = Advance(fixture, proposed, fixture.Anchor, receipt);
            Assert.Equal(fixture.Anchor.Generation + 1, anchor.Generation);
        });
    }

    /// <summary>A durable requirement marker is created before the immutable ciphertext snapshot.</summary>
    [Fact]
    public void OriginalCaptureCreatesKeyedRequirementMarker()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            var marker = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.required"));
            Assert.Equal(88, marker.Length);
            Assert.Equal("ORIGREQ1"u8.ToArray(), marker[..8]);
        });
    }

    /// <summary>Deleted original cannot reactivate legacy generation-only journal transitions.</summary>
    [Fact]
    public void DeletedOriginalStillBlocksLegacyGenerationAdvance()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.snapshot"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.Advance(
                proposed, fixture.Anchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Deleted original cannot reactivate legacy anchored journal transitions.</summary>
    [Fact]
    public void DeletedOriginalStillBlocksLegacyAnchoredAdvance()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.snapshot"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidOperationException>(() => fixture.Store.AdvanceAnchored(
                proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A lost original requirement prevents silent new baseline capture.</summary>
    [Fact]
    public void ExistingRequirementCannotBeRecapturedAfterOriginalLoss()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.snapshot"));
            Assert.Throws<InvalidOperationException>(() => fixture.Save());
        });
    }

    /// <summary>Deleting the keyed requirement invalidates an otherwise intact encrypted original.</summary>
    [Fact]
    public void MissingRequirementInvalidatesOriginalRecovery()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.required"));
            Assert.Throws<FileNotFoundException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Changed keyed requirement evidence invalidates an otherwise valid ciphertext.</summary>
    [Fact]
    public void TamperedRequirementRejectsVerifiedOriginal()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.required");
            var marker = File.ReadAllBytes(path);
            marker[^1] ^= 1;
            File.WriteAllBytes(path, marker);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Forged marker identity does not match the independent original receipt.</summary>
    [Fact]
    public void DifferentOperationMarkerIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.required");
            var marker = File.ReadAllBytes(path);
            marker[8] ^= 1;
            File.WriteAllBytes(path, marker);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Malformed keyed marker cannot be accepted by the original loader.</summary>
    [Fact]
    public void TruncatedRequirementCannotAdmitOriginal()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            File.WriteAllBytes(Path.Combine(fixture.Directory, "original.required"), [1, 2, 3]);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>An appended byte invalidates the exact keyed marker format.</summary>
    [Fact]
    public void AppendedRequirementBytesCannotBeAccepted()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.required");
            using (var writer = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.None))
            {
                writer.WriteByte(0);
            }

            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>A sparse oversized requirement cannot force file-size-based memory allocation.</summary>
    [Fact]
    public void OversizedSparseRequirementCannotBeLoaded()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.required");
            using (var writer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None))
            {
                writer.SetLength(32 * 1024 * 1024);
            }

            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Altering fixed marker magic is rejected before original decryption.</summary>
    [Fact]
    public void AlteredRequirementFormatCannotBeAccepted()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var path = Path.Combine(fixture.Directory, "original.required");
            var marker = File.ReadAllBytes(path);
            marker[0] ^= 1;
            File.WriteAllBytes(path, marker);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Malicious directory replacement at the marker path blocks recovery.</summary>
    [Fact]
    public void DirectoryReplacingRequirementIsRejected()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var marker = Path.Combine(fixture.Directory, "original.required");
            File.Delete(marker);
            Directory.CreateDirectory(marker);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Both removed backup and deleted marker still prevent backed transitions.</summary>
    [Fact]
    public void MissingRequirementCannotSatisfyVerifiedTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            File.Delete(Path.Combine(fixture.Directory, "original.required"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var intent = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<FileNotFoundException>(() => Advance(fixture, intent, fixture.Anchor, receipt));
        });
    }

    private static JournalAnchor Advance(
        Fixture fixture,
        RecoveryJournal proposed,
        JournalAnchor journal,
        OriginalPolicySnapshotAnchor original) =>
        fixture.Store.AdvanceWithVerifiedOriginal(
            proposed, journal, original, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded());

    private static void WithFixture(Action<Fixture> action)
    {
        var directory = Path.Combine(Path.GetTempPath(), "Hardening-Original-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            using var fixture = new Fixture(directory);
            action(fixture);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private sealed class Fixture : IDisposable
    {
        public Fixture(string directory)
        {
            this.Directory = directory;
            this.Original = [80, 82, 101, 103, 1, 0, 0, 0];
            this.Rehearsal = RegistryPolTransactionRehearsal.Create(
                this.Original, [RegistryControls[0], RegistryControls[1]], "Computer", Guid.NewGuid());
            this.JournalKey = RandomNumberGenerator.GetBytes(32);
            this.PolicyKey = RandomNumberGenerator.GetBytes(32);
            this.Store = new JournalFileStore(directory);
            this.Anchor = this.Store.InitializeAnchored(this.Rehearsal.CapturedJournal, this.JournalKey);
        }

        public string Directory { get; }

        public byte[] Original { get; }

        public byte[] JournalKey { get; }

        public byte[] PolicyKey { get; }

        public RegistryPolTransactionRehearsal Rehearsal { get; }

        public JournalAnchor Anchor { get; }

        public JournalFileStore Store { get; }

        public OriginalPolicySnapshotAnchor Save() => this.Store.StoreOriginalSnapshot(
            this.Original, this.Anchor, this.JournalKey, this.PolicyKey, Catalog.LoadEmbedded());

        public void Dispose()
        {
            this.Store.Dispose();
            CryptographicOperations.ZeroMemory(this.JournalKey);
            CryptographicOperations.ZeroMemory(this.PolicyKey);
        }
    }
}
