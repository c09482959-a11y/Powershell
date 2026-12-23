// <copyright file="OriginalPolicySnapshotStoreContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Reflection;
using System.Security.Cryptography;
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

    /// <summary>Rejects a missing trusted original receipt before any journal mutation.</summary>
    [Fact]
    public void MissingOriginalReceiptIsRejectedBeforeJournalMutation()
    {
        WithFixture(fixture =>
        {
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            var receipt = fixture.Save();
            byte[] journalBefore = File.ReadAllBytes(journalPath);
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<ArgumentNullException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                proposed, fixture.Anchor, null!, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal(journalBefore, File.ReadAllBytes(journalPath));

            // The receipt null guard must win over an unrelated operation identity.
            // Otherwise subsequent validation can mask a missing boundary guard.
            var unrelated = RecoveryJournal.Capture(
                Guid.NewGuid(), Catalog.ExpectedHash, fixture.Rehearsal.CapturedJournal.Steps, Catalog.LoadEmbedded());
            Assert.Throws<ArgumentNullException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                unrelated, fixture.Anchor, null!, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal(journalBefore, File.ReadAllBytes(journalPath));

            byte[] recovered = fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded());
            try
            {
                Assert.Equal(fixture.Original, recovered);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(recovered);
            }
        });
    }

    /// <summary>Rejects independently authenticated journals whose baseline digest differs from preserved original bytes.</summary>
    [Fact]
    public void AuthenticatedJournalWithChangedBeforeDigestCannotReadOriginal()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var captured = fixture.Rehearsal.CapturedJournal;
            var first = captured.Steps[0];
            string forgedDigest = new string('0', 64);
            if (string.Equals(first.BeforeDigest, forgedDigest, StringComparison.Ordinal))
            {
                forgedDigest = new string('F', 64);
            }

            var changedSteps = captured.Steps.Select(step =>
                string.Equals(step.Id, first.Id, StringComparison.Ordinal)
                    ? step with { BeforeDigest = forgedDigest }
                    : step).ToArray();
            var changedJournal = RecoveryJournal.Capture(
                captured.OperationId, Catalog.ExpectedHash, changedSteps, Catalog.LoadEmbedded());
            byte[] changedEnvelope = AuthenticatedJournal.Seal(changedJournal, 1, fixture.JournalKey);
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            File.WriteAllBytes(journalPath, changedEnvelope);
            var changedAnchor = new JournalAnchor(
                captured.OperationId, 1, Convert.ToHexString(SHA256.HashData(changedEnvelope)));
            byte[] priorSnapshot = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                changedAnchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal(priorSnapshot, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot")));
        });
    }

    /// <summary>Repeated disposal must release the writer lock without changing durable journal evidence.</summary>
    [Fact]
    public void RepeatedDisposePreservesJournalAndReleasesWriterLock()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            byte[] journalBefore = File.ReadAllBytes(journalPath);
            byte[] originalBefore = File.ReadAllBytes(originalPath);

            fixture.Store.Dispose();
            fixture.Store.Dispose();
            fixture.Store.Dispose();

            using var reopened = new JournalFileStore(fixture.Directory);
            Assert.Equal(journalBefore, File.ReadAllBytes(journalPath));
            Assert.Equal(originalBefore, File.ReadAllBytes(originalPath));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>A revalidated storage directory cannot silently disappear after constructor admission.</summary>
    [Fact]
    public void RuntimeReadinessRejectsDirectoryChangedAfterConstructor()
    {
        WithFixture(fixture =>
        {
            var directoryField = typeof(JournalFileStore).GetField(
                "directory", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(directoryField);
            var untrustedDirectory = Path.Combine(fixture.Directory, "missing-" + Guid.NewGuid().ToString("N"));
            Assert.False(Directory.Exists(untrustedDirectory));
            directoryField.SetValue(fixture.Store, untrustedDirectory);

            var gate = typeof(JournalFileStore).GetMethod(
                "Ready", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(gate);
            var invocation = Assert.Throws<TargetInvocationException>(
                () => gate.Invoke(fixture.Store, null));
            Assert.IsAssignableFrom<IOException>(invocation.InnerException);
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Forged original-state receipts must fail without changing any authenticated evidence.</summary>
    /// <param name="variation">One malformed or forged digest identity.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    public void ForgedOriginalReceiptDigestFailsWithoutStorageMutation(int variation)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string snapshotPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            byte[] journal = File.ReadAllBytes(journalPath);
            byte[] snapshot = File.ReadAllBytes(snapshotPath);
            byte[] requirement = File.ReadAllBytes(requirementPath);
            string? digest = variation switch
            {
                0 => null,
                1 => string.Empty,
                2 => new string('0', 63),
                3 => new string('0', 65),
                4 => new string('G', 64),
                5 => new string('\u202e', 64),
                6 => new string('0', 64),
                7 => "!" + receipt.EnvelopeSha256![1..],
                8 => (receipt.EnvelopeSha256![0] == 'F' ? "0" : "F") + receipt.EnvelopeSha256[1..],
                _ => throw new InvalidOperationException("Unknown digest fault."),
            };
            var forged = receipt with { EnvelopeSha256 = digest };
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, forged, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                proposed, fixture.Anchor, forged, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal(journal, File.ReadAllBytes(journalPath));
            Assert.Equal(snapshot, File.ReadAllBytes(snapshotPath));
            Assert.Equal(requirement, File.ReadAllBytes(requirementPath));
            byte[] trusted = fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded());
            try
            {
                Assert.Equal(fixture.Original, trusted);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(trusted);
            }
        });
    }

    /// <summary>Damaged journal envelope lengths block both reads and backed writes without modifying the original.</summary>
    /// <param name="size">An invalid journal file size or format.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(63)]
    [InlineData(64)]
    [InlineData(65)]
    [InlineData(500064)]
    [InlineData(500065)]
    public void MalformedJournalByteLengthsPreserveOriginalAndDenyAdvancement(int size)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string snapshotPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            byte[] snapshot = File.ReadAllBytes(snapshotPath);
            byte[] requirement = File.ReadAllBytes(requirementPath);
            byte[] invalid = new byte[size];
            File.WriteAllBytes(journalPath, invalid);
            Assert.Throws<InvalidDataException>(() => fixture.Store.LoadAnchored(
                fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                proposed, fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal(invalid, File.ReadAllBytes(journalPath));
            Assert.Equal(snapshot, File.ReadAllBytes(snapshotPath));
            Assert.Equal(requirement, File.ReadAllBytes(requirementPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
        });
    }

    /// <summary>Authentic later-phase journals may not backfill their original-state capture.</summary>
    /// <param name="scenario">An already-intended, partly verified or fully committed journal.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void OriginalCaptureRejectsAuthenticatedNoninitialJournalPhases(int scenario)
    {
        WithFixture(fixture =>
        {
            var captured = fixture.Rehearsal.CapturedJournal;
            var first = captured.Steps[0];
            var second = captured.Steps[1];
            var intended = captured.RecordIntent(first.Id, first.BeforeDigest);
            var verified = intended.RecordVerification(first.Id, first.DesiredDigest);
            var completed = verified.RecordIntent(second.Id, second.BeforeDigest)
                .RecordVerification(second.Id, second.DesiredDigest).Commit();
            var journal = scenario switch
            {
                0 => intended,
                1 => verified,
                2 => completed,
                _ => throw new InvalidOperationException("Unknown journal phase scenario."),
            };
            var forgedEnvelope = AuthenticatedJournal.Seal(journal, 1, fixture.JournalKey);
            var forgedAnchor = new JournalAnchor(
                captured.OperationId, 1, Convert.ToHexString(SHA256.HashData(forgedEnvelope)));
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            File.WriteAllBytes(journalPath, forgedEnvelope);
            var decoded = fixture.Store.LoadAnchored(
                forgedAnchor, fixture.JournalKey, Catalog.LoadEmbedded());
            Assert.Equal(journal.Committed, decoded.Committed);
            Assert.Equal(journal.Steps.Select(step => step.Phase), decoded.Steps.Select(step => step.Phase));
            var exception = Assert.Throws<InvalidDataException>(() => fixture.Store.StoreOriginalSnapshot(
                fixture.Original, forgedAnchor, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal("Original capture requires an unchanged initial journal.", exception.Message);
            Assert.Equal(forgedEnvelope, File.ReadAllBytes(journalPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.required")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.snapshot")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Every null public admission input must reject at its named boundary before writing evidence.</summary>
    /// <param name="scenario">The one null object argument at an admission entrypoint.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void NullJournalAndOriginalInputsFailBeforeMutation(int scenario)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            byte[] journal = File.ReadAllBytes(journalPath);
            byte[] original = File.ReadAllBytes(originalPath);
            byte[] requirement = File.ReadAllBytes(requirementPath);
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var catalog = Catalog.LoadEmbedded();
            (Action Attempt, string Parameter) negative = scenario switch
            {
                0 => (() => fixture.Store.InitializeAnchored(null!, fixture.JournalKey), "journal"),
                1 => (() => fixture.Store.StoreOriginalSnapshot(
                    null!, fixture.Anchor, fixture.JournalKey, fixture.PolicyKey, catalog), "original"),
                2 => (() => fixture.Store.StoreOriginalSnapshot(
                    fixture.Original, null!, fixture.JournalKey, fixture.PolicyKey, catalog), "expectedJournal"),
                3 => (() => fixture.Store.LoadOriginalSnapshot(
                    null!, receipt, fixture.JournalKey, fixture.PolicyKey, catalog), "expectedJournal"),
                4 => (() => fixture.Store.LoadOriginalSnapshot(
                    fixture.Anchor, null!, fixture.JournalKey, fixture.PolicyKey, catalog), "expectedOriginal"),
                5 => (() => fixture.Store.AdvanceWithVerifiedOriginal(
                    null!, fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, catalog), "proposed"),
                6 => (() => fixture.Store.AdvanceWithVerifiedOriginal(
                    proposed, null!, receipt, fixture.JournalKey, fixture.PolicyKey, catalog), "expectedJournal"),
                7 => (() => fixture.Store.AdvanceWithVerifiedOriginal(
                    proposed, fixture.Anchor, null!, fixture.JournalKey, fixture.PolicyKey, catalog), "expectedOriginal"),
                8 => (() => fixture.Store.AdvanceAnchored(
                    proposed, null!, fixture.JournalKey, catalog), "expected"),
                9 => (() => fixture.Store.AdvanceAnchored(
                    null!, fixture.Anchor, fixture.JournalKey, catalog), "proposed"),
                10 => (() => fixture.Store.Advance(
                    null!, fixture.Anchor.Generation, fixture.JournalKey, catalog), "proposed"),
                _ => throw new InvalidOperationException("Unknown admission input scenario."),
            };
            var exception = Assert.Throws<ArgumentNullException>(negative.Attempt);
            Assert.Equal(negative.Parameter, exception.ParamName);
            Assert.Equal(journal, File.ReadAllBytes(journalPath));
            Assert.Equal(original, File.ReadAllBytes(originalPath));
            Assert.Equal(requirement, File.ReadAllBytes(requirementPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
        });
    }

    /// <summary>Both exact journal length limits must distinguish envelope decoding from preallocation rejection.</summary>
    /// <param name="size">The exact security-boundary input length.</param>
    /// <param name="lengthRejected">Whether the bounded read rejects before attempting authentication.</param>
    [Theory]
    [InlineData(63, true)]
    [InlineData(64, false)]
    [InlineData(500064, false)]
    [InlineData(500065, true)]
    public void JournalEnvelopeBoundaryLengthIsCheckedBeforeBoundedAuthentication(int size, bool lengthRejected)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            byte[] original = File.ReadAllBytes(originalPath);
            byte[] requirement = File.ReadAllBytes(requirementPath);
            var invalid = new byte[size];
            File.WriteAllBytes(journalPath, invalid);
            var exception = Assert.Throws<InvalidDataException>(() => fixture.Store.Load(
                fixture.Anchor.OperationId, 1, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(lengthRejected ? "Invalid journal file length." : "Unsupported envelope.", exception.Message);
            Assert.Equal(invalid, File.ReadAllBytes(journalPath));
            Assert.Equal(original, File.ReadAllBytes(originalPath));
            Assert.Equal(requirement, File.ReadAllBytes(requirementPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
            Assert.Equal(1UL, receipt.Generation);
        });
    }

    /// <summary>Released engineering stores reject further reads and writes without altering their preserved original.</summary>
    [Fact]
    public void DisposedStoreRejectsJournalAndOriginalOperationsWithoutLosingBackup()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            byte[] journal = File.ReadAllBytes(journalPath);
            byte[] original = File.ReadAllBytes(originalPath);
            fixture.Store.Dispose();
            Assert.Throws<ObjectDisposedException>(() => fixture.Store.LoadAnchored(
                fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Throws<ObjectDisposedException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Throws<ObjectDisposedException>(() => fixture.Store.StoreOriginalSnapshot(
                fixture.Original, fixture.Anchor, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal(journal, File.ReadAllBytes(journalPath));
            Assert.Equal(original, File.ReadAllBytes(originalPath));
            using var reopened = new JournalFileStore(fixture.Directory);
            byte[] recovered = reopened.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded());
            try
            {
                Assert.Equal(fixture.Original, recovered);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(recovered);
            }
        });
    }

    /// <summary>A directory at the writer lock file must fail the storage-object check before a file is opened.</summary>
    [Fact]
    public void WriterLockDirectorySubstitutionIsRejectedAsUnexpectedStorage()
    {
        string directory = Path.Combine(
            Path.GetTempPath(), "Hardening-WrongLockType-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            Directory.CreateDirectory(Path.Combine(directory, "writer.lock"));
            var exception = Assert.Throws<InvalidDataException>(() => new JournalFileStore(directory));
            Assert.Equal("Unexpected storage object.", exception.Message);
            Assert.True(Directory.Exists(Path.Combine(directory, "writer.lock")));
            Assert.False(File.Exists(Path.Combine(directory, "journal.bin")));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>An independently supplied original identity must match before storage reads or key admission.</summary>
    /// <param name="scenario">Independent operation or generation disagreement.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void OriginalReceiptIdentityFailsBeforeAnyReadOrStorageMutation(int scenario)
    {
        WithFixture(fixture =>
        {
            var trustedReceipt = fixture.Save();
            var receipt = trustedReceipt;
            var journal = fixture.Anchor;
            switch (scenario)
            {
                case 0:
                    receipt = receipt with { OperationId = Guid.NewGuid() };
                    break;
                case 1:
                    receipt = receipt with { Generation = 0 };
                    break;
                case 2:
                    receipt = receipt with { Generation = 2 };
                    break;
                case 3:
                    journal = journal with { Generation = 0 };
                    break;
                case 4:
                    receipt = receipt with { OperationId = Guid.NewGuid(), Generation = 2 };
                    break;
                case 5:
                    receipt = receipt with { OperationId = Guid.NewGuid() };
                    journal = journal with { Generation = 0 };
                    break;
                default:
                    throw new InvalidOperationException("Unknown identity fault.");
            }

            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            byte[] journalBytes = File.ReadAllBytes(journalPath);
            byte[] originalBytes = File.ReadAllBytes(originalPath);
            byte[] markerBytes = File.ReadAllBytes(requirementPath);
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                journal, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal("Original snapshot identity is not the current operation.", error.Message);
            Assert.Equal(journalBytes, File.ReadAllBytes(journalPath));
            Assert.Equal(originalBytes, File.ReadAllBytes(originalPath));
            Assert.Equal(markerBytes, File.ReadAllBytes(requirementPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
            byte[] recovered = fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, trustedReceipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded());
            try
            {
                Assert.Equal(fixture.Original, recovered);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(recovered);
            }
        });
    }

    /// <summary>Both original-backed and unbacked states permanently reject the obsolete journal-only writer APIs.</summary>
    /// <param name="scenario">Denial entrypoint and original capture state.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void LegacyJournalOnlyWriterDenialCarriesExactRecoveryRequirement(int scenario)
    {
        WithFixture(fixture =>
        {
            if (scenario is 0 or 1)
            {
                _ = fixture.Save();
            }

            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            byte[] initial = File.ReadAllBytes(journalPath);
            var error = scenario is 0 or 2
                ? Assert.Throws<InvalidOperationException>(() => fixture.Store.Advance(
                    proposed, fixture.Anchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()))
                : Assert.Throws<InvalidOperationException>(() => fixture.Store.AdvanceAnchored(
                    proposed, fixture.Anchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(
                "Unbacked journal advancement is prohibited; verify the immutable original.", error.Message);
            Assert.Equal(initial, File.ReadAllBytes(journalPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            if (scenario is 0 or 1)
            {
                Assert.True(File.Exists(Path.Combine(fixture.Directory, "original.required")));
                Assert.True(File.Exists(Path.Combine(fixture.Directory, "original.snapshot")));
            }
            else
            {
                Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.required")));
                Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.snapshot")));
            }
        });
    }

    /// <summary>A failure must be attributed to the first independent security boundary, not a later incidental error.</summary>
    /// <param name="scenario">Distinct original-capture, integrity or transition rejection.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void OriginalRecoveryFailureReportsTheCorrectFailClosedBoundary(int scenario)
    {
        WithFixture(fixture =>
        {
            var catalog = Catalog.LoadEmbedded();
            var first = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(first.Id, first.BeforeDigest);
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string markerPath = Path.Combine(fixture.Directory, "original.required");
            byte[] journalBefore = File.ReadAllBytes(journalPath);
            var rejection = scenario <= 2
                ? ObserveOriginalCaptureBoundary(fixture, scenario, catalog, originalPath)
                : ObserveVerifiedOriginalTransitionBoundary(fixture, scenario, catalog, proposed);

            Assert.Equal(rejection.Expected, rejection.Actual);
            Assert.Equal(journalBefore, File.ReadAllBytes(journalPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            if (scenario is 0 or 4 or 5)
            {
                Assert.False(File.Exists(originalPath));
                Assert.False(File.Exists(markerPath));
            }
            else
            {
                Assert.True(File.Exists(originalPath));
                Assert.True(File.Exists(markerPath));
            }

            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>A sealed original can be reloaded byte-for-byte against independently retained anchors.</summary>
    [Fact]
    public void SavedOriginalReopensExactly()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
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
            Assert.Throws<InvalidOperationException>(fixture.Save);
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
            Assert.Throws<InvalidOperationException>(fixture.Save);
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

    /// <summary>Authenticated originals cannot authorize a changed capture or replay of an already committed journal.</summary>
    /// <param name="scenario">Distinct capture identity or replay violation.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void OriginalBoundJournalTransitionsRejectForgedCaptureAndCommittedReplay(int scenario)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var captured = fixture.Rehearsal.CapturedJournal;
            var anchor = fixture.Anchor;
            RecoveryJournal proposed;
            string expected;
            if (scenario == 4)
            {
                var (committed, committedAnchor) = CommitAllSteps(fixture, receipt);
                anchor = committedAnchor;
                proposed = committed;
                expected = "Invalid transition identity.";
            }
            else
            {
                proposed = BuildAdversarialJournal(captured, scenario);
                expected = scenario switch
                {
                    0 => "Invalid transition identity.",
                    1 or 2 or 3 => "Captured data changed.",
                    5 => "Invalid phase transition.",
                    6 => "Exactly one durable transition required.",
                    _ => throw new InvalidOperationException("Unknown transition scenario."),
                };
            }

            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            string markerPath = Path.Combine(fixture.Directory, "original.required");
            byte[] beforeJournal = File.ReadAllBytes(journalPath);
            byte[] beforeOriginal = File.ReadAllBytes(originalPath);
            byte[] beforeMarker = File.ReadAllBytes(markerPath);
            var error = Assert.Throws<InvalidDataException>(() => Advance(fixture, proposed, anchor, receipt));
            Assert.Equal(expected, error.Message);
            Assert.Equal(beforeJournal, File.ReadAllBytes(journalPath));
            Assert.Equal(beforeOriginal, File.ReadAllBytes(originalPath));
            Assert.Equal(beforeMarker, File.ReadAllBytes(markerPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>A malformed committed representation may not skip partially verified original-bound journal phases.</summary>
    [Fact]
    public void ForgedCommittedMixedPhaseJournalFailsBeforeAnyDurableMutation()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var captured = fixture.Rehearsal.CapturedJournal;
            var first = captured.Steps[0];
            var intent = captured.RecordIntent(first.Id, first.BeforeDigest);
            var firstAnchor = Advance(fixture, intent, fixture.Anchor, receipt);
            var mixed = intent.RecordVerification(first.Id, first.DesiredDigest);
            var anchor = Advance(fixture, mixed, firstAnchor, receipt);
            var constructor = typeof(RecoveryJournal).GetConstructors(
                BindingFlags.Instance | BindingFlags.NonPublic)
                .Single(info => info.GetParameters().Length == 4);
            var forged = (RecoveryJournal)constructor.Invoke(
                [mixed.OperationId, mixed.CatalogHash, mixed.Steps, true]);
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            byte[] original = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            byte[] before = File.ReadAllBytes(journalPath);
            var error = Assert.Throws<InvalidDataException>(() => Advance(fixture, forged, anchor, receipt));
            Assert.Equal("Exactly one durable transition required.", error.Message);
            Assert.Equal(before, File.ReadAllBytes(journalPath));
            Assert.Equal(original, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Maximum authenticated journal generation must reject overflow before persistence.</summary>
    [Fact]
    public void AuthenticatedMaximumGenerationDoesNotWrapDuringVerifiedTransition()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var captured = fixture.Rehearsal.CapturedJournal;
            byte[] envelope = AuthenticatedJournal.Seal(captured, ulong.MaxValue, fixture.JournalKey);
            var maxAnchor = new JournalAnchor(
                captured.OperationId, ulong.MaxValue, Convert.ToHexString(SHA256.HashData(envelope)));
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            File.WriteAllBytes(journalPath, envelope);
            byte[] original = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            byte[] marker = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.required"));
            var first = captured.Steps[0];
            var intent = captured.RecordIntent(first.Id, first.BeforeDigest);
            Assert.Throws<OverflowException>(() => Advance(fixture, intent, maxAnchor, receipt));
            Assert.Equal(envelope, File.ReadAllBytes(journalPath));
            Assert.Equal(original, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot")));
            Assert.Equal(marker, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.required")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Even a directly called internal digest gate must reject bad independently held receipts.</summary>
    /// <param name="variation">Malformed or forged original envelope digest.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    public void InternalOriginalEnvelopeDigestGateRejectsMalformedReceipts(int variation)
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var rawEnvelope = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            string? alteredDigest = variation switch
            {
                0 => null,
                1 => string.Empty,
                2 => new string('0', 63),
                3 => new string('0', 65),
                4 => new string('G', 64),
                5 => "!" + receipt.EnvelopeSha256![1..],
                6 => (receipt.EnvelopeSha256![0] == 'F' ? "0" : "F") + receipt.EnvelopeSha256[1..],
                _ => throw new InvalidOperationException("Unknown digest variation."),
            };
            var forged = receipt with { EnvelopeSha256 = alteredDigest };
            var gate = typeof(JournalFileStore).GetMethod(
                "VerifyOriginalEnvelope", BindingFlags.Static | BindingFlags.NonPublic);
            Assert.NotNull(gate);
            var invocation = Assert.Throws<TargetInvocationException>(() => gate.Invoke(null, [rawEnvelope, forged]));
            var failure = Assert.IsType<InvalidDataException>(invocation.InnerException);
            Assert.Equal(
                variation == 6
                    ? "Stored original envelope differs from expected receipt."
                    : "Invalid independently expected snapshot digest.",
                failure.Message);
            Assert.Equal(rawEnvelope, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot")));
        });
    }

    /// <summary>A disposed store must reject its internal read admission path before any disk read.</summary>
    [Fact]
    public void DisposedOriginalStoreDirectReadinessGateRejectsAccess()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            byte[] journal = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            byte[] snapshot = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            byte[] marker = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.required"));
            fixture.Store.Dispose();
            var gate = typeof(JournalFileStore).GetMethod("Ready", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(gate);
            var invocation = Assert.Throws<TargetInvocationException>(() => gate.Invoke(fixture.Store, null));
            Assert.IsType<ObjectDisposedException>(invocation.InnerException);
            Assert.Equal(journal, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
            Assert.Equal(snapshot, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot")));
            Assert.Equal(marker, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.required")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Original bytes inconsistent with an authenticated captured baseline fail validation.</summary>
    [Fact]
    public void OriginalBaselineDigestGateRejectsMismatchEvenWhenDirectlyInvoked()
    {
        WithFixture(fixture =>
        {
            var original = (byte[])fixture.Original.Clone();
            original[0] ^= 1;
            var gate = typeof(JournalFileStore).GetMethod(
                "VerifyOriginalDigest", BindingFlags.Static | BindingFlags.NonPublic);
            Assert.NotNull(gate);
            var invocation = Assert.Throws<TargetInvocationException>(() =>
                gate.Invoke(null, [original, fixture.Rehearsal.CapturedJournal]));
            var failure = Assert.IsType<InvalidDataException>(invocation.InnerException);
            Assert.Equal("Original bytes do not match the captured journal baseline.", failure.Message);
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Interrupted journal staging must block initialization before testing whether a journal exists.</summary>
    [Fact]
    public void PendingJournalPreemptsLegacyInitializationBeforeAnyWrite()
    {
        WithFixture(fixture =>
        {
            byte[] originalJournal = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            string pendingPath = Path.Combine(fixture.Directory, "journal.pending");
            byte[] pending = [11, 22, 33];
            File.WriteAllBytes(pendingPath, pending);
            var error = Assert.Throws<InvalidDataException>(() =>
                fixture.Store.InitializeAnchored(fixture.Rehearsal.CapturedJournal, fixture.JournalKey));
            Assert.Equal("Interrupted replacement needs review.", error.Message);
            Assert.Equal(originalJournal, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
            Assert.Equal(pending, File.ReadAllBytes(pendingPath));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>A once-captured original must retain its authenticated bytes and exact denial on recapture.</summary>
    [Fact]
    public void DuplicateOriginalCaptureDeniesWithExactDiagnosticAndNoStorageChanges()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string snapshotPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            byte[] journal = File.ReadAllBytes(journalPath);
            byte[] original = File.ReadAllBytes(snapshotPath);
            byte[] marker = File.ReadAllBytes(requirementPath);
            var error = Assert.Throws<InvalidOperationException>(() => fixture.Store.StoreOriginalSnapshot(
                fixture.Original, fixture.Anchor, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal("Original policy must be captured exactly once.", error.Message);
            Assert.Equal(journal, File.ReadAllBytes(journalPath));
            Assert.Equal(original, File.ReadAllBytes(snapshotPath));
            Assert.Equal(marker, File.ReadAllBytes(requirementPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>An absent independent original receipt cannot authorize a verified journal step.</summary>
    [Fact]
    public void NullOriginalReceiptRejectsVerifiedPhaseBeforeAnyDurableMutation()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            byte[] journal = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            byte[] original = File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot"));
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var proposed = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var error = Assert.Throws<ArgumentNullException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                proposed, fixture.Anchor, null!, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
            Assert.Equal("expectedOriginal", error.ParamName);
            Assert.Equal(journal, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
            Assert.Equal(original, File.ReadAllBytes(Path.Combine(fixture.Directory, "original.snapshot")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>An existing file reached through a symbolic-link ancestor is not an admitted storage object.</summary>
    [Fact]
    public void ReparseAncestorRejectsPrivateStorageAdmissionWithoutModifyingAuthenticJournal()
    {
        WithFixture(fixture =>
        {
            string legitimate = Path.Combine(fixture.Directory, "genuine");
            Directory.CreateDirectory(legitimate);
            string protectedFile = Path.Combine(legitimate, "journal.copy");
            byte[] original = File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin"));
            File.WriteAllBytes(protectedFile, original);
            string alias = Path.Combine(fixture.Directory, "redirect");
            Directory.CreateSymbolicLink(alias, legitimate);
            try
            {
                var gate = typeof(JournalFileStore).GetMethod("CheckPath", BindingFlags.Static | BindingFlags.NonPublic);
                Assert.NotNull(gate);
                var error = Assert.Throws<TargetInvocationException>(() =>
                    gate.Invoke(null, [Path.Combine(alias, "journal.copy"), false]));
                var failure = Assert.IsType<InvalidDataException>(error.InnerException);
                Assert.Equal("Reparse ancestor.", failure.Message);
                Assert.Equal(original, File.ReadAllBytes(protectedFile));
                Assert.Equal(original, File.ReadAllBytes(Path.Combine(fixture.Directory, "journal.bin")));
                Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
            }
            finally
            {
                Directory.Delete(alias);
            }
        });
    }

    /// <summary>Even a same-directory symlink to authentic bytes fails storage-object admission.</summary>
    [Fact]
    public void ReparseFileLeafRejectedBeforeOpeningAuthenticatedJournal()
    {
        WithFixture(fixture =>
        {
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            byte[] original = File.ReadAllBytes(journalPath);
            string link = Path.Combine(fixture.Directory, "linked.journal");
            File.CreateSymbolicLink(link, journalPath);
            try
            {
                var gate = typeof(JournalFileStore).GetMethod("CheckPath", BindingFlags.Static | BindingFlags.NonPublic);
                Assert.NotNull(gate);
                var error = Assert.Throws<TargetInvocationException>(() => gate.Invoke(null, [link, false]));
                var failure = Assert.IsType<InvalidDataException>(error.InnerException);
                Assert.Equal("Unexpected storage object.", failure.Message);
                Assert.Equal(original, File.ReadAllBytes(journalPath));
                Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
            }
            finally
            {
                File.Delete(link);
            }
        });
    }

    /// <summary>Even a direct encrypted snapshot read must reject out-of-range ciphertext lengths.</summary>
    /// <param name="byteLength">An invalid ciphertext envelope length.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(99)]
    [InlineData(16777309)]
    public void EncryptedOriginalReadRejectsInvalidLengthsWithoutChangingProtectedState(int byteLength)
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            string snapshotPath = Path.Combine(fixture.Directory, "original.snapshot");
            string markerPath = Path.Combine(fixture.Directory, "original.required");
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            byte[] originalMarker = File.ReadAllBytes(markerPath);
            byte[] originalJournal = File.ReadAllBytes(journalPath);
            byte[] malformed = new byte[byteLength];
            File.WriteAllBytes(snapshotPath, malformed);
            var gate = typeof(JournalFileStore).GetMethod(
                "ReadOriginalEnvelope", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(gate);
            var invocation = Assert.Throws<TargetInvocationException>(() =>
                gate.Invoke(fixture.Store, null));
            var failure = Assert.IsType<InvalidDataException>(invocation.InnerException);
            Assert.Equal("Invalid encrypted original length.", failure.Message);
            Assert.Equal(malformed, File.ReadAllBytes(snapshotPath));
            Assert.Equal(originalMarker, File.ReadAllBytes(markerPath));
            Assert.Equal(originalJournal, File.ReadAllBytes(journalPath));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>A pending original replacement must fail before an authenticated ciphertext read.</summary>
    [Fact]
    public void EncryptedOriginalReadRejectsInterruptedCaptureBeforeOpeningExistingCiphertext()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            string snapshotPath = Path.Combine(fixture.Directory, "original.snapshot");
            string markerPath = Path.Combine(fixture.Directory, "original.required");
            string pendingPath = Path.Combine(fixture.Directory, "original.pending");
            byte[] snapshot = File.ReadAllBytes(snapshotPath);
            byte[] marker = File.ReadAllBytes(markerPath);
            byte[] pending = [17, 29, 42];
            File.WriteAllBytes(pendingPath, pending);
            var gate = typeof(JournalFileStore).GetMethod(
                "ReadOriginalEnvelope", BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(gate);
            var invocation = Assert.Throws<TargetInvocationException>(() =>
                gate.Invoke(fixture.Store, null));
            var failure = Assert.IsType<InvalidDataException>(invocation.InnerException);
            Assert.Equal("Interrupted replacement needs review.", failure.Message);
            Assert.Equal(snapshot, File.ReadAllBytes(snapshotPath));
            Assert.Equal(marker, File.ReadAllBytes(markerPath));
            Assert.Equal(pending, File.ReadAllBytes(pendingPath));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>Replacing an authenticated journal through a linked path must fail before atomic replacement.</summary>
    [Fact]
    public void JournalReplacementRejectsLinkedTargetWithoutModifyingProtectedBytes()
    {
        WithFixture(fixture =>
        {
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string victim = Path.Combine(fixture.Directory, "journal.safe-copy");
            string pendingPath = Path.Combine(fixture.Directory, "journal.pending");
            byte[] original = File.ReadAllBytes(journalPath);
            File.WriteAllBytes(victim, original);
            File.Delete(journalPath);
            File.CreateSymbolicLink(journalPath, victim);
            try
            {
                var persist = typeof(JournalFileStore).GetMethod("Persist", BindingFlags.NonPublic | BindingFlags.Instance);
                Assert.NotNull(persist);
                var invocation = Assert.Throws<TargetInvocationException>(() =>
                    persist.Invoke(fixture.Store, [original, true]));
                var failure = Assert.IsType<InvalidDataException>(invocation.InnerException);
                Assert.Equal("Unexpected storage object.", failure.Message);
                Assert.Equal(original, File.ReadAllBytes(victim));
                Assert.Equal(original, File.ReadAllBytes(journalPath));
                Assert.Equal(original, File.ReadAllBytes(pendingPath));
                Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
            }
            finally
            {
                File.Delete(journalPath);
                File.Move(victim, journalPath);
                File.Delete(pendingPath);
            }
        });
    }

    /// <summary>An interrupted journal replacement must not overwrite its existing staged bytes.</summary>
    [Fact]
    public void JournalPersistenceRejectsAlreadyExistingPendingReplacement()
    {
        WithFixture(fixture =>
        {
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string pendingPath = Path.Combine(fixture.Directory, "journal.pending");
            byte[] journal = File.ReadAllBytes(journalPath);
            byte[] existing = [7, 23, 97];
            File.WriteAllBytes(pendingPath, existing);
            var persist = typeof(JournalFileStore).GetMethod("Persist", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(persist);
            var invocation = Assert.Throws<TargetInvocationException>(() =>
                persist.Invoke(fixture.Store, [journal, true]));
            Assert.IsAssignableFrom<IOException>(invocation.InnerException);
            Assert.Equal(journal, File.ReadAllBytes(journalPath));
            Assert.Equal(existing, File.ReadAllBytes(pendingPath));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    /// <summary>An original-state ciphertext staging file is write-once, never silently overwritten.</summary>
    [Fact]
    public void EncryptedOriginalPersistenceRejectsExistingPendingCiphertext()
    {
        WithFixture(fixture =>
        {
            _ = fixture.Save();
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            string requirementPath = Path.Combine(fixture.Directory, "original.required");
            string pendingPath = Path.Combine(fixture.Directory, "original.pending");
            byte[] original = File.ReadAllBytes(originalPath);
            byte[] requirement = File.ReadAllBytes(requirementPath);
            byte[] pending = [19, 41, 79];
            File.WriteAllBytes(pendingPath, pending);
            var persist = typeof(JournalFileStore).GetMethod("PersistOriginal", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(persist);
            var invocation = Assert.Throws<TargetInvocationException>(() =>
                persist.Invoke(fixture.Store, [original]));
            Assert.IsAssignableFrom<IOException>(invocation.InnerException);
            Assert.Equal(original, File.ReadAllBytes(originalPath));
            Assert.Equal(requirement, File.ReadAllBytes(requirementPath));
            Assert.Equal(pending, File.ReadAllBytes(pendingPath));
            Assert.False(RegistryPolTransactionRehearsal.ExecutionAuthorized);
        });
    }

    private static RecoveryJournal BuildAdversarialJournal(RecoveryJournal captured, int scenario)
    {
        var first = captured.Steps[0];
        var second = captured.Steps[1];
        if (scenario == 5)
        {
            return captured.RecordIntent(first.Id, first.BeforeDigest)
                .RecordVerification(first.Id, first.DesiredDigest)
                .RecordIntent(second.Id, second.BeforeDigest)
                .RecordVerification(second.Id, second.DesiredDigest)
                .Commit();
        }

        if (scenario == 6)
        {
            return captured;
        }

        var steps = captured.Steps.ToArray();
        if (scenario == 0)
        {
            steps = [steps[0]];
        }
        else if (scenario == 1)
        {
            steps[1] = steps[1] with { Id = RegistryControls[2].Id };
        }
        else if (scenario == 2)
        {
            steps[1] = steps[1] with { BeforeDigest = ChangeDigest(steps[1].BeforeDigest) };
        }
        else if (scenario == 3)
        {
            steps[1] = steps[1] with { DesiredDigest = ChangeDigest(steps[1].DesiredDigest) };
        }
        else
        {
            throw new InvalidOperationException("Unknown forged capture scenario.");
        }

        var altered = RecoveryJournal.Capture(
            captured.OperationId, Catalog.ExpectedHash, steps, Catalog.LoadEmbedded());
        return altered.RecordIntent(first.Id, first.BeforeDigest);
    }

    private static string ChangeDigest(string digest) => (digest[0] == 'A' ? "B" : "A") + digest[1..];

    private static (RecoveryJournal Journal, JournalAnchor Anchor) CommitAllSteps(
        Fixture fixture,
        OriginalPolicySnapshotAnchor receipt)
    {
        var captured = fixture.Rehearsal.CapturedJournal;
        var first = captured.Steps[0];
        var second = captured.Steps[1];
        var intent = captured.RecordIntent(first.Id, first.BeforeDigest);
        var firstAnchor = Advance(fixture, intent, fixture.Anchor, receipt);
        var verified = intent.RecordVerification(first.Id, first.DesiredDigest);
        var secondAnchor = Advance(fixture, verified, firstAnchor, receipt);
        var secondIntent = verified.RecordIntent(second.Id, second.BeforeDigest);
        var thirdAnchor = Advance(fixture, secondIntent, secondAnchor, receipt);
        var secondVerified = secondIntent.RecordVerification(second.Id, second.DesiredDigest);
        var fourthAnchor = Advance(fixture, secondVerified, thirdAnchor, receipt);
        var committed = secondVerified.Commit();
        return (committed, Advance(fixture, committed, fourthAnchor, receipt));
    }

    private static (string Expected, string Actual) ObserveOriginalCaptureBoundary(
        Fixture fixture,
        int scenario,
        IReadOnlyList<CatalogEntry> catalog,
        string originalPath)
    {
        if (scenario == 0)
        {
            byte[] altered = (byte[])fixture.Original.Clone();
            altered[4] ^= 1;
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.StoreOriginalSnapshot(
                altered, fixture.Anchor, fixture.JournalKey, fixture.PolicyKey, catalog));
            return ("Original bytes do not match the captured journal baseline.", error.Message);
        }

        if (scenario == 1)
        {
            var receipt = fixture.Save();
            byte[] ciphertext = File.ReadAllBytes(originalPath);
            ciphertext[^1] ^= 1;
            File.WriteAllBytes(originalPath, ciphertext);
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, catalog));
            return ("Stored original envelope differs from expected receipt.", error.Message);
        }

        if (scenario == 2)
        {
            var receipt = fixture.Save();
            File.WriteAllBytes(Path.Combine(fixture.Directory, "original.pending"), [1, 2, 3]);
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                fixture.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, catalog));
            return ("Interrupted replacement needs review.", error.Message);
        }

        throw new InvalidOperationException("Unknown original capture fault.");
    }

    private static (string Expected, string Actual) ObserveVerifiedOriginalTransitionBoundary(
        Fixture fixture,
        int scenario,
        IReadOnlyList<CatalogEntry> catalog,
        RecoveryJournal proposed)
    {
        if (scenario == 3)
        {
            var receipt = fixture.Save();
            var unrelated = RegistryPolTransactionRehearsal.Create(
                fixture.Original, [RegistryControls[0]], "Computer", Guid.NewGuid());
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                unrelated.CapturedJournal,
                fixture.Anchor,
                receipt,
                fixture.JournalKey,
                fixture.PolicyKey,
                catalog));
            return ("Proposed phase is for a different journal operation.", error.Message);
        }

        if (scenario == 4)
        {
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.InitializeAnchored(
                proposed, fixture.JournalKey));
            return ("Initial state must be captured.", error.Message);
        }

        if (scenario == 5)
        {
            var error = Assert.Throws<InvalidOperationException>(() => fixture.Store.InitializeAnchored(
                fixture.Rehearsal.CapturedJournal, fixture.JournalKey));
            return ("Existing journal must not be overwritten.", error.Message);
        }

        if (scenario == 6)
        {
            var receipt = fixture.Save();
            var error = Assert.Throws<InvalidDataException>(() => fixture.Store.AdvanceWithVerifiedOriginal(
                fixture.Rehearsal.CapturedJournal,
                fixture.Anchor,
                receipt,
                fixture.JournalKey,
                fixture.PolicyKey,
                catalog));
            return ("Exactly one durable transition required.", error.Message);
        }

        throw new InvalidOperationException("Unknown verified original transition fault.");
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
