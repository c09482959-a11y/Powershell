// <copyright file="ConcurrentJournalAdmissionContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;
using Xunit;

/// <summary>Bounded concurrent fault and generation-admission checks in disposable local fixtures.</summary>
public sealed class ConcurrentJournalAdmissionContracts
{
    private static readonly CatalogEntry[] RegistryControls = Catalog.LoadEmbedded()
        .Where(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal)).Take(2).ToArray();

    /// <summary>Only one writer may create the immutable encrypted original under contention.</summary>
    [Fact]
    public void CompetingOriginalCapturesAdmitExactlyOneImmutableSnapshot()
    {
        WithFixture(fixture =>
        {
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var attempts = Enumerable.Range(0, 12).Select(_ => Task.Run<(bool Accepted, OriginalPolicySnapshotAnchor? Receipt)>(async () =>
            {
                await start.Task.ConfigureAwait(false);
                try
                {
                    return (Accepted: true, Receipt: fixture.Save());
                }
                catch (InvalidOperationException)
                {
                    return (Accepted: false, Receipt: null);
                }
            })).ToArray();

            start.SetResult();
            Task.WaitAll(attempts);
            var success = Assert.Single(attempts.Select(task => task.Result), item => item.Accepted);
            Assert.NotNull(success.Receipt);
            Assert.Equal(
                fixture.Original,
                fixture.Store.LoadOriginalSnapshot(
                    fixture.InitialAnchor,
                    success.Receipt,
                    fixture.JournalKey,
                    fixture.PolicyKey,
                    Catalog.LoadEmbedded()));
            Assert.True(File.Exists(Path.Combine(fixture.Directory, "original.required")));
            Assert.True(File.Exists(Path.Combine(fixture.Directory, "original.snapshot")));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "original.pending")));
        });
    }

    /// <summary>Competing transition proposals share one generation; a stale anchor cannot advance twice.</summary>
    [Fact]
    public void CompetingTransitionsCannotAdvanceFromSameAnchorTwice()
    {
        WithFixture(fixture =>
        {
            var receipt = fixture.Save();
            var step = fixture.Rehearsal.CapturedJournal.Steps[0];
            var intent = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var attempts = Enumerable.Range(0, 12).Select(_ => Task.Run(async () =>
            {
                await start.Task.ConfigureAwait(false);
                try
                {
                    var next = fixture.Store.AdvanceWithVerifiedOriginal(
                        intent,
                        fixture.InitialAnchor,
                        receipt,
                        fixture.JournalKey,
                        fixture.PolicyKey,
                        Catalog.LoadEmbedded());
                    return (Accepted: true, Anchor: (JournalAnchor?)next);
                }
                catch (InvalidDataException)
                {
                    return (Accepted: false, Anchor: null);
                }
            })).ToArray();

            start.SetResult();
            Task.WaitAll(attempts);
            var success = Assert.Single(attempts.Select(task => task.Result), item => item.Accepted);
            Assert.NotNull(success.Anchor);
            Assert.Equal(2UL, success.Anchor.Generation);
            var opened = fixture.Store.LoadAnchored(success.Anchor, fixture.JournalKey, Catalog.LoadEmbedded());
            Assert.Equal(StepPhase.IntentRecorded, opened.Steps[0].Phase);
            Assert.Throws<InvalidDataException>(() =>
                fixture.Store.LoadAnchored(fixture.InitialAnchor, fixture.JournalKey, Catalog.LoadEmbedded()));
            Assert.Equal(fixture.Original, fixture.Store.LoadOriginalSnapshot(
                success.Anchor, receipt, fixture.JournalKey, fixture.PolicyKey, Catalog.LoadEmbedded()));
        });
    }

    /// <summary>Unqualified concurrent unbacked phase changes must not change the journal on disk.</summary>
    [Fact]
    public void ConcurrentLegacyTransitionsPreserveAuthenticatedJournalBytes()
    {
        WithFixture(fixture =>
        {
            var journalPath = Path.Combine(fixture.Directory, "journal.bin");
            byte[] initial = File.ReadAllBytes(journalPath);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var attempts = Enumerable.Range(0, 12).Select(_ => Task.Run(async () =>
            {
                await start.Task.ConfigureAwait(false);
                var step = fixture.Rehearsal.CapturedJournal.Steps[0];
                var intent = fixture.Rehearsal.CapturedJournal.RecordIntent(step.Id, step.BeforeDigest);
                Assert.Throws<InvalidOperationException>(() =>
                    fixture.Store.Advance(intent, fixture.InitialAnchor.Generation, fixture.JournalKey, Catalog.LoadEmbedded()));
            })).ToArray();

            start.SetResult();
            Task.WaitAll(attempts);
            Assert.Equal(initial, File.ReadAllBytes(journalPath));
            Assert.False(File.Exists(Path.Combine(fixture.Directory, "journal.pending")));
            var existing = fixture.Store.LoadAnchored(
                fixture.InitialAnchor, fixture.JournalKey, Catalog.LoadEmbedded());
            Assert.Equal(StepPhase.Captured, existing.Steps[0].Phase);
        });
    }

    /// <summary>Interrupted staged writes must deny all concurrent readers without altering admitted originals.</summary>
    /// <param name="interruptedFile">The simulated crash remnant left inside the temporary fixture.</param>
    [Theory]
    [InlineData("journal.pending")]
    [InlineData("original.pending")]
    public void ConcurrentReadersFailClosedForInterruptedWrites(string interruptedFile)
    {
        WithFixture(fixture =>
        {
            var originalAnchor = fixture.Save();
            string journalPath = Path.Combine(fixture.Directory, "journal.bin");
            string originalPath = Path.Combine(fixture.Directory, "original.snapshot");
            byte[] journalBytes = File.ReadAllBytes(journalPath);
            byte[] originalBytes = File.ReadAllBytes(originalPath);
            string stagedPath = Path.Combine(fixture.Directory, interruptedFile);
            File.WriteAllBytes(stagedPath, [0x01, 0x02, 0x03]);

            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var attempts = Enumerable.Range(0, 12).Select(_ => Task.Run(async () =>
            {
                await start.Task.ConfigureAwait(false);
                Assert.Throws<InvalidDataException>(() => fixture.Store.LoadAnchored(
                    fixture.InitialAnchor, fixture.JournalKey, Catalog.LoadEmbedded()));
                Assert.Throws<InvalidDataException>(() => fixture.Store.LoadOriginalSnapshot(
                    fixture.InitialAnchor,
                    originalAnchor,
                    fixture.JournalKey,
                    fixture.PolicyKey,
                    Catalog.LoadEmbedded()));
            })).ToArray();

            start.SetResult();
            Task.WaitAll(attempts);
            Assert.Equal(journalBytes, File.ReadAllBytes(journalPath));
            Assert.Equal(originalBytes, File.ReadAllBytes(originalPath));
            Assert.Equal([0x01, 0x02, 0x03], File.ReadAllBytes(stagedPath));
        });
    }

    /// <summary>An exclusive engineering writer must reject secondary store sessions until disposed.</summary>
    [Fact]
    public void CompetingWriterLockCannotBeAcquiredBeforeDisposal()
    {
        WithFixture(fixture =>
        {
            var sessions = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            {
                Assert.Throws<IOException>(() =>
                {
                    using var another = new JournalFileStore(fixture.Directory);
                });
            })).ToArray();
            Task.WaitAll(sessions);
            fixture.Store.Dispose();
            using var reopened = new JournalFileStore(fixture.Directory);
            Assert.NotNull(reopened.LoadAnchored(
                fixture.InitialAnchor, fixture.JournalKey, Catalog.LoadEmbedded()));
        });
    }

    private static void WithFixture(Action<Fixture> action)
    {
        string folder = Path.Combine(Path.GetTempPath(), "Hardening-Concurrent-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            using var fixture = new Fixture(folder);
            action(fixture);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private sealed class Fixture : IDisposable
    {
        public Fixture(string folder)
        {
            this.Directory = folder;
            this.Original = [80, 82, 101, 103, 1, 0, 0, 0];
            this.Rehearsal = RegistryPolTransactionRehearsal.Create(
                this.Original, RegistryControls, "Computer", Guid.NewGuid());
            this.JournalKey = RandomNumberGenerator.GetBytes(32);
            this.PolicyKey = RandomNumberGenerator.GetBytes(32);
            this.Store = new JournalFileStore(folder);
            this.InitialAnchor = this.Store.InitializeAnchored(this.Rehearsal.CapturedJournal, this.JournalKey);
        }

        public string Directory { get; }

        public byte[] Original { get; }

        public RegistryPolTransactionRehearsal Rehearsal { get; }

        public byte[] JournalKey { get; }

        public byte[] PolicyKey { get; }

        public JournalFileStore Store { get; }

        public JournalAnchor InitialAnchor { get; }

        public OriginalPolicySnapshotAnchor Save() =>
            this.Store.StoreOriginalSnapshot(
                this.Original, this.InitialAnchor, this.JournalKey, this.PolicyKey, Catalog.LoadEmbedded());

        public void Dispose()
        {
            this.Store.Dispose();
            CryptographicOperations.ZeroMemory(this.JournalKey);
            CryptographicOperations.ZeroMemory(this.PolicyKey);
        }
    }
}
