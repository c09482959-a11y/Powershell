// <copyright file="JournalFixture.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Concurrency;

using System.Security.Cryptography;

using Microsoft.Coyote.Specifications;

/// <summary>Disposable local-only registry-policy journal data. Never calls Windows policy APIs.</summary>
internal sealed class JournalFixture : IDisposable
{
    private readonly string directory = Path.Combine(
        Path.GetTempPath(), "Hardening-Coyote-Journal-" + Guid.NewGuid().ToString("N"));

    private readonly byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];

    private readonly byte[] journalKey = SHA256.HashData("Coyote-Nonsecret-Engineering-Journal"u8);

    private readonly byte[] policyKey = SHA256.HashData("Coyote-Nonsecret-Engineering-Original"u8);

    private readonly JournalFileStore store;

    private readonly JournalAnchor initial;

    private readonly OriginalPolicySnapshotAnchor receipt;

    private readonly RecoveryJournal proposed;

    private bool disposed;

    /// <summary>Initializes a new instance of the <see cref="JournalFixture"/> class using synthetic journal data.</summary>
    public JournalFixture()
    {
        Directory.CreateDirectory(this.directory);
        var catalog = Catalog.LoadEmbedded();
        var registry = catalog.First(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal));
        string digest = Convert.ToHexString(SHA256.HashData(this.original));
        var captured = RecoveryJournal.Capture(
            Guid.NewGuid(),
            Catalog.ExpectedHash,
            [new CapturedStep(registry.Id, digest, digest, StepPhase.Captured)],
            catalog);
        this.proposed = captured.RecordIntent(registry.Id, digest);
        this.store = new JournalFileStore(this.directory);
        this.initial = this.store.InitializeAnchored(captured, this.journalKey);
        this.receipt = this.store.StoreOriginalSnapshot(
            this.original,
            this.initial,
            this.journalKey,
            this.policyKey,
            Catalog.LoadEmbedded());
    }

    /// <summary>Destroys the disposable fixture and zeroes its synthetic test keys.</summary>
    public void Dispose()
    {
        if (this.disposed)
        {
            return;
        }

        this.disposed = true;
        this.store.Dispose();
        CryptographicOperations.ZeroMemory(this.journalKey);
        CryptographicOperations.ZeroMemory(this.policyKey);
        Directory.Delete(this.directory, recursive: true);
    }

    /// <summary>Attempts an authenticated journal generation transition.</summary>
    /// <returns>The admitted journal anchor.</returns>
    internal JournalAnchor TryAdvance() => this.store.AdvanceWithVerifiedOriginal(
        this.proposed,
        this.initial,
        this.receipt,
        this.journalKey,
        this.policyKey,
        Catalog.LoadEmbedded());

    /// <summary>Validates the winning generation and stale-generation rejection.</summary>
    /// <param name="next">The winning generation anchor.</param>
    internal void ValidateAdmitted(JournalAnchor next)
    {
        var actual = this.store.LoadAnchored(next, this.journalKey, Catalog.LoadEmbedded());
        Specification.Assert(
            actual.Steps[0].Phase == StepPhase.IntentRecorded,
            "The admitted journal phase is incorrect.");
        byte[] originalSnapshot = this.store.LoadOriginalSnapshot(
            next,
            this.receipt,
            this.journalKey,
            this.policyKey,
            Catalog.LoadEmbedded());
        Specification.Assert(
            originalSnapshot.AsSpan().SequenceEqual(this.original),
            "The immutable original was not preserved.");
        try
        {
            _ = this.store.LoadAnchored(this.initial, this.journalKey, Catalog.LoadEmbedded());
            Specification.Assert(false, "The prior stale journal anchor was incorrectly accepted.");
        }
        catch (InvalidDataException)
        {
            // Expected stale anchor denial.
        }
        finally
        {
            CryptographicOperations.ZeroMemory(originalSnapshot);
        }
    }
}
