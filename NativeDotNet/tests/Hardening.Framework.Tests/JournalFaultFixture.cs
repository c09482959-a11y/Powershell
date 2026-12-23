// <copyright file="JournalFaultFixture.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Security.Cryptography;

using Xunit;

/// <summary>Owns disposable journal evidence for isolated failure and restoration tests.</summary>
internal sealed class JournalFaultFixture : IDisposable
{
    private readonly string directory;
    private readonly string journalPath;
    private readonly string snapshotPath;
    private readonly string requirementPath;
    private readonly byte[] journalKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] policyKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];
    private readonly IReadOnlyList<CatalogEntry> catalog;
    private readonly JournalFileStore store;
    private readonly JournalAnchor initial;
    private readonly OriginalPolicySnapshotAnchor receipt;
    private readonly RecoveryJournal proposed;
    private readonly byte[] beforeJournal;
    private readonly byte[] beforeSnapshot;
    private readonly byte[] beforeRequirement;

    private string? pendingPath;
    private string? damagedPath;
    private byte[]? originalArtifact;
    private byte[]? faultedJournal;
    private bool disposed;

    /// <summary>Initializes a new instance of the <see cref="JournalFaultFixture"/> class with disposable evidence.</summary>
    /// <param name="prefix">A descriptive prefix for an isolated temporary directory.</param>
    public JournalFaultFixture(string prefix)
    {
        this.directory = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(this.directory);
        this.catalog = Catalog.LoadEmbedded();
        var row = this.catalog.First(entry => string.Equals(entry.Kind, "Registry", StringComparison.Ordinal));
        string digest = Convert.ToHexString(SHA256.HashData(this.original));
        var captured = RecoveryJournal.Capture(
            Guid.NewGuid(),
            Catalog.ExpectedHash,
            [new CapturedStep(row.Id, digest, digest, StepPhase.Captured)],
            this.catalog);
        this.proposed = captured.RecordIntent(row.Id, digest);
        this.store = new JournalFileStore(this.directory);
        this.initial = this.store.InitializeAnchored(captured, this.journalKey);
        this.receipt = this.store.StoreOriginalSnapshot(
            this.original, this.initial, this.journalKey, this.policyKey, this.catalog);
        this.journalPath = Path.Combine(this.directory, "journal.bin");
        this.snapshotPath = Path.Combine(this.directory, "original.snapshot");
        this.requirementPath = Path.Combine(this.directory, "original.required");
        this.beforeJournal = File.ReadAllBytes(this.journalPath);
        this.beforeSnapshot = File.ReadAllBytes(this.snapshotPath);
        this.beforeRequirement = File.ReadAllBytes(this.requirementPath);
    }

    /// <summary>Injects one journal-corruption or pending-file fault.</summary>
    /// <param name="fault">A known fixture fault name.</param>
    public void InjectJournalFault(string fault)
    {
        this.pendingPath = null;
        switch (fault)
        {
            case "bit-flip":
                var changed = (byte[])this.beforeJournal.Clone();
                changed[^1] ^= 1;
                File.WriteAllBytes(this.journalPath, changed);
                break;
            case "truncate":
                File.WriteAllBytes(this.journalPath, this.beforeJournal[..31]);
                break;
            case "append":
                File.WriteAllBytes(this.journalPath, [.. this.beforeJournal, 0x7B]);
                break;
            case "empty":
                File.WriteAllBytes(this.journalPath, []);
                break;
            case "missing":
                File.Delete(this.journalPath);
                break;
            case "directory-substitution":
                File.Delete(this.journalPath);
                Directory.CreateDirectory(this.journalPath);
                break;
            case "oversized-sparse":
                using (var stream = new FileStream(this.journalPath, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    stream.SetLength(500065);
                }

                break;
            case "journal-pending":
                this.pendingPath = Path.Combine(this.directory, "journal.pending");
                File.WriteAllBytes(this.pendingPath, [1, 2, 3]);
                break;
            case "original-pending":
                this.pendingPath = Path.Combine(this.directory, "original.pending");
                File.WriteAllBytes(this.pendingPath, [1, 2, 3]);
                break;
            default:
                throw new InvalidOperationException("Unrecognized fault witness.");
        }

        this.faultedJournal = File.Exists(this.journalPath) ? File.ReadAllBytes(this.journalPath) : null;
    }

    /// <summary>Checks that damaged journal evidence blocks loading and advancement.</summary>
    /// <param name="fault">The injected fault description for assertions.</param>
    public void AssertJournalFaultRejected(string fault)
    {
        Exception? loadFault = null;
        try
        {
            _ = this.store.LoadAnchored(this.initial, this.journalKey, this.catalog);
        }
        catch (InvalidDataException error)
        {
            loadFault = error;
        }
        catch (FileNotFoundException error)
        {
            loadFault = error;
        }

        Assert.True(
            loadFault is InvalidDataException or FileNotFoundException,
            $"Fault {fault}: damaged journal must reject loading.");

        Exception? advanceFault = null;
        try
        {
            _ = this.store.AdvanceWithVerifiedOriginal(
                this.proposed, this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
        }
        catch (InvalidDataException error)
        {
            advanceFault = error;
        }
        catch (FileNotFoundException error)
        {
            advanceFault = error;
        }

        Assert.True(
            advanceFault is InvalidDataException or FileNotFoundException,
            $"Fault {fault}: damaged journal must reject advancement.");
        Assert.Equal(this.faultedJournal, File.Exists(this.journalPath) ? File.ReadAllBytes(this.journalPath) : null);
        Assert.Equal(this.beforeSnapshot, File.ReadAllBytes(this.snapshotPath));
        Assert.Equal(this.beforeRequirement, File.ReadAllBytes(this.requirementPath));
    }

    /// <summary>Restores identical journal evidence and checks the next generation.</summary>
    public void RestoreJournalAndAssert()
    {
        if (Directory.Exists(this.journalPath))
        {
            Directory.Delete(this.journalPath);
        }

        if (this.pendingPath is not null)
        {
            File.Delete(this.pendingPath);
        }

        File.WriteAllBytes(this.journalPath, this.beforeJournal);
        Assert.Equal(StepPhase.Captured, this.store.LoadAnchored(this.initial, this.journalKey, this.catalog).Steps[0].Phase);
        byte[] recovered = this.store.LoadOriginalSnapshot(
            this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
        try
        {
            Assert.Equal(this.original, recovered);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recovered);
        }

        var next = this.store.AdvanceWithVerifiedOriginal(
            this.proposed, this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
        Assert.Equal(2UL, next.Generation);
        Assert.Equal(StepPhase.IntentRecorded, this.store.LoadAnchored(next, this.journalKey, this.catalog).Steps[0].Phase);
        Assert.Throws<InvalidDataException>(() => this.store.LoadAnchored(this.initial, this.journalKey, this.catalog));
        Assert.Equal(this.beforeSnapshot, File.ReadAllBytes(this.snapshotPath));
        Assert.Equal(this.beforeRequirement, File.ReadAllBytes(this.requirementPath));
    }

    /// <summary>Injects one original-snapshot or requirement-integrity fault.</summary>
    /// <param name="fault">A known original-artifact fault name.</param>
    public void InjectOriginalArtifactFault(string fault)
    {
        ArgumentNullException.ThrowIfNull(fault);
        this.damagedPath = fault.StartsWith("snapshot-", StringComparison.Ordinal) ? this.snapshotPath : this.requirementPath;
        this.originalArtifact = File.ReadAllBytes(this.damagedPath);
        switch (fault)
        {
            case "snapshot-bit-flip":
            case "requirement-bit-flip":
                var corrupted = (byte[])this.originalArtifact.Clone();
                corrupted[^1] ^= 1;
                File.WriteAllBytes(this.damagedPath, corrupted);
                break;
            case "snapshot-truncate":
            case "requirement-truncate":
                File.WriteAllBytes(this.damagedPath, this.originalArtifact[..31]);
                break;
            case "snapshot-append":
                File.WriteAllBytes(this.damagedPath, [.. this.originalArtifact, 0x6B]);
                break;
            case "snapshot-missing":
            case "requirement-missing":
                File.Delete(this.damagedPath);
                break;
            case "snapshot-directory":
            case "requirement-directory":
                File.Delete(this.damagedPath);
                Directory.CreateDirectory(this.damagedPath);
                break;
            default:
                throw new InvalidOperationException("Unrecognized isolated original-artifact fault.");
        }
    }

    /// <summary>Checks that altered original evidence is denied without journal mutation.</summary>
    /// <param name="fault">The injected fault description for assertions.</param>
    public void AssertOriginalArtifactFaultRejected(string fault)
    {
        Exception? loadError = null;
        try
        {
            byte[] recovered = this.store.LoadOriginalSnapshot(
                this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
            CryptographicOperations.ZeroMemory(recovered);
        }
        catch (InvalidDataException error)
        {
            loadError = error;
        }
        catch (FileNotFoundException error)
        {
            loadError = error;
        }

        Assert.True(
            loadError is InvalidDataException or FileNotFoundException,
            $"Fault {fault}: original loading must reject damaged evidence.");

        Exception? advanceError = null;
        try
        {
            _ = this.store.AdvanceWithVerifiedOriginal(
                this.proposed, this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
        }
        catch (InvalidDataException error)
        {
            advanceError = error;
        }
        catch (FileNotFoundException error)
        {
            advanceError = error;
        }

        Assert.True(
            advanceError is InvalidDataException or FileNotFoundException,
            $"Fault {fault}: journal advancement must reject damaged original evidence.");
        Assert.Equal(this.beforeJournal, File.ReadAllBytes(this.journalPath));
        if (string.Equals(this.damagedPath, this.snapshotPath, StringComparison.Ordinal))
        {
            Assert.Equal(this.beforeRequirement, File.ReadAllBytes(this.requirementPath));
        }
        else
        {
            Assert.Equal(this.beforeSnapshot, File.ReadAllBytes(this.snapshotPath));
        }
    }

    /// <summary>Restores the identical original artifact and verifies admitted journal state.</summary>
    public void RestoreOriginalArtifactAndAssert()
    {
        string path = this.damagedPath ?? throw new InvalidOperationException("No original-artifact fault was injected.");
        byte[] artifact = this.originalArtifact ?? throw new InvalidOperationException("No original artifact was captured.");
        if (Directory.Exists(path))
        {
            Directory.Delete(path);
        }

        File.WriteAllBytes(path, artifact);
        Assert.Equal(this.beforeSnapshot, File.ReadAllBytes(this.snapshotPath));
        Assert.Equal(this.beforeRequirement, File.ReadAllBytes(this.requirementPath));
        byte[] restored = this.store.LoadOriginalSnapshot(
            this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
        try
        {
            Assert.Equal(this.original, restored);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(restored);
        }

        var next = this.store.AdvanceWithVerifiedOriginal(
            this.proposed, this.initial, this.receipt, this.journalKey, this.policyKey, this.catalog);
        Assert.Equal(2UL, next.Generation);
        Assert.Equal(StepPhase.IntentRecorded, this.store.LoadAnchored(next, this.journalKey, this.catalog).Steps[0].Phase);
        Assert.Equal(this.beforeSnapshot, File.ReadAllBytes(this.snapshotPath));
        Assert.Equal(this.beforeRequirement, File.ReadAllBytes(this.requirementPath));
    }

    /// <summary>Deletes disposable journal evidence and zeroes synthetic keys.</summary>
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
}