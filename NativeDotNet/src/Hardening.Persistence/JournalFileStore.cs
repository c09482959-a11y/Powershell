// <copyright file="JournalFileStore.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Security.Cryptography;
using Hardening.Domain;

// Engineering storage primitive. The directory, key and generation must be independently
// trusted before production use. This class does not confer privilege or policy-write authority.

/// <summary>Provides an engineering journal storage primitive; directory, key and generation trust must be established independently.</summary>
public sealed class JournalFileStore : IDisposable
{
    private readonly string directory;
    private readonly FileStream writer;
    private bool disposed;
    private readonly System.Threading.Lock gate = new();

    /// <summary>Initializes a new instance of the <see cref="JournalFileStore"/> class for the supplied directory.</summary>
    /// <param name="existingDirectory">The existing storage directory.</param>
    public JournalFileStore(string existingDirectory)
    {
        this.directory = Path.GetFullPath(existingDirectory);
        CheckPath(this.directory, directoryExpected: true);
        var path = Path.Combine(this.directory, "writer.lock");
        if (File.Exists(path))
        {
            CheckPath(path, directoryExpected: false);
        }

        this.writer = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }

    private static void CheckPath(string path, bool directoryExpected)
    {
        var attributes = File.GetAttributes(path);
        if (attributes.HasFlag(FileAttributes.ReparsePoint) || attributes.HasFlag(FileAttributes.Directory) != directoryExpected)
        {
            throw new InvalidDataException("Unexpected storage object.");
        }

        for (var parent = Directory.GetParent(path); parent is not null; parent = parent.Parent)
        {
            if (parent.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new InvalidDataException("Reparse ancestor.");
            }
        }
    }

    private string Target => Path.Combine(this.directory, "journal.bin");
    private string Pending => Path.Combine(this.directory, "journal.pending");
    private string OriginalTarget => Path.Combine(this.directory, "original.snapshot");
    private string OriginalPending => Path.Combine(this.directory, "original.pending");
    private string OriginalRequirement => Path.Combine(this.directory, "original.required");

    private void Ready()
    {
        ObjectDisposedException.ThrowIf(this.disposed, this);
        CheckPath(this.directory, directoryExpected: true);

        // Do not silently delete a leftover interrupted replacement.
        if (File.Exists(this.Pending) || Directory.Exists(this.Pending) ||
            File.Exists(this.OriginalPending) || Directory.Exists(this.OriginalPending))
        {
            throw new InvalidDataException("Interrupted replacement needs review.");
        }
    }

    private byte[] ReadEnvelope()
    {
        this.Ready();
        CheckPath(this.Target, directoryExpected: false);
        using var stream = new FileStream(this.Target, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 64 or > 500064)
        {
            throw new InvalidDataException("Invalid journal file length.");
        }

        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
        {
            throw new InvalidDataException("Journal length changed.");
        }

        return bytes;
    }

    /// <summary>Loads the journal against the supplied operation and generation expectations.</summary>
    /// <param name="operation">The expected operation identifier.</param>
    /// <param name="generation">The expected generation.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The loaded journal representation.</returns>
    public RecoveryJournal Load(Guid operation, ulong generation, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        lock (this.gate)
        {
            return AuthenticatedJournal.Open(this.ReadEnvelope(), operation, generation, key, catalog);
        }
    }

    /// <summary>Loads the journal against a supplied anchor.</summary>
    /// <param name="expected">The independently supplied expected anchor.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The loaded journal representation.</returns>
    public RecoveryJournal LoadAnchored(JournalAnchor expected, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        lock (this.gate)
        {
            return JournalAnchorValidation.Open(this.ReadEnvelope(), expected, key, catalog);
        }
    }

    private static JournalAnchor Anchor(RecoveryJournal journal, ulong generation, byte[] bytes)
        => new(journal.OperationId, generation, Convert.ToHexString(SHA256.HashData(bytes)));

    /// <summary>Initializes the journal storage representation.</summary>
    /// <param name="journal">The initial journal.</param>
    /// <param name="key">The supplied authentication key.</param>
    public void Initialize(RecoveryJournal journal, ReadOnlySpan<byte> key) => _ = this.InitializeAnchored(journal, key);

    // The returned anchor is evidence only until independently and durably admitted.

    /// <summary>Initializes the journal storage representation and returns anchor evidence.</summary>
    /// <param name="journal">The initial journal.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <returns>The resulting anchor evidence; independent admission remains required.</returns>
    public JournalAnchor InitializeAnchored(RecoveryJournal journal, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(journal);
        lock (this.gate)
        {
            this.Ready();
            if (journal.Committed || journal.Steps.Any(s => s.Phase != StepPhase.Captured))
            {
                throw new InvalidDataException("Initial state must be captured.");
            }

            if (File.Exists(this.Target) || Directory.Exists(this.Target))
            {
                throw new InvalidOperationException("Existing journal must not be overwritten.");
            }

            var bytes = AuthenticatedJournal.Seal(journal, 1, key);
            this.Persist(bytes, replace: false);
            return Anchor(journal, 1, bytes);
        }
    }

    /// <summary>Rejects legacy journal-only transitions; no original-state-free write is permitted.</summary>
    /// <param name="proposed">The proposed journal representation.</param>
    /// <param name="currentGeneration">The supplied current generation.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    public void Advance(RecoveryJournal proposed, ulong currentGeneration, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(proposed);
        lock (this.gate)
        {
            this.Ready();
            throw new InvalidOperationException(
                "Unbacked journal advancement is prohibited; verify the immutable original.");
        }
    }

    /// <summary>Rejects legacy journal-only transitions even if original files are absent.</summary>
    /// <param name="proposed">The proposed journal representation.</param>
    /// <param name="expected">The independently supplied expected anchor.</param>
    /// <param name="key">The supplied authentication key.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The resulting anchor evidence.</returns>
    public JournalAnchor AdvanceAnchored(RecoveryJournal proposed, JournalAnchor expected, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(proposed);
        ArgumentNullException.ThrowIfNull(expected);
        lock (this.gate)
        {
            this.Ready();
            throw new InvalidOperationException(
                "Unbacked journal advancement is prohibited; verify the immutable original.");
        }
    }

    private JournalAnchor AdvanceCore(RecoveryJournal old, RecoveryJournal proposed, ulong currentGeneration, ReadOnlySpan<byte> key, IReadOnlyList<CatalogEntry> catalog)
    {
        if (old.Committed || !string.Equals(old.CatalogHash, proposed.CatalogHash, StringComparison.Ordinal) || old.Steps.Count != proposed.Steps.Count)
        {
            throw new InvalidDataException("Invalid transition identity.");
        }

        int changes = 0;
        for (int i = 0; i < old.Steps.Count; i++)
        {
            var a = old.Steps[i];
            var b = proposed.Steps[i];
            if (!string.Equals(a.Id, b.Id, StringComparison.Ordinal) || !string.Equals(a.BeforeDigest, b.BeforeDigest, StringComparison.Ordinal) || !string.Equals(a.DesiredDigest, b.DesiredDigest, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Captured data changed.");
            }

            if (a.Phase == b.Phase)
            {
                continue;
            }

            if ((a.Phase, b.Phase) is not ((StepPhase.Captured, StepPhase.IntentRecorded) or (StepPhase.IntentRecorded, StepPhase.Verified)))
            {
                throw new InvalidDataException("Invalid phase transition.");
            }

            changes++;
        }

        if (proposed.Committed ? changes != 0 || old.Steps.Any(s => s.Phase != StepPhase.Verified) : changes != 1)
        {
            throw new InvalidDataException("Exactly one durable transition required.");
        }

        var bytes = AuthenticatedJournal.Seal(proposed, checked(currentGeneration + 1), key);

        // Reconstruct the proposed state to validate ordering and phase coherence.
        _ = AuthenticatedJournal.Open(bytes, proposed.OperationId, currentGeneration + 1, key, catalog);
        this.Persist(bytes, replace: true);
        return Anchor(proposed, currentGeneration + 1, bytes);
    }

    private void Persist(byte[] bytes, bool replace)
    {
        using (var stream = new FileStream(this.Pending, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
        }

        if (replace)
        {
            CheckPath(this.Target, directoryExpected: false);
            File.Replace(this.Pending, this.Target, destinationBackupFileName: null);
        }
        else
        {
            File.Move(this.Pending, this.Target);
        }
    }

    /// <summary>
    /// Records the exact first original policy as a single immutable authenticated
    /// engineering snapshot, never a trusted or production-admitted backup.
    /// </summary>
    /// <param name="original">Caller-provided original Registry.pol bytes.</param>
    /// <param name="expectedJournal">Independently supplied initial journal anchor.</param>
    /// <param name="journalKey">Externally held journal authentication key.</param>
    /// <param name="policyKey">Externally held 256-bit policy snapshot key.</param>
    /// <param name="catalog">The admitted embedded catalog.</param>
    /// <returns>Snapshot digest evidence requiring separate protected admission.</returns>
    public OriginalPolicySnapshotAnchor StoreOriginalSnapshot(
        byte[] original,
        JournalAnchor expectedJournal,
        ReadOnlySpan<byte> journalKey,
        ReadOnlySpan<byte> policyKey,
        IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(original);
        ArgumentNullException.ThrowIfNull(expectedJournal);
        lock (this.gate)
        {
            this.Ready();
            if (expectedJournal.Generation != 1 ||
                File.Exists(this.OriginalTarget) || Directory.Exists(this.OriginalTarget) ||
                File.Exists(this.OriginalRequirement) || Directory.Exists(this.OriginalRequirement))
            {
                throw new InvalidOperationException("Original policy must be captured exactly once.");
            }

            var journal = JournalAnchorValidation.Open(this.ReadEnvelope(), expectedJournal, journalKey, catalog);
            if (journal.Committed || journal.Steps.Any(step => step.Phase != StepPhase.Captured))
            {
                throw new InvalidDataException("Original capture requires an unchanged initial journal.");
            }

            VerifyOriginalDigest(original, journal);
            var ciphertext = AuthenticatedPolicySnapshot.Seal(original, journal.OperationId, 1, policyKey);
            try
            {
                var digest = SHA256.HashData(ciphertext);

                // Persist an independent write-once engineering requirement before creating the
                // snapshot. A crash after the requirement but before capture fails closed.
                OriginalRequirementMarker.Store(this.OriginalRequirement, journal.OperationId, digest, journalKey);
                this.PersistOriginal(ciphertext);
                return new OriginalPolicySnapshotAnchor(
                    journal.OperationId, 1, Convert.ToHexString(digest));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ciphertext);
            }
        }
    }

    /// <summary>Opens an immutable original snapshot against independently supplied anchor evidence.</summary>
    /// <param name="expectedJournal">Independently supplied current authenticated journal anchor.</param>
    /// <param name="expectedOriginal">Independently supplied immutable snapshot receipt.</param>
    /// <param name="journalKey">Externally held journal authentication key.</param>
    /// <param name="policyKey">Externally held policy snapshot key.</param>
    /// <param name="catalog">The admitted embedded catalog.</param>
    /// <returns>Exact recovered original bytes; not permission to change host policy.</returns>
    public byte[] LoadOriginalSnapshot(
        JournalAnchor expectedJournal,
        OriginalPolicySnapshotAnchor expectedOriginal,
        ReadOnlySpan<byte> journalKey,
        ReadOnlySpan<byte> policyKey,
        IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(expectedJournal);
        ArgumentNullException.ThrowIfNull(expectedOriginal);
        lock (this.gate)
        {
            if (expectedOriginal.OperationId != expectedJournal.OperationId ||
                expectedOriginal.Generation != 1 ||
                expectedJournal.Generation < expectedOriginal.Generation)
            {
                throw new InvalidDataException("Original snapshot identity is not the current operation.");
            }

            var journal = JournalAnchorValidation.Open(this.ReadEnvelope(), expectedJournal, journalKey, catalog);
            CheckPath(this.OriginalRequirement, directoryExpected: false);
            OriginalRequirementMarker.Verify(this.OriginalRequirement, expectedOriginal, journalKey);
            var bytes = this.ReadOriginalEnvelope();
            try
            {
                VerifyOriginalEnvelope(bytes, expectedOriginal);
                var original = AuthenticatedPolicySnapshot.Open(
                    bytes, expectedOriginal.OperationId, expectedOriginal.Generation, policyKey);
                try
                {
                    VerifyOriginalDigest(original, journal);
                    return original;
                }
                catch
                {
                    CryptographicOperations.ZeroMemory(original);
                    throw;
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }
    }

    /// <summary>
    /// Records one engineering journal phase change only after loading and validating the
    /// immutable original from the same locked storage directory. This does not authorize
    /// any Windows policy change or establish independent anchor/key custody.
    /// </summary>
    /// <param name="proposed">The next in-memory journal phase.</param>
    /// <param name="expectedJournal">Separately supplied current authenticated journal anchor.</param>
    /// <param name="expectedOriginal">Separately supplied immutable original snapshot receipt.</param>
    /// <param name="journalKey">Externally held journal authentication key.</param>
    /// <param name="policyKey">Externally held original decryption key.</param>
    /// <param name="catalog">The admitted embedded catalog.</param>
    /// <returns>A new journal anchor requiring separate durable admission.</returns>
    public JournalAnchor AdvanceWithVerifiedOriginal(
        RecoveryJournal proposed,
        JournalAnchor expectedJournal,
        OriginalPolicySnapshotAnchor expectedOriginal,
        ReadOnlySpan<byte> journalKey,
        ReadOnlySpan<byte> policyKey,
        IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(proposed);
        ArgumentNullException.ThrowIfNull(expectedJournal);
        ArgumentNullException.ThrowIfNull(expectedOriginal);
        lock (this.gate)
        {
            if (proposed.OperationId != expectedJournal.OperationId)
            {
                throw new InvalidDataException("Proposed phase is for a different journal operation.");
            }

            var original = this.LoadOriginalSnapshot(
                expectedJournal, expectedOriginal, journalKey, policyKey, catalog);
            try
            {
                var existing = this.LoadAnchored(expectedJournal, journalKey, catalog);
                return this.AdvanceCore(
                    existing, proposed, expectedJournal.Generation, journalKey, catalog);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(original);
            }
        }
    }

    private static void VerifyOriginalDigest(byte[] original, RecoveryJournal journal)
    {
        var expected = Convert.FromHexString(journal.Steps[0].BeforeDigest);
        var actual = SHA256.HashData(original);
        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
        {
            throw new InvalidDataException("Original bytes do not match the captured journal baseline.");
        }
    }

    private static void VerifyOriginalEnvelope(byte[] bytes, OriginalPolicySnapshotAnchor expected)
    {
        if (expected.EnvelopeSha256 is null ||
            expected.EnvelopeSha256.Length != 64 ||
            !expected.EnvelopeSha256.All(char.IsAsciiHexDigit))
        {
            throw new InvalidDataException("Invalid independently expected snapshot digest.");
        }

        var digest = Convert.FromHexString(expected.EnvelopeSha256);
        if (!CryptographicOperations.FixedTimeEquals(digest, SHA256.HashData(bytes)))
        {
            throw new InvalidDataException("Stored original envelope differs from expected receipt.");
        }
    }

    private byte[] ReadOriginalEnvelope()
    {
        this.Ready();
        CheckPath(this.OriginalTarget, directoryExpected: false);
        using var stream = new FileStream(this.OriginalTarget, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 100 or > (16 * 1024 * 1024) + 92)
        {
            throw new InvalidDataException("Invalid encrypted original length.");
        }

        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
        {
            throw new InvalidDataException("Stored original length changed.");
        }

        return bytes;
    }

    private void PersistOriginal(byte[] ciphertext)
    {
        using (var stream = new FileStream(
            this.OriginalPending, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            stream.Write(ciphertext);
            stream.Flush(flushToDisk: true);
        }

        // Atomic same-directory rename, with no overwrite, after flushing content.
        // Host crash, metadata durability and protected ACL semantics still require VM qualification.
        File.Move(this.OriginalPending, this.OriginalTarget);
    }

    /// <summary>Releases the held storage resources.</summary>
    public void Dispose()
    {
        lock (this.gate)
        {
            if (this.disposed)
            {
                return;
            }

            this.disposed = true;
            this.writer.Dispose();
        }
    }
}