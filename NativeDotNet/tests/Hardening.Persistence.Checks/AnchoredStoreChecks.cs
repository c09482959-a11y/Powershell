// <copyright file="AnchoredStoreChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for anchored journal storage, generation advancement and reopening.</summary>
internal static class AnchoredStoreChecks
{
    /// <summary>Executes the checks for anchored journal storage, generation advancement and reopening.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var catalog = Catalog.LoadEmbedded();
        byte[] original = [80, 82, 101, 103, 1, 0, 0, 0];
        var capturedHash = Convert.ToHexString(SHA256.HashData(original));
        var verifiedHash = new string('b', 64);
        var captured = RecoveryJournal.Capture(
            Guid.NewGuid(),
            Catalog.ExpectedHash,
            [new CapturedStep("R001", capturedHash, verifiedHash, StepPhase.Captured)],
            catalog);
        var intent = captured.RecordIntent("R001", capturedHash);
        var verified = intent.RecordVerification("R001", verifiedHash);
        var journalKey = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        var directory = Directory.CreateTempSubdirectory("HardeningAnchoredStoreFixture-").FullName;
        try
        {
            var (pending, receipt, baseline, initialChecks) = VerifyInitialAnchors(
                directory, captured, intent, verified, original, journalKey, policyKey, catalog);
            return initialChecks + VerifyReopenedAnchors(
                directory, verified, pending, receipt, baseline, journalKey, policyKey, catalog);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(journalKey);
            CryptographicOperations.ZeroMemory(policyKey);
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>Verifies first sealed generation and rejection of same-generation substitution.</summary>
    private static (JournalAnchor Pending, OriginalPolicySnapshotAnchor Receipt, byte[] Baseline, int Count)
        VerifyInitialAnchors(
            string directory,
            RecoveryJournal captured,
            RecoveryJournal intent,
            RecoveryJournal verified,
            byte[] original,
            byte[] journalKey,
            byte[] policyKey,
            IReadOnlyList<CatalogEntry> catalog)
    {
        using var store = new JournalFileStore(directory);
        var path = Path.Combine(directory, "journal.bin");
        var initial = store.InitializeAnchored(captured, journalKey);
        var receipt = store.StoreOriginalSnapshot(original, initial, journalKey, policyKey, catalog);
        var baseline = File.ReadAllBytes(path);
        int count = Check(
            initial.Generation == 1 &&
            string.Equals(initial.EnvelopeSha256, Convert.ToHexString(SHA256.HashData(baseline)), StringComparison.Ordinal),
            "initial durable envelope anchor");
        count += Check(
            store.LoadAnchored(initial, journalKey, catalog).Steps[0].Phase == StepPhase.Captured,
            "anchored initial load");
        var alternate = AuthenticatedJournal.Seal(intent, 1, journalKey);
        File.WriteAllBytes(path, alternate);
        count += Reject(
            store,
            currentStore => currentStore.AdvanceWithVerifiedOriginal(intent, initial, receipt, journalKey, policyKey, catalog),
            "same-generation substitution blocks advance");
        count += Check(File.ReadAllBytes(path).SequenceEqual(alternate), "rejected advance preserves evidence");
        File.WriteAllBytes(path, baseline);
        var pending = store.AdvanceWithVerifiedOriginal(intent, initial, receipt, journalKey, policyKey, catalog);
        count += Check(
            pending.Generation == 2 && store.LoadAnchored(pending, journalKey, catalog).RequiresReconciliation,
            "durable anchored intent");
        count += Reject(store, currentStore => currentStore.LoadAnchored(initial, journalKey, catalog), "old anchor cannot load new generation");
        count += Reject(
            store,
            currentStore => currentStore.AdvanceWithVerifiedOriginal(verified, initial, receipt, journalKey, policyKey, catalog),
            "stale anchor cannot advance");
        return (pending, receipt, baseline, count);
    }

    /// <summary>Verifies reopened record freshness, committed generations and interruption resistance.</summary>
    private static int VerifyReopenedAnchors(
        string directory,
        RecoveryJournal verified,
        JournalAnchor pending,
        OriginalPolicySnapshotAnchor receipt,
        byte[] baseline,
        byte[] journalKey,
        byte[] policyKey,
        IReadOnlyList<CatalogEntry> catalog)
    {
        using var store = new JournalFileStore(directory);
        var path = Path.Combine(directory, "journal.bin");
        int count = Check(
            store.LoadAnchored(pending, journalKey, catalog).RequiresReconciliation,
            "anchored intent survives reopening");
        var saved = File.ReadAllBytes(path);
        File.WriteAllBytes(path, baseline);
        count += Reject(store, currentStore => currentStore.LoadAnchored(pending, journalKey, catalog), "actual file rollback rejected");
        File.WriteAllBytes(path, saved);
        var third = store.AdvanceWithVerifiedOriginal(verified, pending, receipt, journalKey, policyKey, catalog);
        var fourth = store.AdvanceWithVerifiedOriginal(verified.Commit(), third, receipt, journalKey, policyKey, catalog);
        count += Check(
            fourth.Generation == 4 && store.LoadAnchored(fourth, journalKey, catalog).Committed,
            "anchored verified commit");
        count += Reject(
            store,
            currentStore => currentStore.AdvanceWithVerifiedOriginal(verified, fourth, receipt, journalKey, policyKey, catalog),
            "anchored committed state immutable");
        File.WriteAllBytes(Path.Combine(directory, "journal.pending"), [0]);
        count += Reject(
            store,
            currentStore => currentStore.LoadAnchored(fourth, journalKey, catalog),
            "anchored interrupted replacement rejected");
        return count;
    }

    /// <summary>Records a passing fixture invariant without changing an actual system policy.</summary>
    private static int Check(bool satisfied, string label)
    {
        if (!satisfied)
        {
            throw new InvalidOperationException(label);
        }

        Console.WriteLine("PASS " + label);
        return 1;
    }

    /// <summary>Checks that invalid anchored records are rejected with their documented exception.</summary>
    /// <summary>Executes a store-specific rejection test synchronously before the supplied store is disposed.</summary>
    /// <param name="store">The live fixture store.</param>
    /// <param name="action">The store operation that must be rejected.</param>
    /// <param name="label">The test expectation.</param>
    /// <returns>One passing comparison if the operation is rejected.</returns>
    private static int Reject(JournalFileStore store, Action<JournalFileStore> action, string label)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(action);
        return Reject(() => action(store), label);
    }

    private static int Reject(Action action, string label)
    {
        try
        {
            action();
        }
        catch (InvalidDataException)
        {
            return Check(satisfied: true, label);
        }

        throw new InvalidOperationException("Accepted " + label);
    }
}
