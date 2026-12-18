// <copyright file="JournalStoreChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for journal capture, advancement, reopening and interrupted evidence.</summary>
internal static class JournalStoreChecks
{
    /// <summary>Executes the checks for journal capture, advancement, reopening and interrupted evidence.</summary>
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
        var directory = Directory.CreateTempSubdirectory("HardeningJournalStoreFixture-").FullName;
        try
        {
            var (anchor, receipt, firstChecks) = VerifyCapture(
                directory, captured, intent, verified, original, journalKey, policyKey, catalog);
            return firstChecks + VerifyReopen(
                directory, captured, verified, anchor, receipt, journalKey, policyKey, catalog);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(journalKey);
            CryptographicOperations.ZeroMemory(policyKey);
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>Proves first capture, writer exclusion and durable intent before reopening the store.</summary>
    private static (JournalAnchor Anchor, OriginalPolicySnapshotAnchor Receipt, int Count) VerifyCapture(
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
        var anchor = store.InitializeAnchored(captured, journalKey);
        var receipt = store.StoreOriginalSnapshot(original, anchor, journalKey, policyKey, catalog);
        int count = Check(
            store.Load(captured.OperationId, 1, journalKey, catalog).Steps[0].Phase == StepPhase.Captured,
            "store initial capture");
        count += Reject(store, currentStore => currentStore.Initialize(captured, journalKey), "store duplicate initialization");
        count += Reject(() => { using var second = new JournalFileStore(directory); }, "store exclusive writer");
        var capturedAnchor = anchor;
        count += Reject(
            store,
            currentStore => currentStore.AdvanceWithVerifiedOriginal(verified, capturedAnchor, receipt, journalKey, policyKey, catalog),
            "store skipped intent");
        anchor = store.AdvanceWithVerifiedOriginal(intent, anchor, receipt, journalKey, policyKey, catalog);
        count += Check(store.Load(captured.OperationId, 2, journalKey, catalog).RequiresReconciliation, "store durable intent");
        count += Reject(store, currentStore => currentStore.Load(captured.OperationId, 1, journalKey, catalog), "store stale generation");
        var intentAnchor = anchor;
        count += Reject(
            store,
            currentStore => currentStore.AdvanceWithVerifiedOriginal(captured, intentAnchor, receipt, journalKey, policyKey, catalog),
            "store backward phase");
        return (anchor, receipt, count);
    }

    /// <summary>Proves reopen, commit immutability and rejection of interrupted or corrupted evidence.</summary>
    private static int VerifyReopen(
        string directory,
        RecoveryJournal captured,
        RecoveryJournal verified,
        JournalAnchor anchor,
        OriginalPolicySnapshotAnchor receipt,
        byte[] journalKey,
        byte[] policyKey,
        IReadOnlyList<CatalogEntry> catalog)
    {
        using var store = new JournalFileStore(directory);
        int count = Check(
            store.Load(captured.OperationId, 2, journalKey, catalog).RequiresReconciliation,
            "store reopen pending intent");
        anchor = store.AdvanceWithVerifiedOriginal(verified, anchor, receipt, journalKey, policyKey, catalog);
        anchor = store.AdvanceWithVerifiedOriginal(verified.Commit(), anchor, receipt, journalKey, policyKey, catalog);
        count += Check(store.Load(captured.OperationId, 4, journalKey, catalog).Committed, "store durable commit");
        count += Reject(
            store,
            currentStore => currentStore.AdvanceWithVerifiedOriginal(verified, anchor, receipt, journalKey, policyKey, catalog),
            "store committed immutable");
        File.WriteAllBytes(Path.Combine(directory, "journal.pending"), [1]);
        count += Reject(store, currentStore => currentStore.Load(captured.OperationId, 4, journalKey, catalog), "store interrupted replacement blocks");
        count += Check(File.Exists(Path.Combine(directory, "journal.pending")), "store preserves interrupted evidence");
        File.Delete(Path.Combine(directory, "journal.pending"));
        var journalPath = Path.Combine(directory, "journal.bin");
        var bytes = File.ReadAllBytes(journalPath);
        bytes[^1] ^= 1;
        File.WriteAllBytes(journalPath, bytes);
        count += Reject(store, currentStore => currentStore.Load(captured.OperationId, 4, journalKey, catalog), "store tamper rejected");
        return count;
    }

    /// <summary>Records the successful isolated fixture invariant.</summary>
    private static int Check(bool satisfied, string label)
    {
        if (!satisfied)
        {
            throw new InvalidOperationException(label);
        }

        Console.WriteLine("PASS " + label);
        return 1;
    }

    /// <summary>Confirms the expected rejection categories without accepting unrelated failures.</summary>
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
        catch (Exception ex) when (ex is IOException or InvalidOperationException or InvalidDataException or UnauthorizedAccessException)
        {
            return Check(satisfied: true, label);
        }

        throw new NotSupportedException("Accepted " + label);
    }
}
