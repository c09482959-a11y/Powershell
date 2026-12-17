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
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        void Reject(Action action, string label)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or InvalidDataException or UnauthorizedAccessException)
            {
                Check(ok: true, label);
                return;
            }

            throw new NotSupportedException("Accepted " + label);
        }

        var catalog = Catalog.LoadEmbedded(); var original = new byte[] { 80, 82, 101, 103, 1, 0, 0, 0 };
        var a = Convert.ToHexString(SHA256.HashData(original)); var b = new string('b', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured) }, catalog);
        var intent = j.RecordIntent("R001", a); var verified = intent.RecordVerification("R001", b);
        var key = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        var dir = Directory.CreateTempSubdirectory("HardeningJournalStoreFixture-").FullName;
        try
        {
            OriginalPolicySnapshotAnchor receipt;
            JournalAnchor current;
            using (var store = new JournalFileStore(dir))
            {
                current = store.InitializeAnchored(j, key);
                receipt = store.StoreOriginalSnapshot(original, current, key, policyKey, catalog);
                Check(store.Load(j.OperationId, 1, key, catalog).Steps[0].Phase == StepPhase.Captured, "store initial capture");
                Reject(() => store.Initialize(j, key), "store duplicate initialization");
                Reject(() => { using var second = new JournalFileStore(dir); }, "store exclusive writer");
                Reject(
                    () => store.AdvanceWithVerifiedOriginal(
                        verified,
                        current,
                        receipt,
                        key,
                        policyKey,
                        catalog),
                    "store skipped intent");
                current = store.AdvanceWithVerifiedOriginal(intent, current, receipt, key, policyKey, catalog);
                Check(store.Load(j.OperationId, 2, key, catalog).RequiresReconciliation, "store durable intent");
                Reject(() => store.Load(j.OperationId, 1, key, catalog), "store stale generation");
                Reject(
                    () => store.AdvanceWithVerifiedOriginal(
                        j,
                        current,
                        receipt,
                        key,
                        policyKey,
                        catalog),
                    "store backward phase");
            }

            using (var store = new JournalFileStore(dir))
            {
                Check(store.Load(j.OperationId, 2, key, catalog).RequiresReconciliation, "store reopen pending intent");
                current = store.AdvanceWithVerifiedOriginal(
                    verified, current, receipt, key, policyKey, catalog);
                current = store.AdvanceWithVerifiedOriginal(
                    verified.Commit(), current, receipt, key, policyKey, catalog);
                Check(store.Load(j.OperationId, 4, key, catalog).Committed, "store durable commit");
                Reject(
                    () => store.AdvanceWithVerifiedOriginal(
                        verified,
                        current,
                        receipt,
                        key,
                        policyKey,
                        catalog),
                    "store committed immutable");
                File.WriteAllBytes(Path.Combine(dir, "journal.pending"), new byte[] { 1 });
                Reject(() => store.Load(j.OperationId, 4, key, catalog), "store interrupted replacement blocks");
                Check(File.Exists(Path.Combine(dir, "journal.pending")), "store preserves interrupted evidence");
                File.Delete(Path.Combine(dir, "journal.pending"));
                var path = Path.Combine(dir, "journal.bin"); var bytes = File.ReadAllBytes(path); bytes[^1] ^= 1; File.WriteAllBytes(path, bytes);
                Reject(() => store.Load(j.OperationId, 4, key, catalog), "store tamper rejected");
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(policyKey);
            Directory.Delete(dir, recursive: true);
        }

        return count;
    }
}