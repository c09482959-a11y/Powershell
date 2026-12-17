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
            catch (InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var catalog = Catalog.LoadEmbedded(); var original = new byte[] { 80, 82, 101, 103, 1, 0, 0, 0 };
        var a = Convert.ToHexString(SHA256.HashData(original)); var b = new string('b', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured) }, catalog);
        var intent = j.RecordIntent("R001", a); var verified = intent.RecordVerification("R001", b);
        var key = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        var dir = Directory.CreateTempSubdirectory("HardeningAnchoredStoreFixture-").FullName;
        try
        {
            JournalAnchor initial, next;
            OriginalPolicySnapshotAnchor receipt;
            var path = Path.Combine(dir, "journal.bin");
            byte[] baseline;
            using (var store = new JournalFileStore(dir))
            {
                initial = store.InitializeAnchored(j, key);
                receipt = store.StoreOriginalSnapshot(original, initial, key, policyKey, catalog);
                baseline = File.ReadAllBytes(path);
                Check(initial.Generation == 1 && string.Equals(initial.EnvelopeSha256, Convert.ToHexString(SHA256.HashData(baseline)), StringComparison.Ordinal), "initial durable envelope anchor");
                Check(store.LoadAnchored(initial, key, catalog).Steps[0].Phase == StepPhase.Captured, "anchored initial load");
                var alternate = AuthenticatedJournal.Seal(intent, 1, key);
                File.WriteAllBytes(path, alternate);
                Reject(
                    () => store.AdvanceWithVerifiedOriginal(
                        intent,
                        initial,
                        receipt,
                        key,
                        policyKey,
                        catalog),
                    "same-generation substitution blocks advance");
                Check(File.ReadAllBytes(path).SequenceEqual(alternate), "rejected advance preserves evidence");
                File.WriteAllBytes(path, baseline);
                next = store.AdvanceWithVerifiedOriginal(
                    intent, initial, receipt, key, policyKey, catalog);
                Check(next.Generation == 2 && store.LoadAnchored(next, key, catalog).RequiresReconciliation, "durable anchored intent");
                Reject(() => store.LoadAnchored(initial, key, catalog), "old anchor cannot load new generation");
                Reject(
                    () => store.AdvanceWithVerifiedOriginal(
                        verified,
                        initial,
                        receipt,
                        key,
                        policyKey,
                        catalog),
                    "stale anchor cannot advance");
            }

            using (var store = new JournalFileStore(dir))
            {
                Check(store.LoadAnchored(next, key, catalog).RequiresReconciliation, "anchored intent survives reopening");
                var saved = File.ReadAllBytes(path);
                File.WriteAllBytes(path, baseline);
                Reject(() => store.LoadAnchored(next, key, catalog), "actual file rollback rejected");
                File.WriteAllBytes(path, saved);
                var third = store.AdvanceWithVerifiedOriginal(
                    verified, next, receipt, key, policyKey, catalog);
                var fourth = store.AdvanceWithVerifiedOriginal(
                    verified.Commit(), third, receipt, key, policyKey, catalog);
                Check(fourth.Generation == 4 && store.LoadAnchored(fourth, key, catalog).Committed, "anchored verified commit");
                Reject(
                    () => store.AdvanceWithVerifiedOriginal(
                        verified,
                        fourth,
                        receipt,
                        key,
                        policyKey,
                        catalog),
                    "anchored committed state immutable");
                File.WriteAllBytes(Path.Combine(dir, "journal.pending"), new byte[] { 0 });
                Reject(() => store.LoadAnchored(fourth, key, catalog), "anchored interrupted replacement rejected");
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