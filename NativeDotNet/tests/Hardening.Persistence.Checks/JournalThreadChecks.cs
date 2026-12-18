// <copyright file="JournalThreadChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Security.Cryptography;

/// <summary>Contains checks for serialization of concurrent advancement in an isolated journal fixture.</summary>
internal static class JournalThreadChecks
{
    /// <summary>Executes the checks for serialization of concurrent advancement in an isolated journal fixture.</summary>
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

        ExerciseConcurrentAdvancement(Check);

        return count;
    }

    private static void ExerciseConcurrentAdvancement(Action<bool, string> check)
    {
        var catalog = Catalog.LoadEmbedded();
        var original = new byte[] { 80, 82, 101, 103, 1, 0, 0, 0 };
        var a = Convert.ToHexString(SHA256.HashData(original));
        var b = new string('b', 64);
        var journal = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, [new CapturedStep("R001", a, b, StepPhase.Captured)], catalog);
        var intent = journal.RecordIntent("R001", a);
        var key = RandomNumberGenerator.GetBytes(32);
        var policyKey = RandomNumberGenerator.GetBytes(32);
        var dir = Directory.CreateTempSubdirectory("HardeningThreadFixture-").FullName;
        try
        {
            using var store = new JournalFileStore(dir);
            var initial = store.InitializeAnchored(journal, key);
            var receipt = store.StoreOriginalSnapshot(original, initial, key, policyKey, catalog);
            using var barrier = new Barrier(2);
            JournalAnchor? Attempt(object? state)
            {
                // Both disposable objects are passed as task state, not captured by the worker.
                if (state is not ValueTuple<Barrier, JournalFileStore> fixture)
                {
                    throw new InvalidOperationException("Invalid concurrent fixture task state.");
                }

                var (rendezvous, journalStore) = fixture;
                if (!rendezvous.SignalAndWait(TimeSpan.FromSeconds(10)))
                {
                    throw new InvalidOperationException("Fixture barrier timeout.");
                }

                try
                {
                    return journalStore.AdvanceWithVerifiedOriginal(intent, initial, receipt, key, policyKey, catalog);
                }
                catch (InvalidDataException)
                {
                    return null;
                }
            }

            var taskState = (barrier, store);
            var first = Task.Factory.StartNew(Attempt, taskState, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);
            var second = Task.Factory.StartNew(Attempt, taskState, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Default);
            Task.WaitAll(first, second);
            var results = new[] { first.Result, second.Result };
            check(results.Where(r => r is not null).Take(2).Count() == 1, "same-instance concurrent advancement serialized");
            var anchor = results.OfType<JournalAnchor>().Single();
            check(anchor.Generation == 2 && store.LoadAnchored(anchor, key, catalog).RequiresReconciliation, "single winning durable generation");
            check(!File.Exists(Path.Combine(dir, "journal.pending")), "no orphaned concurrent staging file");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(policyKey);
            Directory.Delete(dir, recursive: true);
        }
    }
}