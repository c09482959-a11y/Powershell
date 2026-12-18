// <copyright file="JournalCodecChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Text;
using System.Text.Json;

/// <summary>Contains checks for journal serialization and isolated persistence round trips.</summary>
internal static class JournalCodecChecks
{
    /// <summary>Executes the checks for journal serialization and isolated persistence round trips.</summary>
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

        var catalog = Catalog.LoadEmbedded();
        var a = new string('a', 64);
        var b = new string('b', 64);
        var journal = RecoveryJournal.Capture(
            Guid.NewGuid(),
            Catalog.ExpectedHash,
            [new CapturedStep("R001", a, b, StepPhase.Captured), new CapturedStep("S001", a, b, StepPhase.Captured)],
            catalog);
        RecoveryJournal Round(RecoveryJournal value) => JournalCodec.Decode(JournalCodec.Encode(value), catalog);
        void Reject(byte[] bytes, string label)
        {
            try
            {
                JournalCodec.Decode(bytes, catalog);
            }
            catch (Exception ex) when (ex is InvalidDataException or JsonException or InvalidOperationException)
            {
                Check(ok: true, label);
                return;
            }

            throw new NotSupportedException("Accepted " + label);
        }

        Check(Round(journal).Steps.All(s => s.Phase == StepPhase.Captured), "captured roundtrip");
        var intent = journal.RecordIntent("R001", a);
        Check(Round(intent).RequiresReconciliation && Round(intent).Steps[0].Phase == StepPhase.IntentRecorded, "interrupted intent roundtrip");
        var verified = intent.RecordVerification("R001", b);
        Check(Round(verified).RequiresReconciliation, "partial verification roundtrip");
        var done = verified.RecordIntent("S001", a).RecordVerification("S001", b).Commit();
        Check(Round(done).Committed && Round(done).OperationId == journal.OperationId, "commit roundtrip");

        var text = Encoding.UTF8.GetString(JournalCodec.Encode(journal));
        byte[] Change(string from, string to) => Encoding.UTF8.GetBytes(text.Replace(from, to, StringComparison.Ordinal));
        Reject(Change("\"Schema\":1", "\"Schema\":2"), "journal schema");
        Reject(JsonSerializer.SerializeToUtf8Bytes(new { Schema = 1, journal.OperationId, journal.CatalogHash, Steps = (object?)null, Committed = false }), "null journal step array");
        Reject(Change("\"Steps\":[", "\"Steps\":[null,"), "null journal element");
        Reject(Change("\"Schema\":1", "\"Schema\":1,\"Schema\":1"), "duplicate journal key");
        Reject(Change("\"Phase\":0", "\"Phase\":99"), "invalid journal phase");
        Reject(Change("\"Committed\":false", "\"Committed\":true"), "false commit rejected");
        Reject(Change("\"Schema\":1", "\"Schema\":1,\"Unexpected\":0"), "unknown journal property");
        Reject(JournalCodec.Encode(journal)[..^1], "truncated journal");
        Reject(new byte[500001], "oversized journal");

        VerifyIsolatedAtomicReplacement(journal, intent, done, catalog, Check);
        return count;
    }

    /// <summary>Exercises flushed writes and atomic replacement in a temporary fixture, not a protected production store.</summary>
    private static void VerifyIsolatedAtomicReplacement(
        RecoveryJournal captured,
        RecoveryJournal intent,
        RecoveryJournal committed,
        IReadOnlyList<CatalogEntry> catalog,
        Action<bool, string> check)
    {
        var directory = Path.Combine(Path.GetTempPath(), "HardeningJournalFixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var target = Path.Combine(directory, "state.json");
            var temporary = Path.Combine(directory, "pending.json");

            void Persist(RecoveryJournal journal)
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(JournalCodec.Encode(journal));
                    stream.Flush(flushToDisk: true);
                }

                if (File.Exists(target))
                {
                    File.Replace(temporary, target, destinationBackupFileName: null);
                }
                else
                {
                    File.Move(temporary, target);
                }
            }

            Persist(captured);
            Persist(intent);
            check(JournalCodec.Decode(File.ReadAllBytes(target), catalog).RequiresReconciliation, "isolated flushed intent reload");
            Persist(committed);
            check(JournalCodec.Decode(File.ReadAllBytes(target), catalog).Committed && !File.Exists(temporary), "isolated atomic replacement");
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
