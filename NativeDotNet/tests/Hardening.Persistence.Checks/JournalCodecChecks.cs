// <copyright file="JournalCodecChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Text;
using System.Text.Json;
using Hardening.Domain;
using Hardening.Persistence;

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

        var catalog = Catalog.LoadEmbedded(); var a = new string('a', 64); var b = new string('b', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured), new CapturedStep("S001", a, b, StepPhase.Captured) }, catalog);
        RecoveryJournal Round(RecoveryJournal x) => JournalCodec.Decode(JournalCodec.Encode(x), catalog);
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

        Check(Round(j).Steps.All(s => s.Phase == StepPhase.Captured), "captured roundtrip");
        var intent = j.RecordIntent("R001", a);
        Check(Round(intent).RequiresReconciliation && Round(intent).Steps[0].Phase == StepPhase.IntentRecorded, "interrupted intent roundtrip");
        var verified = intent.RecordVerification("R001", b);
        Check(Round(verified).RequiresReconciliation, "partial verification roundtrip");
        var done = verified.RecordIntent("S001", a).RecordVerification("S001", b).Commit();
        Check(Round(done).Committed && Round(done).OperationId == j.OperationId, "commit roundtrip");
        var text = Encoding.UTF8.GetString(JournalCodec.Encode(j));
        byte[] Change(string from, string to) => Encoding.UTF8.GetBytes(text.Replace(from, to, StringComparison.Ordinal));
        Reject(Change("\"Schema\":1", "\"Schema\":2"), "journal schema");
        Reject(Change("\"Schema\":1", "\"Schema\":1,\"Schema\":1"), "duplicate journal key");
        Reject(Change("\"Phase\":0", "\"Phase\":99"), "invalid journal phase");
        Reject(Change("\"Committed\":false", "\"Committed\":true"), "false commit rejected");
        Reject(Change("\"Schema\":1", "\"Schema\":1,\"Unexpected\":0"), "unknown journal property");
        Reject(JournalCodec.Encode(j)[..^1], "truncated journal");
        Reject(new byte[500001], "oversized journal");

        // Isolated temporary-file exercise only, not a production protected store.
        var dir = Path.Combine(Path.GetTempPath(), "HardeningJournalFixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var target = Path.Combine(dir, "state.json"); var temp = Path.Combine(dir, "pending.json");
            void Persist(RecoveryJournal x)
            {
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(JournalCodec.Encode(x));
                    stream.Flush(flushToDisk: true);
                }

                if (File.Exists(target))
                {
                    File.Replace(temp, target, destinationBackupFileName: null);
                }
                else
                {
                    File.Move(temp, target);
                }
            }

            Persist(j); Persist(intent);
            Check(JournalCodec.Decode(File.ReadAllBytes(target), catalog).RequiresReconciliation, "isolated flushed intent reload");
            Persist(done);
            Check(JournalCodec.Decode(File.ReadAllBytes(target), catalog).Committed && !File.Exists(temp), "isolated atomic replacement");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }

        return count;
    }
}