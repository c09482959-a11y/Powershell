// <copyright file="JournalProcessChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Diagnostics;
using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for isolated journal process fixture coordination and durable evidence.</summary>
internal static class JournalProcessChecks
{
    // Public deterministic fixture material only; never a production key.
    private static readonly byte[] Key = Enumerable.Repeat((byte)0xA5, 32).ToArray();
    private static readonly byte[] PolicyKey = Enumerable.Repeat((byte)0xB6, 32).ToArray();
    private static readonly byte[] Original = [80, 82, 101, 103, 1, 0, 0, 0];
    private static readonly Guid Id = new Guid(0x70c92db5, 0x861f, 0x46d7, 0xa9, 0x05, 0x6a, 0xb8, 0x60, 0xdb, 0x12, 0x0a);
    private static readonly string A = Convert.ToHexString(SHA256.HashData(Original));
    private static readonly string B = new('b', 64);

    private static RecoveryJournal Capture() => RecoveryJournal.Capture(
        Id,
        Catalog.ExpectedHash,
        new[] { new CapturedStep("R001", A, B, StepPhase.Captured) },
        Catalog.LoadEmbedded());

    /// <summary>Dispatches the isolated child-process fixture according to its supplied arguments.</summary>
    /// <param name="args">The test fixture arguments.</param>
    /// <returns>The fixture process exit status.</returns>
    public static int Child(string[] args)
    {
        if (args.Length != 3)
        {
            return 2;
        }

        var dir = Path.GetFullPath(args[2]);
        if (!Path.GetFileName(dir).StartsWith("HardeningProcessFixture-", StringComparison.Ordinal) ||
           !Directory.Exists(dir))
        {
            return 2;
        }

        if (string.Equals(args[1], "contend", StringComparison.Ordinal))
        {
            try
            {
                using var store = new JournalFileStore(dir);
                return 4;
            }
            catch (IOException)
            {
                return 17;
            }
        }

        using var journal = new JournalFileStore(dir);
        if (string.Equals(args[1], "intent", StringComparison.Ordinal))
        {
            // Fixture-only deterministic key and receipts. No authority is derived
            // from these locally reconstructed hash values in production.
            var journalBytes = File.ReadAllBytes(Path.Combine(dir, "journal.bin"));
            var originalBytes = File.ReadAllBytes(Path.Combine(dir, "original.snapshot"));
            var journalAnchor = new JournalAnchor(Id, 1, Convert.ToHexString(SHA256.HashData(journalBytes)));
            var originalReceipt = new OriginalPolicySnapshotAnchor(
                Id, 1, Convert.ToHexString(SHA256.HashData(originalBytes)));
            _ = journal.AdvanceWithVerifiedOriginal(
                Capture().RecordIntent("R001", A),
                journalAnchor,
                originalReceipt,
                Key,
                PolicyKey,
                Catalog.LoadEmbedded());
        }
        else if (string.Equals(args[1], "pending", StringComparison.Ordinal))
        {
            // Reproduce a crash window after durable staging, before rename.
            using var stream = new FileStream(Path.Combine(dir, "journal.pending"), FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            stream.Write(AuthenticatedJournal.Seal(Capture().RecordIntent("R001", A), 2, Key));
            stream.Flush(flushToDisk: true);
        }
        else
        {
            return 2;
        }

        Console.WriteLine(new System.Resources.ResourceManager("Hardening.Persistence.Checks.Messages", typeof(JournalProcessChecks).Assembly).GetString("Ready", System.Globalization.CultureInfo.InvariantCulture));
        Console.Out.Flush();
        Thread.Sleep(Timeout.Infinite);
        return 5;
    }

    private static Process Start(string mode, string directory)
    {
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Missing test host path.");
        var info = new ProcessStartInfo(executable) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            info.ArgumentList.Add(typeof(JournalProcessChecks).Assembly.Location);
        }

        foreach (var arg in new[] { "--journal-process-fixture", mode, directory })
        {
            info.ArgumentList.Add(arg);
        }

        return Process.Start(info) ?? throw new InvalidOperationException("Missing test child.");
    }

    /// <summary>Executes the checks for isolated journal process fixture coordination and durable evidence.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        var catalog = Catalog.LoadEmbedded();
        return RunScenario("intent", catalog) + RunScenario("pending", catalog);
    }

    /// <summary>Executes one crash-window scenario with an isolated temporary journal.</summary>
    private static int RunScenario(string mode, IReadOnlyList<CatalogEntry> catalog)
    {
        int count = 0;
        var directory = Directory.CreateTempSubdirectory("HardeningProcessFixture-").FullName;
        try
        {
            using (var store = new JournalFileStore(directory))
            {
                var anchor = store.InitializeAnchored(Capture(), Key);
                _ = store.StoreOriginalSnapshot(Original, anchor, Key, PolicyKey, catalog);
            }

            using (var child = Start(mode, directory))
            {
                try
                {
                    var signal = child.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15)).GetAwaiter().GetResult();
                    count += Check(string.Equals(signal, "READY", StringComparison.Ordinal), "child reached durable " + mode);

                    using var contender = Start("contend", directory);
                    try
                    {
                        count += Check(contender.WaitForExit(10000) && contender.ExitCode == 17, "cross-process exclusive lock " + mode);
                    }
                    finally
                    {
                        Kill(contender);
                    }
                }
                finally
                {
                    Kill(child);
                }

                count += Check(child.HasExited, "forced termination " + mode);
            }

            using var reopened = new JournalFileStore(directory);
            count += VerifyAfterRestart(mode, directory, reopened, catalog);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

        return count;
    }

    /// <summary>Checks durable intent or interrupted-replacement evidence after child termination.</summary>
    private static int VerifyAfterRestart(
        string mode,
        string directory,
        JournalFileStore reopened,
        IReadOnlyList<CatalogEntry> catalog)
    {
        int count = 0;
        if (string.Equals(mode, "intent", StringComparison.Ordinal))
        {
            count += Check(reopened.Load(Id, 2, Key, catalog).RequiresReconciliation, "intent survives forced termination");
            try
            {
                reopened.Load(Id, 1, Key, catalog);
                throw new NotSupportedException("Stale accepted");
            }
            catch (InvalidDataException)
            {
                count += Check(ok: true, "stale generation after termination");
            }
        }
        else
        {
            var staged = File.ReadAllBytes(Path.Combine(directory, "journal.pending"));
            try
            {
                reopened.Load(Id, 1, Key, catalog);
                throw new NotSupportedException("Interrupted replace accepted");
            }
            catch (InvalidDataException)
            {
                count += Check(ok: true, "staged replacement blocks restart");
            }

            count += Check(staged.SequenceEqual(File.ReadAllBytes(Path.Combine(directory, "journal.pending"))), "staged evidence unchanged");
            count += Check(
                AuthenticatedJournal.Open(File.ReadAllBytes(Path.Combine(directory, "journal.bin")), Id, 1, Key, catalog).Steps[0].Phase == StepPhase.Captured,
                "previous durable generation intact");
        }

        return count;
    }

    /// <summary>Stops a fixture process and confirms termination before cleanup.</summary>
    private static void Kill(Process process)
    {
        if (!process.HasExited)
        {
            process.Kill();
            if (!process.WaitForExit(5000))
            {
                throw new InvalidOperationException("Child did not terminate.");
            }
        }
    }

    /// <summary>Records a passing fixture invariant.</summary>
    private static int Check(bool ok, string label)
    {
        if (!ok)
        {
            throw new InvalidOperationException(label);
        }

        Console.WriteLine("PASS " + label);
        return 1;
    }
}
