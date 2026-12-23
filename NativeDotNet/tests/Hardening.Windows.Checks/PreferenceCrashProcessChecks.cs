// <copyright file="PreferenceCrashProcessChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Diagnostics;
using System.Security.Cryptography;

/// <summary>
/// Exercises abrupt child-process termination during the already existing test-only
/// encrypted preference write. All paths are UUID children of the compiled check output.
/// Does not validate production directory custody, durable generation or actual power loss.
/// </summary>
internal static class PreferenceCrashProcessChecks
{
    private const int ExpectedAbruptExitCode = 73;
    private const string RootName = "NativeProtectedPreferenceScratch";
    private const string DataName = "isolated-preferences.envelope";
    private const string PendingSearch = "*.pending";

    /// <summary>
    /// Child-only entry point. A bounded UUID selects an existing disposable test folder;
    /// the callback exits without running Save's cleanup/finally after a flushed pending write.
    /// </summary>
    /// <param name="args">Bounded child-only arguments identifying one disposable crash-test fixture.</param>
    public static void RunChild(string[] args)
    {
        if (args.Length != 4 ||
            !Guid.TryParseExact(args[1], "N", out Guid folder) ||
            !Guid.TryParseExact(args[2], "D", out Guid next) ||
            !Guid.TryParseExact(args[3], "D", out Guid previous) ||
            next == Guid.Empty)
        {
            throw new InvalidDataException("Only an exact disposable crash-check child request is admitted.");
        }

        string directory = Path.Combine(AppContext.BaseDirectory, RootName, folder.ToString("N"));
        var store = new IsolatedProtectedPreferenceDraftStore(directory);
        var draft = ApplicationPreferencePreviewCodec.Defaults() with
        {
            AssessmentTimeoutSeconds = 79,
        };
        store.Save(draft, next, previous, () => Environment.Exit(ExpectedAbruptExitCode));
        throw new InvalidOperationException("The injected before-commit termination was bypassed.");
    }

    /// <summary>
    /// Confirms real same-user subprocess abrupt exit leaves the old encrypted generation
    /// intact, or no committed generation at all, and never silently accepts the new one.
    /// </summary>
    /// <returns>Count of independent console PASS markers.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool accepted, string name)
        {
            Console.WriteLine((accepted ? "PASS " : "FAIL ") + name);
            if (!accepted)
            {
                throw new InvalidOperationException(name);
            }

            count++;
        }

        string root = Path.Combine(AppContext.BaseDirectory, RootName);
        Directory.CreateDirectory(root);
        foreach (bool existingGeneration in new[] { false, true })
        {
            string directoryName = Guid.NewGuid().ToString("N");
            string directory = Path.Combine(root, directoryName);
            Directory.CreateDirectory(directory);
            try
            {
                ValidateCrashScenario(directoryName, directory, existingGeneration, Check);
            }
            finally
            {
                // Only this exact GUID-named ephemeral directory is owned by this check.
                Directory.Delete(directory, recursive: true);
            }
        }

        return count;
    }

    private static void ValidateCrashScenario(
        string directoryName,
        string directory,
        bool existingGeneration,
        Action<bool, string> check)
    {
        var store = new IsolatedProtectedPreferenceDraftStore(directory);
        var old = ApplicationPreferencePreviewCodec.Defaults();
        Guid oldGeneration = existingGeneration ? Guid.NewGuid() : Guid.Empty;
        Guid nextGeneration = Guid.NewGuid();
        byte[]? oldBytes = null;
        if (existingGeneration)
        {
            store.Save(old, oldGeneration, Guid.Empty);
            oldBytes = File.ReadAllBytes(Path.Combine(directory, DataName));
        }

        int exit = RunChildProcess(directoryName, nextGeneration, oldGeneration);
        string phase = existingGeneration ? "rotation" : "initial";
        check(exit == ExpectedAbruptExitCode, phase + " abrupt process exit before commit");
        string target = Path.Combine(directory, DataName);
        string[] pending = Directory.GetFiles(directory, PendingSearch);
        check(
            pending.Length == 1 && new FileInfo(pending[0]).Length > 57,
            phase + " flushed orphan pending evidence retained");
        IsolatedPreferenceOrphanInventoryReport inventory =
            IsolatedPreferenceOrphanInventory.Inspect(directory);
        check(
            inventory.DirectoryAccepted && inventory.PendingFileCount == 1 &&
            inventory.CommittedFilePresent == existingGeneration,
            phase + " read-only orphan and committed generation inventory classified");
        check(
            inventory.ManualRecoveryRequired && !inventory.PersistenceAuthorized &&
            File.Exists(pending[0]),
            phase + " orphan remains held as manual-recovery evidence without Save authority");

        if (existingGeneration)
        {
            check(
                oldBytes is not null && File.ReadAllBytes(target).AsSpan().SequenceEqual(oldBytes),
                phase + " exact old committed bytes preserved");
            check(
                store.Load(oldGeneration) == old,
                phase + " previous authenticated generation recoverable");
            check(
                RejectNewGeneration(store, nextGeneration),
                phase + " uncommitted new generation rejected");
            var nextDraft = old with { AssessmentTimeoutSeconds = 79 };
            store.Save(nextDraft, nextGeneration, oldGeneration);
            check(
                store.Load(nextGeneration) == nextDraft,
                phase + " separately authenticated resumed rotation succeeds");
        }
        else
        {
            check(!File.Exists(target), phase + " no phantom committed preference file");
            check(
                RejectNewGeneration(store, nextGeneration),
                phase + " aborted first generation is not mistaken for a Save");
        }
    }

    private static int RunChildProcess(string directoryName, Guid next, Guid previous)
    {
        string executable = Environment.ProcessPath ??
            throw new InvalidOperationException("Native check process path is missing.");
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = false,
            RedirectStandardError = false,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        if (string.Equals(Path.GetFileNameWithoutExtension(executable), "dotnet", StringComparison.OrdinalIgnoreCase))
        {
            start.ArgumentList.Add(typeof(PreferenceCrashProcessChecks).Assembly.Location);
        }

        start.ArgumentList.Add("--isolated-preference-crash");
        start.ArgumentList.Add(directoryName);
        start.ArgumentList.Add(next.ToString("D"));
        start.ArgumentList.Add(previous.ToString("D"));
        using Process child = Process.Start(start) ??
            throw new InvalidOperationException("Isolated crash test child did not start.");
        if (!child.WaitForExit(milliseconds: 30_000))
        {
            child.Kill(entireProcessTree: true);
            throw new TimeoutException("Isolated encrypted preference crash child did not terminate.");
        }

        return child.ExitCode;
    }

    private static bool RejectNewGeneration(IsolatedProtectedPreferenceDraftStore store, Guid generation)
    {
        try
        {
            _ = store.Load(generation);
            return false;
        }
        catch (Exception ex) when (ex is InvalidDataException or CryptographicException or FileNotFoundException)
        {
            return true;
        }
    }
}
