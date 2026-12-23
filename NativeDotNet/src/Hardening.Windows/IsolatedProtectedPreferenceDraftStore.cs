// <copyright file="IsolatedProtectedPreferenceDraftStore.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security.Cryptography;

/// <summary>
/// Test-only Windows DPAPI envelope persistence in a disposable build-output directory.
/// Never a production user-profile store, settings Save authorization or security-policy writer.
/// </summary>
/// <remarks>
/// The caller supplies and independently authenticates the previous and new generation IDs.
/// Atomic replace and write-through are exercised here without independently protected generation
/// custody or verified directory/ancestor ACLs; no amount of local testing authorizes deployment.
/// </remarks>
public sealed class IsolatedProtectedPreferenceDraftStore
{
    private const int MaximumEnvelopeBytes = 25000;
    private const string RootName = "NativeProtectedPreferenceScratch";
    private const string DataName = "isolated-preferences.envelope";
    private const string LockName = ".isolated-preferences.lock";
    private readonly string directory;

    /// <summary>Initializes a new instance of the <see cref="IsolatedProtectedPreferenceDraftStore"/> class for a disposable test directory.</summary>
    /// <param name="existingTestDirectory">Existing independently admitted test-only directory.</param>
    public IsolatedProtectedPreferenceDraftStore(string existingTestDirectory)
    {
        if (string.IsNullOrWhiteSpace(existingTestDirectory) ||
            !Path.IsPathFullyQualified(existingTestDirectory))
        {
            throw new InvalidDataException("Qualified test directory must already exist.");
        }

        string sandbox = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, RootName));
        string canonical = Path.GetFullPath(existingTestDirectory);
        if (!string.Equals(existingTestDirectory, canonical, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(Path.GetDirectoryName(canonical), sandbox, StringComparison.OrdinalIgnoreCase) ||
            !Guid.TryParseExact(Path.GetFileName(canonical), "N", out _))
        {
            throw new InvalidDataException("Only an existing isolated build-output test directory is permitted.");
        }

        this.directory = canonical;
        this.EnsureIsolatedDirectory();
    }

    /// <summary>Loads exactly authenticated bytes; absence, corruption, or stale external generations reject.</summary>
    /// <param name="externallyTrustedGeneration">Independently supplied expected envelope generation.</param>
    /// <returns>Validated inert settings draft from the existing test-only envelope.</returns>
    public ApplicationPreferencePreview Load(Guid externallyTrustedGeneration)
    {
        RequireGeneration(externallyTrustedGeneration);
        this.EnsureIsolatedDirectory();
        using FileStream gate = this.Lock();
        return this.LoadUnderLock(externallyTrustedGeneration);
    }

    /// <summary>
    /// Atomically writes a new encrypted generation. An existing item requires the externally
    /// authenticated previous generation, and is checked before replacement.
    /// </summary>
    /// <param name="draft">Validated inert draft; never Windows security policy.</param>
    /// <param name="newExternallyTrustedGeneration">Independently supplied new test generation.</param>
    /// <param name="previousExternallyTrustedGeneration">Expected authenticated previous generation.</param>
    /// <param name="afterFlushBeforeReplace">Optional isolated interruption test callback.</param>
    public void Save(
        ApplicationPreferencePreview draft,
        Guid newExternallyTrustedGeneration,
        Guid previousExternallyTrustedGeneration,
        Action? afterFlushBeforeReplace = null)
    {
        RequireGeneration(newExternallyTrustedGeneration);
        byte[]? protectedBytes = null;
        string pending = Path.Combine(this.directory, "." + Guid.NewGuid().ToString("N") + ".pending");
        try
        {
            protectedBytes = UserBoundPreferenceEnvelope.Protect(draft, newExternallyTrustedGeneration);
            if (protectedBytes.Length is < 1 or > MaximumEnvelopeBytes)
            {
                throw new InvalidDataException("Isolated encrypted preferences exceed the fixed bound.");
            }

            this.WriteUnderLock(
                protectedBytes,
                pending,
                newExternallyTrustedGeneration,
                previousExternallyTrustedGeneration,
                afterFlushBeforeReplace);
        }
        finally
        {
            if (protectedBytes is not null)
            {
                CryptographicOperations.ZeroMemory(protectedBytes);
            }

            // The test-only isolated root is exclusively owned by the caller's disposable fixture.
            if (File.Exists(pending))
            {
                File.Delete(pending);
            }
        }
    }

    private static void CheckNotReparse(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != default(FileAttributes))
            {
                throw new InvalidDataException("Isolated preference reparse files are rejected.");
            }
        }
        catch (FileNotFoundException)
        {
            // An expected first-generation test file or pending lock need not yet exist.
        }
    }

    private static void RequireGeneration(Guid generation)
    {
        if (generation == Guid.Empty)
        {
            throw new ArgumentException("Trusted external preference generation is required.", nameof(generation));
        }
    }

    /// <summary>Performs the original test-only write-through and atomic replacement under the same lock.</summary>
    private void WriteUnderLock(
        byte[] protectedBytes,
        string pending,
        Guid newExternallyTrustedGeneration,
        Guid previousExternallyTrustedGeneration,
        Action? afterFlushBeforeReplace)
    {
        this.EnsureIsolatedDirectory();
        using FileStream gate = this.Lock();
        string target = Path.Combine(this.directory, DataName);
        CheckNotReparse(target);
        bool exists = File.Exists(target);
        if (exists)
        {
            RequireGeneration(previousExternallyTrustedGeneration);
            if (previousExternallyTrustedGeneration == newExternallyTrustedGeneration)
            {
                throw new InvalidDataException("Encrypted preference generation must advance.");
            }

            _ = this.LoadUnderLock(previousExternallyTrustedGeneration);
        }
        else if (previousExternallyTrustedGeneration != Guid.Empty)
        {
            throw new InvalidDataException("A missing isolated preference file cannot confirm previous generation.");
        }

        using (var stream = new FileStream(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            stream.Write(protectedBytes);
            stream.Flush(flushToDisk: true);
        }

        afterFlushBeforeReplace?.Invoke();
        this.EnsureIsolatedDirectory();
        CheckNotReparse(target);
        if (exists)
        {
            if (!File.Exists(target))
            {
                throw new InvalidDataException("Existing isolated preferences disappeared during replacement.");
            }

            File.Replace(pending, target, null);
        }
        else
        {
            if (File.Exists(target))
            {
                throw new InvalidDataException("An unexpected isolated preferences file appeared.");
            }

            File.Move(pending, target);
        }
    }

    private ApplicationPreferencePreview LoadUnderLock(Guid generation)
    {
        string path = Path.Combine(this.directory, DataName);
        CheckNotReparse(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 57 or > MaximumEnvelopeBytes)
        {
            throw new InvalidDataException("Invalid isolated encrypted preference size.");
        }

        byte[] input = new byte[(int)stream.Length];
        try
        {
            stream.ReadExactly(input);
            return UserBoundPreferenceEnvelope.Unprotect(input, generation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }

    private FileStream Lock()
    {
        string path = Path.Combine(this.directory, LockName);
        CheckNotReparse(path);
        var gate = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            CheckNotReparse(path);
            return gate;
        }
        catch
        {
            gate.Dispose();
            throw;
        }
    }

    private void EnsureIsolatedDirectory()
    {
        DirectoryInfo? dir = new(this.directory);
        if (!dir.Exists)
        {
            throw new InvalidDataException("Isolated preference test directory must already exist.");
        }

        // Verify the whole ancestor chain; the production version must also bind open handles.
        for (DirectoryInfo? walk = dir; walk is not null; walk = walk.Parent)
        {
            if ((walk.Attributes & FileAttributes.ReparsePoint) != default(FileAttributes))
            {
                throw new InvalidDataException("Isolated test directory symlinks or junctions are rejected.");
            }
        }
    }
}
