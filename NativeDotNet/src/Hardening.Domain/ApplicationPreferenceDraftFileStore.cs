// <copyright file="ApplicationPreferenceDraftFileStore.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Text;

/// <summary>Explicit-directory, nonprivileged preference persistence primitive for isolated qualification.</summary>
/// <remarks>
/// No default host path is selected, no Windows policy is changed and no privileged recovery state is
/// accessed. Root ACL and user-custody admission are separate release gates before UI activation.
/// </remarks>
public sealed class ApplicationPreferenceDraftFileStore
{
    private const int MaximumBytes = 4096;
    private const string FileName = "application-preferences.json";
    private const string LockName = ".application-preferences.lock";
    private static readonly UTF8Encoding Encoding = new(false, true);

    private readonly string directory;

    /// <summary>Initializes a new instance of the <see cref="ApplicationPreferenceDraftFileStore"/> class using a preexisting, independently admitted directory.</summary>
    /// <param name="existingDirectory">An independently admitted per-user storage directory.</param>
    public ApplicationPreferenceDraftFileStore(string existingDirectory)
    {
        if (string.IsNullOrWhiteSpace(existingDirectory) ||
            !Path.IsPathFullyQualified(existingDirectory))
        {
            throw new InvalidDataException("An absolute existing preferences directory is required.");
        }

        this.directory = Path.GetFullPath(existingDirectory);
        this.CheckDirectory();
    }

    /// <summary>Reads validated settings or safe defaults; malformed persisted data never becomes defaults.</summary>
    /// <returns>A strictly decoded nonprivileged settings draft.</returns>
    public ApplicationPreferencePreview Load()
    {
        this.CheckDirectory();
        using FileStream gate = this.AcquireGate();
        string destination = Path.Combine(this.directory, FileName);
        CheckNoReparse(destination);
        if (!File.Exists(destination))
        {
            return ApplicationPreferencePreviewCodec.Defaults();
        }

        using var stream = new FileStream(destination, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is <= 0 or > MaximumBytes)
        {
            throw new InvalidDataException("Persisted preferences file has an invalid bounded size.");
        }

        byte[] bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        return ApplicationPreferencePreviewCodec.Import(Encoding.GetString(bytes));
    }

    /// <summary>Writes a validated draft using an exclusive lock and same-directory atomic replacement.</summary>
    /// <param name="draft">Approved nonprivileged preference values; no policy authority.</param>
    public void Save(ApplicationPreferencePreview draft)
    {
        string payload = ApplicationPreferencePreviewCodec.Export(draft);
        byte[] bytes = Encoding.GetBytes(payload);
        if (bytes.Length is <= 0 or > MaximumBytes)
        {
            throw new InvalidDataException("Persisted preferences exceed the bounded storage limit.");
        }

        this.CheckDirectory();
        using FileStream gate = this.AcquireGate();
        string target = Path.Combine(this.directory, FileName);
        CheckNoReparse(target);
        string pending = Path.Combine(this.directory, "." + Guid.NewGuid().ToString("N") + ".pending");

        try
        {
            using (var stream = new FileStream(
                pending,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                4096,
                FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            this.CheckDirectory();
            CheckNoReparse(target);
            if (File.Exists(target))
            {
                File.Replace(pending, target, null);
            }
            else
            {
                File.Move(pending, target);
            }
        }
        finally
        {
            if (File.Exists(pending))
            {
                File.Delete(pending);
            }
        }
    }

    private static void CheckNoReparse(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint)
            {
                throw new InvalidDataException("Reparse-point settings files are rejected.");
            }
        }
        catch (FileNotFoundException)
        {
            // A not-yet-created ordinary settings file may be written within the admitted directory.
        }
    }

    private FileStream AcquireGate()
    {
        string path = Path.Combine(this.directory, LockName);
        CheckNoReparse(path);
        var handle = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            CheckNoReparse(path);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private void CheckDirectory()
    {
        DirectoryInfo? current = new(this.directory);
        if (!current.Exists || string.Equals(
            current.FullName.TrimEnd(Path.DirectorySeparatorChar),
            Path.GetPathRoot(current.FullName)?.TrimEnd(Path.DirectorySeparatorChar),
            StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Preferences directory must already exist below the volume root.");
        }

        while (current is not null)
        {
            if ((current.Attributes & FileAttributes.ReparsePoint) == FileAttributes.ReparsePoint)
            {
                throw new InvalidDataException("Reparse-point preferences directories are rejected.");
            }

            current = current.Parent;
        }
    }
}
