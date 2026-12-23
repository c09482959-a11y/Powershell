// <copyright file="ExplicitReadOnlyCatalogReportExport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

using System.Text;

/// <summary>
/// Writes only a user-requested, Unknown-only catalog inventory to a new local file.
/// No effective observation, compliance verdict, saved preference or Windows policy is written.
/// </summary>
public static class ExplicitReadOnlyCatalogReportExport
{
    private const int MaximumBytes = 500000;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Atomically exports a bounded HTML or CSV inventory without overwriting existing files.</summary>
    /// <param name="destination">Explicit user-selected canonical local file path, never a privileged path.</param>
    /// <param name="catalog">Admitted source controls, not observed host state.</param>
    /// <param name="format">Exactly HTML or CSV.</param>
    public static void SaveNew(string destination, IReadOnlyList<CatalogEntry> catalog, string format)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        string canonical = ValidateDestination(destination, format);
        string folder = Path.GetDirectoryName(canonical)!;

        IReadOnlyList<ReadOnlyAssessmentReportRow> rows = ReadOnlyAssessmentReportFormatter.Uninspected(catalog);
        string content = string.Equals(format, "HTML", StringComparison.Ordinal)
            ? ReadOnlyAssessmentReportFormatter.Html(rows)
            : ReadOnlyAssessmentReportFormatter.Csv(rows);
        byte[] bytes = StrictUtf8.GetBytes(content);
        if (bytes.Length is < 1 or > MaximumBytes)
        {
            throw new InvalidDataException("The report exceeds the bounded export size.");
        }

        string pending = Path.Combine(folder, "." + Guid.NewGuid().ToString("N") + ".report-pending");
        try
        {
            using (var output = new FileStream(
                pending, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }

            CheckLocalDirectory(folder);
            if (File.Exists(canonical) || Directory.Exists(canonical))
            {
                throw new IOException("A report appeared at the destination; no replacement is allowed.");
            }

            File.Move(pending, canonical);
        }
        finally
        {
            if (File.Exists(pending))
            {
                File.Delete(pending);
            }
        }
    }

    private static string ValidateDestination(string destination, string format)
    {
        if (string.IsNullOrWhiteSpace(destination) ||
            !Path.IsPathFullyQualified(destination) ||
            destination.StartsWith(@"\\", StringComparison.Ordinal))
        {
            throw new InvalidDataException("A fully qualified local file path is required.");
        }

        string canonical = Path.GetFullPath(destination);
        if (!string.Equals(canonical, destination, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("The selected output path must be canonical.");
        }

        string extension = format switch
        {
            "HTML" => ".html",
            "CSV" => ".csv",
            _ => throw new InvalidDataException("Only read-only HTML or CSV is supported."),
        };

        if (!string.Equals(Path.GetExtension(canonical), extension, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("The file extension does not match the chosen report format.");
        }

        RejectUnsafeWindowsFileName(Path.GetFileName(canonical));

        string folder = Path.GetDirectoryName(canonical) ??
            throw new InvalidDataException("An existing output directory is required.");
        CheckLocalDirectory(folder);
        if (File.Exists(canonical) || Directory.Exists(canonical))
        {
            throw new IOException("An existing report may not be overwritten.");
        }

        return canonical;
    }

    /// <summary>Rejects NT device aliases and alternate streams before any temporary file is written.</summary>
    private static void RejectUnsafeWindowsFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Length > 240 ||
            fileName.EndsWith(' ') || fileName.EndsWith('.') ||
            fileName.Any(c => c is '<' or '>' or '"' or '|' or '?' or '*' or ':' || char.IsControl(c)))
        {
            throw new InvalidDataException("Unsafe Windows report filename or alternate stream.");
        }

        string stem = fileName.Split('.', 2, StringSplitOptions.None)[0];
        if (stem.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("CONIN$", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("CONOUT$", StringComparison.OrdinalIgnoreCase) ||
            (stem.Length == 4 && "123456789¹²³".Contains(stem[3], StringComparison.Ordinal) &&
             (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
              stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase))))
        {
            throw new InvalidDataException("Reserved Windows device names cannot receive reports.");
        }
    }

    private static void CheckLocalDirectory(string folder)
    {
        string root = Path.GetPathRoot(folder) ??
            throw new InvalidDataException("An ordinary local volume is required.");
        if (string.Equals(folder.TrimEnd(Path.DirectorySeparatorChar), root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase) ||
            new DriveInfo(root).DriveType != DriveType.Fixed)
        {
            throw new InvalidDataException("Use an existing non-root directory on a local fixed volume.");
        }

        for (DirectoryInfo? current = new(folder); current is not null; current = current.Parent)
        {
            if (!current.Exists || (current.Attributes & FileAttributes.ReparsePoint) != default(FileAttributes))
            {
                throw new InvalidDataException("Missing or reparse-point export directories are rejected.");
            }
        }

        foreach (Environment.SpecialFolder systemFolder in new[]
        {
            Environment.SpecialFolder.Windows,
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.CommonApplicationData,
        })
        {
            string protectedDirectory = Environment.GetFolderPath(systemFolder);
            if (!string.IsNullOrWhiteSpace(protectedDirectory) &&
                (string.Equals(folder, protectedDirectory, StringComparison.OrdinalIgnoreCase) ||
                 folder.StartsWith(protectedDirectory.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidDataException("System and protected application directories are not report export destinations.");
            }
        }
    }
}
