// <copyright file="SecurityExportReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.Frozen;

using System.Diagnostics;
using System.Text;

/// <summary>Provides read-only observations from supported security policy export records.</summary>
public static class SecurityExportReader
{
    private static readonly IReadOnlyList<CatalogEntry> AdmittedCatalog = Catalog.LoadEmbedded();
    private static readonly FrozenDictionary<string, CatalogEntry> AdmittedById =
        AdmittedCatalog.ToFrozenDictionary(row => row.Id, StringComparer.Ordinal);

    private static readonly HashSet<string> BooleanNames = new(StringComparer.Ordinal)
    {
        "PasswordComplexity", "ClearTextPassword", "AllowAdministratorLockout", "EnableGuestAccount",
    };

    private static readonly HashSet<string> NumericNames = new(StringComparer.Ordinal)
    {
        "MaximumPasswordAge", "MinimumPasswordAge", "MinimumPasswordLength", "PasswordHistorySize",
        "LockoutBadCount", "ResetLockoutCount", "LockoutDuration",
    };

    /// <summary>Determines whether the catalog entry is supported by this reader.</summary>
    /// <param name="row">The catalog entry.</param>
    /// <returns>Whether the entry is supported.</returns>
    public static bool Supports(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return !string.IsNullOrEmpty(row.Id) &&
            AdmittedById.TryGetValue(row.Id, out var admitted) && Equals(row, admitted) &&
            string.Equals(row.Kind, "Security", StringComparison.Ordinal) &&
            string.Equals(row.Key, "System Access", StringComparison.Ordinal) &&
            (BooleanNames.Contains(row.Name) || NumericNames.Contains(row.Name));
    }

    /// <summary>Parses supported observations from the supplied export bytes.</summary>
    /// <param name="bytes">The security export content.</param>
    /// <param name="catalog">The catalog used to identify supported entries.</param>
    /// <returns>The observations keyed by catalog entry identifier.</returns>
    public static IReadOnlyDictionary<string, PolicyObservation> Parse(byte[] bytes, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        CatalogEntry[] admitted = AdmitCatalog(catalog);
        if (bytes.Length < 2 || bytes.Length > 2_000_000 || bytes[0] != 255 || bytes[1] != 254 || bytes.Length % 2 != 0)
        {
            throw new InvalidDataException("Unsupported security export encoding or length.");
        }

        var text = new UnicodeEncoding(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true).GetString(bytes, 2, bytes.Length - 2);
        var inf = SecurityInf.Parse(text);
        return admitted.Where(Supports).ToDictionary(
            r => r.Id,
            r =>
            {
                var observation = inf.Observe("System Access", r.Name);
                if (observation.Known)
                {
                    if (BooleanNames.Contains(r.Name) && observation.Display is "0" or "1")
                    {
                        return observation;
                    }

                    if (NumericNames.Contains(r.Name))
                    {
                        if (string.Equals(r.Name, "MaximumPasswordAge", StringComparison.Ordinal) &&
                            string.Equals(observation.Display, "-1", StringComparison.Ordinal))
                        {
                            return observation;
                        }

                        if (int.TryParse(observation.Display, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var value))
                        {
                            return new PolicyObservation(value.ToString(System.Globalization.CultureInfo.InvariantCulture), Known: true);
                        }
                    }
                }

                return new PolicyObservation("Unknown - missing or invalid exported setting", Known: false);
            },
            StringComparer.Ordinal);
    }

    /// <summary>Obtains supported read-only security policy observations.</summary>
    /// <param name="catalog">The catalog used to identify supported entries.</param>
    /// <returns>The observations keyed by catalog entry identifier.</returns>
    public static IReadOnlyDictionary<string, PolicyObservation> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        CatalogEntry[] admitted = AdmitCatalog(catalog);
        var unknown = admitted.Where(Supports).ToDictionary(r => r.Id, _ => new PolicyObservation("Unknown - security export unavailable", Known: false), StringComparer.Ordinal);
        string? dir = null;
        try
        {
            // Read-only, non-elevating preview. Never use the export as a privileged input.
            dir = Directory.CreateTempSubdirectory("HardeningRead-").FullName;
            var output = Path.Combine(dir, "policy.inf");
            var log = Path.Combine(dir, "export.log");
            var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "secedit.exe"))
            { UseShellExecute = false, CreateNoWindow = true };
            foreach (var arg in new[] { "/export", "/cfg", output, "/areas", "SECURITYPOLICY", "/log", log, "/quiet" })
            {
                info.ArgumentList.Add(arg);
            }

            using var process = Process.Start(info) ?? throw new InvalidOperationException("Export not started.");
            if (!process.WaitForExit(15000))
            {
                process.Kill(entireProcessTree: false);
                process.WaitForExit(2000);
                return unknown;
            }

            if (process.ExitCode != 0)
            {
                return unknown;
            }

            using var stream = new FileStream(output, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > 2_000_000 || stream.Length < 2)
            {
                return unknown;
            }

            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1)
            {
                return unknown;
            }

            return Parse(bytes, admitted);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or
            System.ComponentModel.Win32Exception or InvalidOperationException or DecoderFallbackException or System.Security.SecurityException)
        {
            return unknown;
        }
        finally
        {
            if (dir is not null)
            {
                CleanupExportFiles(dir);
            }
        }
    }

    private static void CleanupExportFiles(string directory)
    {
        try
        {
            // Delete only known output files and never recurse.
            File.Delete(Path.Combine(directory, "policy.inf"));
            File.Delete(Path.Combine(directory, "export.log"));
            Directory.Delete(directory, recursive: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Cleanup failure is not evidence of a successful policy read.
        }
    }

    private static CatalogEntry[] AdmitCatalog(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        try
        {
            int declared = catalog.Count;
            if (declared != AdmittedCatalog.Count)
            {
                throw new InvalidDataException("Security export catalog is not the exact admitted catalog.");
            }

            // Never enumerate an untrusted caller-owned collection after its initial admission.
            // Do not use a caller indexer: Count may be misleading and an enumerator may fault.
            var snapshot = new CatalogEntry[AdmittedCatalog.Count];
            int position = 0;
            foreach (CatalogEntry row in catalog)
            {
                if (position >= snapshot.Length || row is null || !Equals(row, AdmittedCatalog[position]))
                {
                    throw new InvalidDataException("Security export catalog is not the exact admitted catalog.");
                }

                snapshot[position++] = row;
            }

            if (position != snapshot.Length || catalog.Count != declared)
            {
                throw new InvalidDataException("Security export catalog is not the exact admitted catalog.");
            }

            return snapshot;
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or
            IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            throw new InvalidDataException("Untrusted security export catalog enumeration failed.", error);
        }
    }
}
