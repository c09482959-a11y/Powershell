// <copyright file="AuditReportReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.VisualBasic.FileIO;

/// <summary>Provides read-only audit report inspection and reconciliation.</summary>
public static class AuditReportReader
{
    /// <summary>Identifies an unknown observation arising from zero audit flags.</summary>
    public const string ZeroFlagMessage = "Unknown - zero audit flags";

    /// <summary>Parses a supported audit report and checks its reported machine identity.</summary>
    /// <param name="csv">The audit report text.</param>
    /// <param name="expectedMachine">The expected machine name, when supplied.</param>
    /// <returns>The reported values keyed by subcategory identifier.</returns>
    public static IReadOnlyDictionary<Guid, string> Parse(string csv, string? expectedMachine = null)
    {
        ArgumentNullException.ThrowIfNull(csv);
        if (csv.Length > 200_000)
        {
            throw new InvalidDataException("Oversized audit report.");
        }

        using var parser = new TextFieldParser(new StringReader(csv));
        parser.SetDelimiters(",");
        parser.HasFieldsEnclosedInQuotes = true;
        parser.TrimWhiteSpace = false;
        string[] header = ["Machine Name", "Policy Target", "Subcategory", "Subcategory GUID", "Inclusion Setting", "Exclusion Setting"];
        if (!(parser.ReadFields() ?? Array.Empty<string>()).SequenceEqual(header, StringComparer.Ordinal))
        {
            throw new InvalidDataException("Unqualified audit report schema or locale.");
        }

        var values = new Dictionary<Guid, string>();
        string? machine = null;
        while (!parser.EndOfData)
        {
            var fields = parser.ReadFields();
            if (fields is null || fields.Length != 6 || InvalidReportIdentity(fields[0]) || InvalidReportIdentity(fields[2]) ||
!string.Equals(fields[1], "System", StringComparison.Ordinal) || fields[5].Length != 0 || !Guid.TryParse(fields[3], out var id) || id == Guid.Empty)
            {
                throw new InvalidDataException("Unexpected audit report row.");
            }

            machine ??= fields[0];
            if (expectedMachine is not null && !string.Equals(fields[0], expectedMachine, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Audit report host mismatch.");
            }

            if (!string.Equals(machine, fields[0], StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Mixed report identities.");
            }

            var value = fields[4] switch { "No Auditing" => "0", "Success" => "1", "Failure" => "2", "Success and Failure" => "3", _ => throw new InvalidDataException("Unsupported audit setting.") };
            if (!values.TryAdd(id, value) || values.Count > 1024)
            {
                throw new InvalidDataException("Duplicate or oversized audit report.");
            }
        }

        if (values.Count == 0)
        {
            throw new InvalidDataException("Empty audit report.");
        }

        return values;
    }

    /// <summary>Compares native observations with report values and retains uncertainty when reconciliation is incomplete.</summary>
    /// <param name="catalog">The catalog of entries.</param>
    /// <param name="native">The native observations.</param>
    /// <param name="report">The parsed report values.</param>
    /// <returns>The reconciled observations keyed by catalog entry identifier.</returns>
    public static IReadOnlyDictionary<string, PolicyObservation> Reconcile(
        IReadOnlyList<CatalogEntry> catalog, IReadOnlyDictionary<string, PolicyObservation> native, IReadOnlyDictionary<Guid, string> report)
    {
        CatalogEntry[] admitted = ValidateCatalog(catalog);
        ArgumentNullException.ThrowIfNull(native);
        ArgumentNullException.ThrowIfNull(report);
        var audit = admitted.Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        var auditIds = audit.Select(row => row.Id).ToHashSet(StringComparer.Ordinal);
        if (native.Count != audit.Length || native.Keys.Any(id => !auditIds.Contains(id)))
        {
            throw new InvalidDataException("Audit observations do not match the admitted audit identity census.");
        }

        var result = native.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
        bool complete = audit.All(r => Guid.TryParse(r.Key, out var id) && report.TryGetValue(id, out var v) && v is "0" or "1" or "2" or "3" && native.ContainsKey(r.Id));
        if (!complete)
        {
            return result;
        }

        var conflicting = audit.Where(r => native[r.Id].Known && !string.Equals(native[r.Id].Display, report[Guid.Parse(r.Key)], StringComparison.Ordinal)).ToArray();
        foreach (var row in conflicting)
        {
            result[row.Id] = new("Unknown - audit sources disagree", Known: false);
        }

        if (conflicting.Length != 0 || !audit.Any(r => native[r.Id].Known))
        {
            return result;
        }

        foreach (var row in audit)
        {
            if (!native[row.Id].Known && string.Equals(native[row.Id].Display, ZeroFlagMessage, StringComparison.Ordinal) && string.Equals(report[Guid.Parse(row.Key)], "0", StringComparison.Ordinal))
            {
                result[row.Id] = new("0", Known: true);
            }
        }

        return result;
    }

    /// <summary>Obtains read-only audit observations and uses report reconciliation when necessary.</summary>
    /// <param name="catalog">The catalog used to identify audit entries.</param>
    /// <returns>The available audit observations.</returns>
    public static IReadOnlyDictionary<string, PolicyObservation> Read(IReadOnlyList<CatalogEntry> catalog)
    {
        CatalogEntry[] admitted = ValidateCatalog(catalog);
        var native = admitted.Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).ToDictionary(r => r.Id, AuditPolicyReader.Observe, StringComparer.Ordinal);
        if (native.Values.All(v => v.Known))
        {
            return native;
        }

        try
        {
            var csv = ReadReportAsync().GetAwaiter().GetResult();
            return Reconcile(admitted, native, Parse(csv, Environment.MachineName));
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or MalformedLineException or
            System.ComponentModel.Win32Exception or UnauthorizedAccessException or OperationCanceledException or InvalidOperationException)
        {
            return native;
        }
    }

    private static CatalogEntry[] ValidateCatalog(IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        try
        {
            var admitted = Catalog.LoadEmbedded();
            if (catalog.Count != admitted.Count)
            {
                throw new InvalidDataException("Audit reconciliation requires the exact admitted control catalog.");
            }

            // A Count-trusting SequenceEqual can re-enumerate untrusted state later.
            // Snapshot exactly once, bound MoveNext to 343, and never use the caller's indexer.
            var snapshot = new CatalogEntry[admitted.Count];
            int position = 0;
            foreach (CatalogEntry item in catalog)
            {
                if (position >= snapshot.Length)
                {
                    throw new InvalidDataException("Audit catalog enumeration exceeded the admitted limit.");
                }

                snapshot[position++] = item;
            }

            if (position != snapshot.Length || catalog.Count != snapshot.Length ||
                !snapshot.SequenceEqual(admitted))
            {
                throw new InvalidDataException("Audit reconciliation requires the exact admitted control catalog.");
            }

            return snapshot;
        }
        catch (Exception error) when (error is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new InvalidDataException("Untrusted audit catalog enumeration failed admission.", error);
        }
    }

    private static async Task<string> ReadReportAsync()
    {
        var path = Path.Combine(Environment.SystemDirectory, "auditpol.exe");
        var info = new ProcessStartInfo(path) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var arg in new[] { "/get", "/category:*", "/r" })
        {
            info.ArgumentList.Add(arg);
        }

        using var process = Process.Start(info) ?? throw new InvalidOperationException("Audit query could not start.");
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var stdout = ReadBoundedAsync(process.StandardOutput, cancellation.Token);
        var stderr = ReadBoundedAsync(process.StandardError, cancellation.Token);
        try
        {
            await process.WaitForExitAsync(cancellation.Token).ConfigureAwait(false);
            var output = await stdout.ConfigureAwait(false);
            var error = await stderr.ConfigureAwait(false);
            if (process.ExitCode != 0 || !string.IsNullOrWhiteSpace(error))
            {
                throw new InvalidDataException("Audit query failed.");
            }

            return output;
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: false);
                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            }

            // Join both bounded readers before the source, process and its pipes are disposed.
            // On a failed read, the enclosing caller will fail closed to native-only observations.
            try
            {
                Task[] readers = [stdout, stderr];
                await Task.WhenAll(readers).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or InvalidDataException or ObjectDisposedException)
            {
                // Cleanup already observed both tasks; do not overwrite the primary failure.
            }
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader stream, CancellationToken token)
    {
        var builder = new StringBuilder();
        var buffer = new char[4096];
        int n;
        while ((n = await stream.ReadAsync(buffer.AsMemory(), token).ConfigureAwait(false)) > 0)
        {
            if (builder.Length + n > 200_000)
            {
                throw new InvalidDataException("Audit output limit.");
            }

            builder.Append(buffer, 0, n);
        }

        return builder.ToString();
    }

    private static bool InvalidReportIdentity(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        ReadOnlySpan<char> remaining = value.AsSpan();
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var scalar, out int consumed) != OperationStatus.Done)
            {
                return true;
            }

            var category = Rune.GetUnicodeCategory(scalar);
            if (category is UnicodeCategory.Control or UnicodeCategory.Format or
                UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
            {
                return true;
            }

            remaining = remaining[consumed..];
        }

        return false;
    }
}