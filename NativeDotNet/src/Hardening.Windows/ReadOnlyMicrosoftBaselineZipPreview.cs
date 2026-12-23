// <copyright file="ReadOnlyMicrosoftBaselineZipPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Reads actual ZIP packages containing Microsoft Windows 11 GPO backup paths.
/// Never extracts files to disk, executes scripts, modifies policy, or silently
/// authorizes unapproved candidate mappings. Strictly bounded and source-order preserving.
/// </summary>
public static class ReadOnlyMicrosoftBaselineZipPreview
{
    private const int MaxArchiveBytes = 16_000_000;
    private const int MaxUncompressedBytes = 32_000_000;
    private const int MaxArchiveEntries = 500;
    private const int MaxRelevantBytes = 2_000_000;
    private const int MaxRelevantEntries = 40;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Parses independently provided raw archive bytes and exact prior SHA-256 evidence.
    /// The caller-provided digest does not by itself authenticate Microsoft publication.
    /// </summary>
    /// <param name="archiveBytes">Untrusted archiveBytes input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="claimedSha256">Untrusted claimedSha256 input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static MicrosoftBaselineZipPreview Inspect(ReadOnlyMemory<byte> archiveBytes, string claimedSha256)
    {
        if (archiveBytes.Length is < 32 or > MaxArchiveBytes ||
            claimedSha256 is not { Length: 64 } ||
            !claimedSha256.All(Uri.IsHexDigit))
        {
            throw new InvalidDataException("Microsoft baseline archive size or expected SHA-256 is invalid.");
        }

        byte[] snapshot = archiveBytes.ToArray();
        string sha = Convert.ToHexStringLower(SHA256.HashData(snapshot));
        if (!string.Equals(sha, claimedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Microsoft baseline source archive fingerprint changed.");
        }

        using var stream = new MemoryStream(snapshot, writable: false);
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
        if (zip.Entries.Count is < 1 or > MaxArchiveEntries)
        {
            throw new InvalidDataException("Microsoft baseline ZIP entry count is invalid.");
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var records = new List<MicrosoftBaselineZipSource>();
        long totalBytes = 0;
        int unclassified = 0;
        string? root = null;
        foreach (ZipArchiveEntry item in zip.Entries)
        {
            string name = item.FullName;
            string[]? path = ValidateZipMember(item, name, seen, ref totalBytes, ref root);
            if (path is null)
            {
                continue;
            }

            // Backup layout is release-root/GPOs/{guid}/DomainSysvol/GPO/{Machine|User}/...
            string? kind = ClassifyGpoKind(path, out Guid gpo);
            if (kind is null)
            {
                unclassified++;
                continue;
            }

            records.Add(ReadCandidate(item, path, name, gpo, kind, records.Count));
        }

        if (root is null || records.Count == 0)
        {
            throw new InvalidDataException("Microsoft baseline ZIP contains no recognized GPO policy evidence.");
        }

        return new(sha, root, zip.Entries.Count, unclassified, new ReadOnlyCollection<MicrosoftBaselineZipSource>(records));
    }

    /// <summary>Rejects unsafe ZIP metadata and paths before treating copied archive members as files.</summary>
    private static string[]? ValidateZipMember(
        ZipArchiveEntry item, string name, HashSet<string> seen, ref long totalBytes, ref string? root)
    {
        if (name.Length is < 4 or > 1024 ||
            name.StartsWith('/') || name.Contains('\\', StringComparison.Ordinal) || name.Contains(':', StringComparison.Ordinal) ||
            name.Contains('\0', StringComparison.Ordinal) ||
            name.Split('/').Any(part => part is "." or "..") ||
            !seen.Add(name))
        {
            throw new InvalidDataException("Unsafe or duplicate Microsoft baseline archive source path.");
        }

        // A Unix symlink entry must never be interpreted as a regular baseline source.
        if (((item.ExternalAttributes >> 16) & 0xF000) == 0xA000)
        {
            throw new InvalidDataException("Microsoft source ZIP contains a symbolic link.");
        }

        if (item.Length < 0 || item.Length > MaxUncompressedBytes ||
            (totalBytes += item.Length) > MaxUncompressedBytes)
        {
            throw new InvalidDataException("Microsoft baseline ZIP exceeds decompression bounds.");
        }

        string[] path = name.TrimEnd('/').Split('/');
        if (root is null)
        {
            root = path[0];
        }
        else if (!string.Equals(root, path[0], StringComparison.Ordinal))
        {
            throw new InvalidDataException("Mixed baseline release root in source archive.");
        }

        if (name.EndsWith('/'))
        {
            if (item.Length != 0)
            {
                throw new InvalidDataException("Microsoft baseline directory contains unexpected bytes.");
            }

            return null;
        }

        return path;
    }

    /// <summary>Recognizes only the exact copied Microsoft GPO backup file layouts.</summary>
    private static string? ClassifyGpoKind(string[] path, out Guid gpo)
    {
        gpo = Guid.Empty;
        bool isGpo = path.Length >= 7 &&
            string.Equals(path[1], "GPOs", StringComparison.OrdinalIgnoreCase) &&
            Guid.TryParseExact(path[2], "B", out gpo) && gpo != Guid.Empty &&
            string.Equals(path[3], "DomainSysvol", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(path[4], "GPO", StringComparison.OrdinalIgnoreCase) &&
            path[5] is "Machine" or "User";
        string? kind = null;
        if (isGpo && path.Length == 7 && path[6].Equals("registry.pol", StringComparison.OrdinalIgnoreCase))
        {
            kind = "Registry.pol";
        }
        else if (isGpo && path.Length == 10 && string.Equals(path[5], "Machine", StringComparison.Ordinal) &&
                 path[6].Equals("microsoft", StringComparison.OrdinalIgnoreCase) &&
                 path[7].Equals("windows nt", StringComparison.OrdinalIgnoreCase) &&
                 path[8].Equals("SecEdit", StringComparison.OrdinalIgnoreCase) &&
                 path[9].Equals("GptTmpl.inf", StringComparison.OrdinalIgnoreCase))
        {
            kind = "SecurityInf";
        }
        else if (isGpo && path.Length == 10 && string.Equals(path[5], "Machine", StringComparison.Ordinal) &&
                 path[6].Equals("microsoft", StringComparison.OrdinalIgnoreCase) &&
                 path[7].Equals("windows nt", StringComparison.OrdinalIgnoreCase) &&
                 path[8].Equals("Audit", StringComparison.OrdinalIgnoreCase) &&
                 path[9].Equals("audit.csv", StringComparison.OrdinalIgnoreCase))
        {
            kind = "AuditCsv";
        }

        return kind;
    }

    /// <summary>Reads an already admitted bounded copied GPO record, retaining explicit unsupported provenance.</summary>
    private static MicrosoftBaselineZipSource ReadCandidate(
        ZipArchiveEntry item, string[] path, string name, Guid gpo, string kind, int recordCount)
    {
        if (recordCount >= MaxRelevantEntries || item.Length > MaxRelevantBytes)
        {
            throw new InvalidDataException("Bounded Microsoft baseline policy entry limit exceeded.");
        }

        using Stream input = item.Open();
        using var copy = new MemoryStream();
        input.CopyTo(copy);
        byte[] data = copy.ToArray();
        if (data.Length != item.Length)
        {
            throw new InvalidDataException("Microsoft ZIP source entry decompressed length disagrees.");
        }

        int count = 0;
        string status;
        try
        {
            count = kind switch
            {
                "Registry.pol" => ReadOnlyMicrosoftGpoRegistryPreview.Parse(
                    data, string.Equals(path[5], "Machine", StringComparison.Ordinal) ? "Computer" : "User").Records.Count,
                "SecurityInf" => ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(data).Records.Count,
                "AuditCsv" => ReadOnlyMicrosoftGpoAuditPreview.Parse(StrictUtf8.GetString(data)).Records.Count,
                _ => throw new InvalidDataException("Unsupported Microsoft GPO input."),
            };
            status = "ParsedUnapproved";
        }
        catch (Exception ex) when (ex is InvalidDataException or DecoderFallbackException or
            FormatException or ArgumentException or OverflowException)
        {
            // Retain an explicit unqualified file with its original path and hash.
            status = "UnsupportedSourceFormat";
        }

        return new(name, gpo.ToString("B"), string.Equals(path[5], "Machine", StringComparison.Ordinal) ? "Computer" : "User", kind, Convert.ToHexStringLower(SHA256.HashData(data)), data.Length, count, status);
    }
}
