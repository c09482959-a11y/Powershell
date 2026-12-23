// <copyright file="ReadOnlyMicrosoftBaselineRuleLedger.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Preserves each original policy rule from bounded, raw Microsoft ZIP source bytes.
/// Reuses the existing full-ZIP and typed-source parsers, not a new policy parser.
/// </summary>
public static class ReadOnlyMicrosoftBaselineRuleLedger
{
    private const int MaximumRules = 20000;

    /// <summary>Reads the original files only in memory; cannot execute or apply policy.</summary>
    /// <param name="archive">Untrusted archive input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="expectedSha256">Untrusted expectedSha256 input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static MicrosoftBaselineRuleLedger Inspect(ReadOnlyMemory<byte> archive, string expectedSha256)
    {
        MicrosoftBaselineZipPreview package = ReadOnlyMicrosoftBaselineZipPreview.Inspect(archive, expectedSha256);
        if (package.MayApply || package.SourceIndependentlyVerified || package.EffectiveHostComplianceMeasured)
        {
            throw new InvalidDataException("Microsoft package parser unexpectedly grants policy authority.");
        }

        using var stream = new MemoryStream(archive.ToArray(), writable: false);
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
        var rows = new List<MicrosoftBaselineSourceRule>();
        foreach (MicrosoftBaselineZipSource file in package.Sources)
        {
            if (!string.Equals(file.Disposition, "ParsedUnapproved", StringComparison.Ordinal))
            {
                // Do not silently call an incomplete policy inventory complete.
                throw new InvalidDataException("Unsupported source file blocks typed Microsoft policy census.");
            }

            ZipArchiveEntry entry = zip.GetEntry(file.ArchiveMember) ??
                throw new InvalidDataException("Previously inventoried Microsoft source path disappeared.");
            using Stream input = entry.Open();
            using var memory = new MemoryStream();
            input.CopyTo(memory);
            byte[] bytes = memory.ToArray();
            if (bytes.Length != file.SourceBytes ||
                !string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), file.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Microsoft GPO source member changed after provenance inspection.");
            }

            int before = rows.Count;
            AppendTypedSourceRecords(rows, file, bytes);

            if (rows.Count - before != file.ParsedRecords)
            {
                throw new InvalidDataException("Typed policy rule count disagrees with prior original source census.");
            }
        }

        if (rows.Count == 0)
        {
            throw new InvalidDataException("Typed Microsoft GPO policy census is empty.");
        }

        return new(package.ArchiveSha256, package.ClaimedRelease, new ReadOnlyCollection<MicrosoftBaselineZipSource>(package.Sources.ToArray()), new ReadOnlyCollection<MicrosoftBaselineSourceRule>(rows));
    }

    /// <summary>Appends only the exact previously validated copied GPO source types without policy writes.</summary>
    private static void AppendTypedSourceRecords(
        List<MicrosoftBaselineSourceRule> rows,
        MicrosoftBaselineZipSource file,
        byte[] bytes)
    {
        switch (file.Format)
        {
            case "Registry.pol":
                foreach (MicrosoftGpoRegistryCandidate rule in
                    ReadOnlyMicrosoftGpoRegistryPreview.Parse(bytes, file.Scope).Records)
                {
                    string identity = Identity("Registry", rule.Scope, rule.RegistryKey, rule.ValueName);
                    Add(rows, new(identity, rule.RegistryKey + "/" + rule.ValueName, rule.RegistryType.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + rule.SourceValue, rule.LocalId, rule.Disposition, file.Format, file.Scope, file.GpoId, file.ArchiveMember, file.Sha256));
                }

                break;
            case "SecurityInf":
                foreach (MicrosoftGpoSecurityInfCandidate rule in
                    ReadOnlyMicrosoftGpoSecurityInfPreview.Parse(bytes).Records)
                {
                    string identity = Identity("Security", file.Scope, rule.Section, rule.Name);
                    Add(rows, new(identity, rule.Section + "/" + rule.Name, rule.RecordKind + ":" + rule.Value, rule.LocalId, rule.Disposition, file.Format, file.Scope, file.GpoId, file.ArchiveMember, file.Sha256));
                }

                break;
            case "AuditCsv":
                foreach (MicrosoftGpoAuditCandidate rule in
                    ReadOnlyMicrosoftGpoAuditPreview.Parse(new UTF8Encoding(false, true).GetString(bytes)).Records)
                {
                    string identity = Identity("Audit", file.Scope, rule.SubcategoryId.ToString("D"), string.Empty);
                    Add(rows, new(identity, rule.SubcategoryName, rule.Setting, rule.LocalCatalogId, rule.Disposition, file.Format, file.Scope, file.GpoId, file.ArchiveMember, file.Sha256));
                }

                break;
            default:
                throw new InvalidDataException("Unrecognized official Microsoft baseline GPO file format.");
        }
    }

    private static void Add(List<MicrosoftBaselineSourceRule> rows, MicrosoftBaselineSourceRule rule)
    {
        if (rows.Count >= MaximumRules)
        {
            throw new InvalidDataException("Microsoft source rule census exceeded its maximum.");
        }

        rows.Add(rule);
    }

    private static string Identity(string type, string scope, string name, string subName)
    {
        // Lengthless delimiters in raw registry names can collide. Encode components separately.
        static string Hex(string value) =>
            Convert.ToHexString(Encoding.UTF8.GetBytes(value.ToUpperInvariant()));
        return type + "|" + scope + "|" + Hex(name) + "|" + Hex(subName);
    }
}
