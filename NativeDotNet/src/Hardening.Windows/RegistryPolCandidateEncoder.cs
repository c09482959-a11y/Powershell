// <copyright file="RegistryPolCandidateEncoder.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Text;

/// <summary>
/// Produces bounded, scope-separated Registry.pol candidate bytes in memory.
/// Output is evidence only: writing Registry.pol is neither authorized nor qualified.
/// </summary>
public static class RegistryPolCandidateEncoder
{
    private const int MaxPolicyBytes = 16 * 1024 * 1024;
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <summary>Encodes a subset of exact admitted registry controls for one scope without filesystem changes.</summary>
    /// <param name="selected">A nonempty subset in the exact original catalog order.</param>
    /// <param name="scope">Computer or User scope; mixing scopes is forbidden.</param>
    /// <returns>An independently inspectable in-memory policy candidate, not an authorized write.</returns>
    public static byte[] Encode(IReadOnlyList<CatalogEntry> selected, string scope)
    {
        ArgumentNullException.ThrowIfNull(selected);
        if (scope is not ("Computer" or "User") || selected.Count is 0 or > 287)
        {
            throw new InvalidDataException("Invalid registry selection population or scope.");
        }

        var selection = selected.ToArray();
        if (selection.Length is 0 or > 287)
        {
            throw new InvalidDataException("Invalid registry selection population or scope.");
        }

        ValidateSelection(selection, scope);
        using var bytes = new MemoryStream();
        using (var writer = new BinaryWriter(bytes, Encoding.Unicode, leaveOpen: true))
        {
            writer.Write((byte)'P');
            writer.Write((byte)'R');
            writer.Write((byte)'e');
            writer.Write((byte)'g');
            writer.Write(1U);
            foreach (var row in selection)
            {
                WriteRecord(writer, row);
                if (bytes.Length > MaxPolicyBytes)
                {
                    throw new InvalidDataException("Oversized candidate policy.");
                }
            }
        }

        return bytes.ToArray();
    }

    private static void ValidateSelection(IReadOnlyList<CatalogEntry?> selected, string scope)
    {
        var admitted = Catalog.LoadEmbedded()
            .Select((row, index) => (row, index))
            .ToDictionary(pair => pair.row.Id, pair => pair, StringComparer.Ordinal);
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int previous = -1;
        foreach (var row in selected)
        {
            if (row is null || !admitted.TryGetValue(row.Id, out var source) ||
                !Equals(row, source.row) || source.index <= previous ||
                !string.Equals(row.Kind, "Registry", StringComparison.Ordinal) ||
                !string.Equals(row.Scope, scope, StringComparison.Ordinal) ||
                !identities.Add(row.Key + "\0" + row.Name))
            {
                throw new InvalidDataException("Unadmitted, duplicate, reordered, or mixed-scope registry entry.");
            }

            previous = source.index;
        }
    }

    private static void WriteRecord(BinaryWriter writer, CatalogEntry row)
    {
        writer.Write((ushort)'[');
        WriteField(writer, row.Key);
        writer.Write((ushort)';');
        WriteField(writer, row.Name);
        writer.Write((ushort)';');
        if (row.Value.StartsWith("DWORD:", StringComparison.Ordinal))
        {
            writer.Write(4U);
            writer.Write((ushort)';');
            writer.Write(4U);
            writer.Write((ushort)';');
            writer.Write(row.RegistryDword);
        }
        else if (row.Value.StartsWith("SZ:", StringComparison.Ordinal))
        {
            var content = row.Value[3..];
            var encoded = Utf16.GetBytes(content + "\0");
            writer.Write(1U);
            writer.Write((ushort)';');
            writer.Write(checked((uint)encoded.Length));
            writer.Write((ushort)';');
            writer.Write(encoded);
        }
        else
        {
            throw new InvalidDataException("Unsupported registry policy value type.");
        }

        writer.Write((ushort)']');
    }

    private static void WriteField(BinaryWriter writer, string field)
    {
        if (field.Length is 0 or > 32_768 || field.Any(char.IsControl))
        {
            throw new InvalidDataException("Unsafe registry policy identity.");
        }

        writer.Write(Utf16.GetBytes(field));
        writer.Write((ushort)0);
    }
}
