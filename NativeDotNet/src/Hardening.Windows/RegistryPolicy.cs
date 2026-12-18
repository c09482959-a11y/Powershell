// <copyright file="RegistryPolicy.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Text;

/// <summary>Represents inspected registry policy records and their observation status.</summary>
public sealed class RegistryPolicy
{
    private static readonly UnicodeEncoding Utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);
    private static readonly byte[] RegistryHeaderMagic = Encoding.ASCII.GetBytes("PReg");

    private readonly Dictionary<string, PolicyObservation> values = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> uncertainKeys = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Gets the number of policy records parsed.</summary>
    public int RecordCount { get; private set; }

    /// <summary>Parses supported registry policy records from the supplied bytes.</summary>
    /// <param name="bytes">The registry policy file content.</param>
    /// <returns>The parsed policy representation.</returns>
    public static RegistryPolicy Parse(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length < 8 || bytes.Length > 16 * 1024 * 1024 || !bytes.AsSpan(0, 4).SequenceEqual(RegistryHeaderMagic)
            || BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4, 4)) != 1)
        {
            throw new InvalidDataException("Invalid Registry.pol header or length.");
        }

        var result = new RegistryPolicy();
        int pos = 8;
        void Need(int n)
        {
            if (n < 0 || n > bytes.Length - pos)
            {
                throw new InvalidDataException("Truncated Registry.pol.");
            }
        }

        void Token(char c)
        {
            Need(2);
            if (BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(pos, 2)) != c)
            {
                throw new InvalidDataException("Malformed Registry.pol separator.");
            }

            pos += 2;
        }

        uint Number() => ReadNumber(bytes, ref pos);

        while (pos < bytes.Length)
        {
            Token('[');
            var key = ReadField(bytes, ref pos);
            Token(';');
            var name = ReadField(bytes, ref pos);
            Token(';');
            var type = Number();
            Token(';');
            var length = Number();
            Token(';');
            if (length > int.MaxValue)
            {
                throw new InvalidDataException("Invalid policy data length.");
            }

            Need((int)length);
            var data = bytes.AsSpan(pos, (int)length);
            pos += (int)length;
            Token(']');
            result.AddParsedRecord(key, name, type, length, data);
        }

        return result;
    }

    /// <summary>Observes the policy entry or reports unresolved policy directives.</summary>
    /// <param name="key">The registry key.</param>
    /// <param name="name">The registry value name.</param>
    /// <returns>The policy observation.</returns>
    public PolicyObservation Observe(string key, string name)
    {
        if (string.IsNullOrWhiteSpace(key) || name is null || MalformedIdentity(key) || MalformedIdentity(name))
        {
            return new(Display: "Unknown — malformed registry policy identity", Known: false);
        }

        if (this.uncertainKeys.Any(k => key.Equals(k, StringComparison.OrdinalIgnoreCase) || key.StartsWith(k + "\\", StringComparison.OrdinalIgnoreCase)))
        {
            return new("Unknown — policy directive requires reconciliation", Known: false);
        }

        return this.values.TryGetValue(Identity(key, name), out var value) ? value : new("Not configured", Known: true);
    }

    private static uint ReadNumber(byte[] bytes, ref int position)
    {
        if (position < 0 || position > bytes.Length - 4)
        {
            throw new InvalidDataException("Truncated Registry.pol.");
        }

        var number = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(position, 4));
        position += 4;
        return number;
    }

    private static string ReadField(byte[] bytes, ref int position)
    {
        int start = position;
        while (true)
        {
            if (position < 0 || bytes.Length - position < 2)
            {
                throw new InvalidDataException("Truncated Registry.pol.");
            }

            if (bytes[position] == 0 && bytes[position + 1] == 0)
            {
                break;
            }

            position += 2;
            if (position - start > 65536)
            {
                throw new InvalidDataException("Oversized policy field.");
            }
        }

        string value;
        try
        {
            value = Utf16.GetString(bytes, start, position - start);
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("Malformed registry policy UTF-16 field.", ex);
        }

        position += 2;
        return value;
    }

    private static bool MalformedIdentity(string value)
    {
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

    private static string DecodeString(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2 || data.Length % 2 != 0 || data[^1] != 0 || data[^2] != 0)
        {
            throw new InvalidDataException("Malformed policy string.");
        }

        string value;
        try
        {
            value = Utf16.GetString(data[..^2]);
        }
        catch (DecoderFallbackException ex)
        {
            throw new InvalidDataException("Malformed registry policy UTF-16 data.", ex);
        }

        if (value.Contains('\0', StringComparison.Ordinal))
        {
            throw new InvalidDataException("Embedded NUL in policy string.");
        }

        return value;
    }

    private static string Identity(string key, string name) => key + "\0" + name;

    private void AddParsedRecord(string key, string name, uint type, uint length, ReadOnlySpan<byte> data)
    {
        if (string.IsNullOrWhiteSpace(key) || MalformedIdentity(key) || MalformedIdentity(name))
        {
            throw new InvalidDataException("Malformed registry policy identity.");
        }

        this.RecordCount++;
        if (type == 0 && name.Length == 0 && length == 0)
        {
            return;
        }

        if (name.StartsWith("**del.", StringComparison.OrdinalIgnoreCase) && name.Length > 6)
        {
            this.Add(key, name[6..], new("Explicit deletion directive", Known: false));
            return;
        }

        if (name.StartsWith("**", StringComparison.Ordinal))
        {
            this.uncertainKeys.Add(key);
            return;
        }

        PolicyObservation observation = type switch
        {
            4 when length == 4 => new("DWORD:" + BinaryPrimitives.ReadUInt32LittleEndian(data).ToString(CultureInfo.InvariantCulture), Known: true),
            11 when length == 8 => new("QWORD:" + BinaryPrimitives.ReadUInt64LittleEndian(data).ToString(CultureInfo.InvariantCulture), Known: true),
            1 or 2 => new((type == 1 ? "SZ:" : "EXSZ:") + DecodeString(data), Known: true),
            3 => new("BINARY:" + Convert.ToHexString(data), Known: true),
            7 => new("Unknown — multi-string policy not qualified", Known: false),
            4 or 11 => throw new InvalidDataException("Incorrect numeric policy width."),
            _ => new("Unknown — unsupported policy type " + type.ToString(CultureInfo.InvariantCulture), Known: false),
        };
        this.Add(key, name, observation);
    }

    private void Add(string key, string name, PolicyObservation value)
    {
        if (!this.values.TryAdd(Identity(key, name), value))
        {
            this.values[Identity(key, name)] = new("Unknown — duplicate or conflicting policy records", Known: false);
        }
    }
}
