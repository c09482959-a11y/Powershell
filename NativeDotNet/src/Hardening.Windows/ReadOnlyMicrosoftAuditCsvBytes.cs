// <copyright file="ReadOnlyMicrosoftAuditCsvBytes.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Text;

/// <summary>Strict copied CSV decoding; no live auditpol access and no policy changes.</summary>
public static class ReadOnlyMicrosoftAuditCsvBytes
{
    private const int MaxBytes = 750000;
    private const int MaxCharacters = 250000;

    /// <summary>Decodes only strict UTF-8 or BOM-signalled UTF-16, then delegates to the bounded CSV parser.</summary>
    /// <param name="copied">Untrusted copied input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static MicrosoftGpoAuditPreview Parse(ReadOnlyMemory<byte> copied)
    {
        if (copied.IsEmpty || copied.Length > MaxBytes)
        {
            throw new InvalidDataException("Copied Microsoft audit CSV bytes are empty or oversized.");
        }

        ReadOnlySpan<byte> bytes = copied.Span;
        string text;
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            text = new UTF8Encoding(false, true).GetString(bytes[3..]);
        }
        else if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            text = new UnicodeEncoding(false, false, true).GetString(bytes[2..]);
        }
        else if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            text = new UnicodeEncoding(true, false, true).GetString(bytes[2..]);
        }
        else
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
        }

        if (text.Length is < 1 or > MaxCharacters || text.Contains('\0', StringComparison.Ordinal))
        {
            throw new InvalidDataException("Copied Microsoft audit CSV text is empty, binary or unbounded.");
        }

        return ReadOnlyMicrosoftGpoAuditPreview.Parse(text);
    }
}
