// <copyright file="HostsObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Text;

/// <summary>Provides read-only observations of the supported WPAD hosts entry.</summary>
public static class HostsObservation
{
    /// <summary>Inspects hosts-file bytes for the supported WPAD entry.</summary>
    /// <param name="bytes">The hosts-file content.</param>
    /// <returns>The entry observation or an unknown result for unsupported or conflicting content.</returns>
    public static PolicyObservation Parse(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        if (bytes.Length > 2_000_000 || bytes.Contains((byte)0))
        {
            return new("Unknown - unsupported hosts encoding or size", Known: false);
        }

        string text;
        try
        {
            text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes).TrimStart('\uFEFF');
        }
        catch (DecoderFallbackException)
        {
            return new("Unknown - invalid hosts encoding", Known: false);
        }

        bool present = false;
        foreach (var line in text.Split('\n'))
        {
            var data = line.Split('#', 2)[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (data.Length < 2 || !data.Skip(1).Contains("wpad", StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.Equals(data[0], "255.255.255.255", StringComparison.Ordinal))
            {
                return new("Unknown - conflicting WPAD entry", Known: false);
            }

            present = true;
        }

        return new(present ? "WPAD entry present" : "WPAD entry absent", Known: true);
    }

    /// <summary>Reads and inspects the system hosts file without modifying it.</summary>
    /// <returns>The WPAD entry observation.</returns>
    public static PolicyObservation Read()
    {
        try
        {
            var path = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > 2_000_000)
            {
                return new("Unknown - oversized hosts file", Known: false);
            }

            var bytes = new byte[(int)stream.Length];
            stream.ReadExactly(bytes);
            return stream.ReadByte() == -1 ? Parse(bytes) : new("Unknown - hosts file changed", Known: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return new("Unknown - hosts file unreadable", Known: false);
        }
    }
}