// <copyright file="SecurityPolicyReader.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.Frozen;

using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;

/// <summary>Provides read-only observations of supported security policy settings.</summary>
public static class SecurityPolicyReader
{
    private static readonly FrozenDictionary<string, CatalogEntry> AdmittedSecurityById =
        Catalog.LoadEmbedded()
            .Where(row => string.Equals(row.Kind, "Security", StringComparison.Ordinal))
            .ToFrozenDictionary(row => row.Id, StringComparer.Ordinal);

    /// <summary>Interprets a reported policy duration using the supplied unit and unlimited-value convention.</summary>
    /// <param name="seconds">The reported duration in seconds.</param>
    /// <param name="unit">The number of seconds in the output unit.</param>
    /// <param name="unlimitedMeansZero">Whether unlimited is represented by zero.</param>
    /// <returns>The duration observation or an unknown result.</returns>
    public static PolicyObservation Duration(uint seconds, uint unit, bool unlimitedMeansZero)
    {
        if (unit == 0)
        {
            return Unknown("invalid duration unit");
        }

        if (seconds == uint.MaxValue)
        {
            return unlimitedMeansZero ? Numeric(0) : Unknown("unlimited duration requires reconciliation");
        }

        return seconds % unit == 0 ? Numeric(seconds / unit) : Unknown("nonintegral policy duration");
    }

    /// <summary>Interprets the reported maximum password age.</summary>
    /// <param name="seconds">The reported duration in seconds.</param>
    /// <returns>The password age observation.</returns>
    public static PolicyObservation MaximumPasswordAge(uint seconds) => seconds == uint.MaxValue ? new("-1", Known: true) : Duration(seconds, 86400, unlimitedMeansZero: false);

    /// <summary>Formats the supplied security principal identifiers for a rights observation.</summary>
    /// <param name="sids">The reported identifiers.</param>
    /// <returns>The formatted observation or an unknown result for invalid input.</returns>
    public static PolicyObservation FormatRights(IEnumerable<string?> sids)
    {
        ArgumentNullException.ThrowIfNull(sids);
        const int maxAssignedSids = 4096;
        const int maxResultLength = 65536;
        var values = new SortedSet<string>(StringComparer.Ordinal);
        int estimatedLength = 0;
        try
        {
            foreach (string? sid in sids)
            {
                if (values.Count >= maxAssignedSids)
                {
                    return Unknown("oversized rights population");
                }

                if (sid is null || sid.Length > 256 || !sid.StartsWith("S-1-", StringComparison.Ordinal))
                {
                    return Unknown("invalid SID");
                }

                string canonical;
                try
                {
                    canonical = new SecurityIdentifier(sid).Value;
                }
                catch (ArgumentException)
                {
                    return Unknown("invalid SID");
                }

                if (!values.Add(canonical))
                {
                    return Unknown("duplicate SID");
                }

                estimatedLength += canonical.Length + 2;
                if (estimatedLength > maxResultLength)
                {
                    return Unknown("oversized rights output");
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            // An untrusted lazy provider must never emit partial effective-rights evidence.
            return Unknown("unavailable rights enumeration");
        }

        return new(string.Join(',', values.Select(s => "*" + s)), Known: true);
    }

    /// <summary>Reads a supported security catalog entry without modifying its setting.</summary>
    /// <param name="row">The catalog entry to observe.</param>
    /// <returns>The security policy observation.</returns>
    public static PolicyObservation Observe(CatalogEntry row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!string.Equals(row.Kind, "Security", StringComparison.Ordinal))
        {
            return Unknown("not a security control");
        }

        if (!string.Equals(row.Scope, "Computer", StringComparison.Ordinal))
        {
            return Unknown("unsupported security policy scope");
        }

        if (string.IsNullOrEmpty(row.Id) || !AdmittedSecurityById.TryGetValue(row.Id, out var admitted) || !Equals(row, admitted))
        {
            return Unknown("unadmitted security control");
        }

        if (string.Equals(row.Key, "Privilege Rights", StringComparison.Ordinal))
        {
            return ReadRight(row.Name);
        }

        if (!string.Equals(row.Key, "System Access", StringComparison.Ordinal))
        {
            return Unknown("unsupported security section");
        }

        return row.Name switch
        {
            "MaximumPasswordAge" => ReadModal(0, 1, 86400, unlimitedMeansZero: true),
            "MinimumPasswordAge" => ReadModal(0, 2, 86400, unlimitedMeansZero: false),
            "MinimumPasswordLength" => ReadModal(0, 0, 1, unlimitedMeansZero: false),
            "PasswordHistorySize" => ReadModal(0, 4, 1, unlimitedMeansZero: false),
            "LockoutBadCount" => ReadModal(3, 2, 1, unlimitedMeansZero: false),
            "ResetLockoutCount" => ReadModal(3, 1, 60, unlimitedMeansZero: false),
            "LockoutDuration" => ReadModal(3, 0, 60, unlimitedMeansZero: true),
            "EnableGuestAccount" => GuestAccountReader.Read(),
            _ => Unknown("native security acquisition not implemented"),
        };
    }

    private static PolicyObservation ReadModal(uint level, int index, uint unit, bool unlimitedMeansZero)
    {
        nint buffer = nint.Zero;
        try
        {
            uint status = NetUserModalsGet(nint.Zero, level, out buffer);
            if (status != 0 || buffer == nint.Zero)
            {
                return Unknown("NetUserModalsGet error " + status.ToString(CultureInfo.InvariantCulture));
            }

            uint value = unchecked((uint)Marshal.ReadInt32(buffer, index * 4));
            if (level == 0 && index == 1)
            {
                return MaximumPasswordAge(value);
            }

            return unit == 1 ? Numeric(value) : Duration(value, unit, unlimitedMeansZero);
        }
        finally
        {
            if (buffer != nint.Zero)
            {
                _ = NetApiBufferFree(buffer);
            }
        }
    }

    private static PolicyObservation ReadRight(string right)
    {
        if (right.Length is < 1 or > 128 || !right.StartsWith("Se", StringComparison.Ordinal))
        {
            return Unknown("invalid user-right name");
        }

        var attributes = new LsaObjectAttributes { Length = (uint)Marshal.SizeOf<LsaObjectAttributes>() };
        nint handle = nint.Zero, buffer = nint.Zero, name = nint.Zero;
        try
        {
            uint status = LsaOpenPolicy(nint.Zero, ref attributes, 0x801, out handle);
            if (status != 0 || handle == nint.Zero)
            {
                return Unknown("LSA open error " + status.ToString("X8", CultureInfo.InvariantCulture));
            }

            name = Marshal.StringToHGlobalUni(right);
            var text = new LsaString { Length = checked((ushort)(right.Length * 2)), MaximumLength = checked((ushort)((right.Length + 1) * 2)), Buffer = name };
            status = LsaEnumerateAccountsWithUserRight(handle, ref text, out buffer, out uint count);
            if (status == 0x8000001A)
            {
                return new(string.Empty, Known: true);
            }

            if (status != 0 || count > 65536 || (count > 0 && buffer == nint.Zero))
            {
                return Unknown("LSA enumeration error " + status.ToString("X8", CultureInfo.InvariantCulture));
            }

            var sids = new List<string>();
            for (int i = 0; i < count; i++)
            {
                var sid = Marshal.ReadIntPtr(buffer, i * nint.Size);
                if (sid == nint.Zero || !IsValidSid(sid))
                {
                    return Unknown("invalid returned SID");
                }

                sids.Add(new SecurityIdentifier(sid).Value);
            }

            return FormatRights(sids);
        }
        finally
        {
            if (name != nint.Zero)
            {
                Marshal.FreeHGlobal(name);
            }

            if (buffer != nint.Zero)
            {
                _ = LsaFreeMemory(buffer);
            }

            if (handle != nint.Zero)
            {
                _ = LsaClose(handle);
            }
        }
    }

    private static PolicyObservation Unknown(string reason) => new("Unknown - " + reason, Known: false);

    private static PolicyObservation Numeric(uint value) => new(value.ToString(CultureInfo.InvariantCulture), Known: true);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint LsaOpenPolicy(nint systemName, ref LsaObjectAttributes attributes, uint desiredAccess, out nint policy);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint LsaEnumerateAccountsWithUserRight(nint policy, ref LsaString right, out nint buffer, out uint count);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint LsaClose(nint handle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint LsaFreeMemory(nint buffer);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("advapi32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsValidSid(nint sid);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("netapi32.dll", ExactSpelling = true)]
    private static extern uint NetUserModalsGet(nint server, uint level, out nint buffer);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("netapi32.dll", ExactSpelling = true)]
    private static extern uint NetApiBufferFree(nint buffer);

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaObjectAttributes
    {
        public uint Length;
        public nint RootDirectory;
        public nint ObjectName;
        public uint Attributes;
        public nint SecurityDescriptor;
        public nint SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }
}
