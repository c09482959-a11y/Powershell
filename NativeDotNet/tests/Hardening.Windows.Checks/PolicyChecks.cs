// <copyright file="PolicyChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Buffers.Binary;
using System.Text;
using Hardening.Domain;
using Hardening.Windows;

/// <summary>Contains checks for registry policy and security INF parser fixtures.</summary>
internal static class PolicyChecks
{
    /// <summary>Executes the checks for registry policy and security INF parser fixtures.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        void Reject(byte[] b, string label)
        {
            try
            {
                RegistryPolicy.Parse(b);
            }
            catch (Exception ex) when (ex is InvalidDataException or DecoderFallbackException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var bytes = Fixture(("Software\\Test", "A", 4, [255, 255, 255, 255]), ("Software\\Test", "B", 1, Encoding.Unicode.GetBytes("abc\0")), ("Software\\Test", "**del.C", 1, Encoding.Unicode.GetBytes(" \0")), ("Software\\Other", string.Empty, 0, Array.Empty<byte>()));
        var p = RegistryPolicy.Parse(bytes);
        Check(p.RecordCount == 4, "pol record count");
        Check(p.Observe("software\\test", "a") == new PolicyObservation("DWORD:4294967295", Known: true), "pol unsigned case insensitive");
        Check(string.Equals(p.Observe("Software\\Test", "B").Display, "SZ:abc", StringComparison.Ordinal), "pol string");
        Check(!p.Observe("Software\\Test", "C").Known, "explicit deletion is not inferred absence");
        Check(string.Equals(p.Observe("Software\\Test", "D").Display, "Not configured", StringComparison.Ordinal), "absent policy");
        Check(!RegistryPolicy.Parse(Fixture(("K", "**DeleteValues", 1, Encoding.Unicode.GetBytes("A\0")))).Observe("K", "A").Known, "unqualified directive");
        Check(!RegistryPolicy.Parse(Fixture(("K", "A", 4, new byte[4]), ("K", "a", 4, new byte[4]))).Observe("K", "A").Known, "conflicting duplicate");
        Reject(bytes[..^1], "truncated policy");
        Reject(new byte[8], "invalid signature");
        Reject(Fixture(("K", "A", 4, new byte[3])), "invalid DWORD width");
        Reject(Fixture(("K", "A", 1, "A\0"u8.ToArray())), "unterminated string");
        var inf = SecurityInf.Parse("[System Access]\nMaximumPasswordAge = 365\n[Privilege Rights]\nSeDenyInteractiveLogonRight =\n");
        Check(string.Equals(inf.Observe("System Access", "MaximumPasswordAge").Display, "365", StringComparison.Ordinal), "INF scalar");
        Check(inf.Observe("Privilege Rights", "SeDenyInteractiveLogonRight").Display.Length == 0, "INF explicit empty");
        Check(string.Equals(inf.Observe("Privilege Rights", "Missing").Display, "Not configured", StringComparison.Ordinal), "INF absent");
        Check(RejectDuplicateInf(), "INF duplicate");

        count += CheckMalformedInf();
        count += CheckMalformedInfLookups();
        count += CheckMalformedRegistryPolicy();

        var actual = new LocalPolicyReader();
        var registry = Catalog.LoadEmbedded().Where(r => string.Equals(r.Kind, "Registry", StringComparison.Ordinal)).ToArray();
        var observations = registry.Select(actual.Observe).ToArray();
        Console.WriteLine($"READ-ONLY native observation: {observations.Count(o => o.Known)}/{observations.Length} known; no policy writes.");
        return count;
    }

    /// <summary>Returns whether duplicate case-insensitive policy assignments are rejected.</summary>
    /// <returns>True only if the security INF parser rejects duplicate assignments.</returns>
    private static bool RejectDuplicateInf()
    {
        try
        {
            _ = SecurityInf.Parse(text: "[A]\nX=1\nx=2");
            return false;
        }
        catch (InvalidDataException)
        {
            return true;
        }
    }

    /// <summary>Rejects INF records with embedded NULs rather than classifying their fields as known policy.</summary>
    /// <returns>The number of synthetic NUL rejection checks performed.</returns>
    private static int CheckMalformedInf()
    {
        int count = 0;
        foreach (var (malformed, label) in new[]
        {
            ("[System Access]\0\nMaximumPasswordAge=365", "INF NUL in section"),
            ("[System Access]\nMaximumPasswordAge=365\0", "INF NUL in value"),
            ("[System Access]\nMaximumPassword\0Age=365", "INF NUL in name"),
            ("[System Access]\u0001\nMaximumPasswordAge=365", "INF control in section"),
            ("[System Access]\nMaximumPassword\u0002Age=365", "INF control in name"),
            ("[System Access]\nMaximumPasswordAge=365\u001F", "INF control in value"),
            ("[System Access]\u202E\nMaximumPasswordAge=365", "INF bidi format in section"),
            ("[System Access]\nMaximumPassword\u2066Age=365", "INF bidi format in name"),
            ("[System Access]\nMaximumPasswordAge=365\u200F", "INF bidi format in value"),
            ("[System Access]\nMaximumPassword\u2028Age=365", "INF line separator in name"),
            ("[System Access]\nMaximumPasswordAge=365\u2029", "INF paragraph separator in value"),
            ("[System Access]\n\uFEFFMaximumPasswordAge=365", "INF unexpected BOM"),
        })
        {
            try
            {
                _ = SecurityInf.Parse(text: malformed);
            }
            catch (InvalidDataException)
            {
                count++;
                Console.WriteLine("PASS " + label);
                continue;
            }

            throw new InvalidOperationException("Embedded NUL accepted.");
        }

        return count;
    }

    /// <summary>Keeps malformed security policy lookups distinct from known absence.</summary>
    /// <returns>The number of rejected security INF lookup observations.</returns>
    private static int CheckMalformedInfLookups()
    {
        var inf = SecurityInf.Parse("[System Access]\nMaximumPasswordAge=365");
        int count = 0;
        foreach (var (section, name, label) in new[]
        {
            ("System\u202E Access", "MaximumPasswordAge", "INF lookup bidi section"),
            ("System Access", "Maximum\u0000PasswordAge", "INF lookup NUL name"),
            ("System Access", "Maximum\u2066PasswordAge", "INF lookup bidi name"),
            (null, "MaximumPasswordAge", "INF lookup null section"),
            ("System Access", null, "INF lookup null name"),
        })
        {
            if (inf.Observe(section!, name!).Known)
            {
                throw new InvalidOperationException("Malformed INF lookup was reported as known.");
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        return count;
    }

    /// <summary>Rejects embedded format, bidi and control characters in registry policy identities.</summary>
    /// <returns>The number of rejected synthetic Registry.pol identities.</returns>
    private static int CheckMalformedRegistryPolicy()
    {
        int count = 0;
        foreach (var (key, name, label) in new[]
        {
            ("K\u0001", "A", "registry control in key"),
            ("K", "A\u001F", "registry control in name"),
            ("K\u202E", "A", "registry bidi marker in key"),
            ("K", "A\u2066", "registry bidi marker in name"),
            ("K\u2028", "A", "registry line separator in key"),
            ("K", "A\u2029", "registry paragraph separator in name"),
        })
        {
            try
            {
                _ = RegistryPolicy.Parse(Fixture((key, name, 4, new byte[4])));
            }
            catch (InvalidDataException)
            {
                count++;
                Console.WriteLine("PASS " + label);
                continue;
            }

            throw new InvalidOperationException("Malformed registry identity was accepted.");
        }

        return count;
    }

    private static byte[] Fixture(params (string Key, string Name, uint Type, byte[] Data)[] rows)
    {
        using var ms = new MemoryStream();
        ms.Write("PReg"u8.ToArray());
        Number(1);
        void Number(uint value)
        {
            var b = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(b, value);
            ms.Write(b);
        }

        void Text(string value) => ms.Write(Encoding.Unicode.GetBytes(value));
        foreach (var r in rows)
        {
            Text("[" + r.Key + "\0;" + r.Name + "\0;");
            Number(r.Type);
            Text(";");
            Number((uint)r.Data.Length);
            Text(";");
            ms.Write(r.Data);
            Text("]");
        }

        return ms.ToArray();
    }
}