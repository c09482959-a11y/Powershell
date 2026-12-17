// <copyright file="AuditHostsChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Text;
using Hardening.Domain;
using Hardening.Windows;

/// <summary>Contains checks for audit flag and hosts observation parsing fixtures.</summary>
internal static class AuditHostsChecks
{
    /// <summary>Executes the checks for audit flag and hosts observation parsing fixtures.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int passed = 0;
        void Check(bool ok, string name)
        {
            if (!ok)
            {
                throw new InvalidOperationException(name);
            }

            passed++;
            Console.WriteLine("PASS " + name);
        }

        foreach (uint f in new uint[] { 1, 2, 3 })
        {
            Check(string.Equals(AuditPolicyReader.Decode(f).Display, f.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal), "audit flags " + f);
        }

        Check(AuditPolicyReader.Decode(4) == new PolicyObservation("0", Known: true), "audit none");
        foreach (uint f in new uint[] { 0, 5, 7, 8, uint.MaxValue })
        {
            Check(!AuditPolicyReader.Decode(f).Known, "audit ambiguous " + f);
        }

        PolicyObservation H(string s) => HostsObservation.Parse(Encoding.UTF8.GetBytes(s));
        Check(string.Equals(H("127.0.0.1 localhost # wpad").Display, "WPAD entry absent", StringComparison.Ordinal), "hosts comment ignored");
        Check(string.Equals(H("255.255.255.255 WPAD\r\n").Display, "WPAD entry present", StringComparison.Ordinal), "hosts case insensitive");
        Check(!H("127.0.0.1 wpad\n255.255.255.255 wpad").Known, "hosts conflicting entry");
        Check(!HostsObservation.Parse(new byte[] { 0, 1 }).Known, "hosts NUL encoding");
        Check(!HostsObservation.Parse(new byte[] { 0xff }).Known, "hosts invalid UTF8");
        var rows = Catalog.LoadEmbedded().Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        var audit = rows.Select(AuditPolicyReader.Observe).ToArray();
        Console.WriteLine("READ-ONLY audit known " + audit.Count(r => r.Known).ToString(System.Globalization.CultureInfo.CurrentCulture) + "/" + rows.Length.ToString(System.Globalization.CultureInfo.CurrentCulture));
        Console.WriteLine("READ-ONLY WPAD known " + HostsObservation.Read().Known);
        return passed;
    }
}