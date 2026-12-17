// <copyright file="RegistryNumericChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain.Checks;

using Hardening.Domain;

/// <summary>Contains checks for numeric registry comparison and width boundaries.</summary>
internal static class RegistryNumericChecks
{
    /// <summary>Executes the checks for numeric registry comparison and width boundaries.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        var row = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "R001", StringComparison.Ordinal));
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        Check(PolicyComparison.Equal(row, "DWORD:0x1", "DWORD:1"), "hex decimal DWORD equivalent");
        Check(PolicyComparison.Equal(row, "DWORD:0XFFFFFFFF", "DWORD:4294967295"), "DWORD maximum equivalent");
        Check(!PolicyComparison.Equal(row, "DWORD:4294967296", "DWORD:4294967296"), "overflow not equivalent");
        Check(!PolicyComparison.Equal(row, "DWORD:-1", "DWORD:4294967295"), "negative policy DWORD rejected");
        Check(!PolicyComparison.Equal(row, "DWORD:0x", "DWORD:0x"), "empty hexadecimal rejected");
        Check(!PolicyComparison.Equal(row, "DWORD: 1", "DWORD:1"), "whitespace not accepted");
        Check(!PolicyComparison.Equal(row, "DWORD:1", "SZ:1"), "different registry types not equivalent");
        var qwordRow = row with { Value = "QWORD:1" };
        Check(PolicyComparison.Equal(qwordRow, "QWORD:0x0000000000000001", "QWORD:1"), "QWORD hexadecimal and decimal equivalent");
        Check(PolicyComparison.Equal(qwordRow, "QWORD:0XFFFFFFFFFFFFFFFF", "QWORD:18446744073709551615"), "QWORD maximum equivalent");
        Check(!PolicyComparison.Equal(qwordRow, "QWORD:18446744073709551616", "QWORD:18446744073709551616"), "QWORD overflow cannot match");
        Check(!PolicyComparison.Equal(qwordRow, "QWORD:-1", "QWORD:18446744073709551615"), "QWORD negative representation rejected");
        Check(!PolicyComparison.Equal(qwordRow, "QWORD:0x", "QWORD:0x"), "QWORD hexadecimal without digits rejected");
        Check(!PolicyComparison.Equal(qwordRow, "QWORD: 1", "QWORD:1"), "QWORD numeric whitespace rejected");
        Check(!PolicyComparison.Equal(qwordRow, "QWORD:1", "DWORD:1"), "QWORD and DWORD never equivalent");
        Check(!PolicyComparison.Equal(qwordRow, "QWORD:1", "QWORD:2"), "distinct QWORD values differ");
        Check(string.Equals(PolicyComparison.Status(qwordRow, applicable: true, selected: true, policyKnown: true, policy: "QWORD:0x1", liveKnown: true, live: "QWORD:1"), "Configuration matches; effect not verified", StringComparison.Ordinal), "QWORD normalized selected comparison");
        Check(RegistryPolicyScalar.TryUnsigned("0xffffffffffffffff", 64, out var q) && q == ulong.MaxValue, "QWORD width preserved");
        Check(!RegistryPolicyScalar.TryUnsigned("18446744073709551616", 64, out _), "QWORD overflow");
        return count;
    }
}