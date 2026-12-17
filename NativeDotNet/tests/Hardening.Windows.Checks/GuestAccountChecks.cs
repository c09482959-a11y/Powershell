// <copyright file="GuestAccountChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using Hardening.Windows;

/// <summary>Contains checks for guest account identity, scope and observation fixtures.</summary>
internal static class GuestAccountChecks
{
    /// <summary>Executes the checks for guest account identity, scope and observation fixtures.</summary>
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

        var guest = new AccountObservation("S-1-5-21-1-2-3-501", "HOST", Local: true, Disabled: true);
        Check(GuestAccountReader.Evaluate(new[] { guest }, "host") == new PolicyObservation("0", Known: true), "guest disabled by RID");
        Check(string.Equals(GuestAccountReader.Evaluate(new[] { guest with { Disabled = false } }, "HOST").Display, "1", StringComparison.Ordinal), "guest enabled by RID");
        Check(!GuestAccountReader.Evaluate(new[] { guest with { Domain = "OTHER" } }, "HOST").Known, "foreign guest ignored");
        Check(!GuestAccountReader.Evaluate(new[] { guest with { Local = false } }, "HOST").Known, "nonlocal guest ignored");
        Check(!GuestAccountReader.Evaluate(new[] { guest, guest }, "HOST").Known, "duplicate guest unknown");
        Check(!GuestAccountReader.Evaluate(new[] { guest with { Sid = "invalid" } }, "HOST").Known, "invalid local SID");
        Check(!GuestAccountReader.Evaluate(new[] { guest with { Sid = "S-1-5-21-1-2-3-500" } }, "HOST").Known, "administrator not guest");
        Console.WriteLine("READ-ONLY guest known " + GuestAccountReader.Read().Known);
        return count;
    }
}