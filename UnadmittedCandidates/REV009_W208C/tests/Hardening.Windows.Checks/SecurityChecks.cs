// <copyright file="SecurityChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using Hardening.Domain;
using Hardening.Windows;

/// <summary>Contains checks for security observation duration and rights representation.</summary>
internal static class SecurityChecks
{
    private static readonly string[] SortedInput = { "S-1-5-32-544", "S-1-5-19" };
    private static readonly string[] InvalidInput = { "bad" };
    private static readonly string[] DuplicateInput = { "S-1-5-19", "S-1-5-19" };

    /// <summary>Executes the checks for security observation duration and rights representation.</summary>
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

        Check(SecurityPolicyReader.Duration(86400, 86400, unlimitedMeansZero: true) == new PolicyObservation("1", Known: true), "password age conversion");
        Check(string.Equals(SecurityPolicyReader.Duration(900, 60, unlimitedMeansZero: false).Display, "15", StringComparison.Ordinal), "lockout duration conversion");
        Check(string.Equals(SecurityPolicyReader.Duration(uint.MaxValue, 60, unlimitedMeansZero: true).Display, "0", StringComparison.Ordinal), "indefinite duration mapping");
        Check(!SecurityPolicyReader.Duration(uint.MaxValue, 60, unlimitedMeansZero: false).Known, "unexpected unlimited duration");
        Check(!SecurityPolicyReader.Duration(61, 60, unlimitedMeansZero: false).Known, "nonintegral duration not rounded");
        Check(!SecurityPolicyReader.Duration(60, 0, unlimitedMeansZero: false).Known, "invalid unit");
        Check(SecurityPolicyReader.FormatRights(Array.Empty<string>()) == new PolicyObservation(string.Empty, Known: true), "empty assigned rights");
        Check(string.Equals(SecurityPolicyReader.FormatRights(SortedInput).Display, "*S-1-5-19,*S-1-5-32-544", StringComparison.Ordinal), "sorted SID values");
        Check(!SecurityPolicyReader.FormatRights(InvalidInput).Known, "invalid SID rejected");
        Check(!SecurityPolicyReader.FormatRights(DuplicateInput).Known, "duplicate SID rejected");
        var right = Catalog.LoadEmbedded().Single(r => string.Equals(r.Id, "S011", StringComparison.Ordinal));
        Check(PolicyComparison.Equal(right, "*S-1-5-19,*S-1-5-32-544", "*S-1-5-32-544,*S-1-5-19"), "rights SID order invariant");
        Check(!PolicyComparison.Equal(right, "*S-1-5-19,*S-1-5-19", "*S-1-5-19,*S-1-5-19"), "rights duplicate cannot match");
        Check(!PolicyComparison.Equal(right, "*S-1-05-19", "*S-1-05-19"), "rights noncanonical authority rejected");
        Check(!PolicyComparison.Equal(right, "S-1-5-19", "S-1-5-19"), "rights unstarred SID rejected");
        Check(!PolicyComparison.Equal(right, "*S-1-5-4294967296", "*S-1-5-4294967296"), "rights subauthority overflow rejected");
        Check(!PolicyComparison.Equal(right, "*S-1-5", "*S-1-5"), "rights missing subauthority rejected");
        var oversizedRights = new string('7', 65_537);
        Check(!PolicyComparison.Equal(right, oversizedRights, oversizedRights), "rights oversized assignments rejected");
        Check(string.Equals(SecurityPolicyReader.MaximumPasswordAge(uint.MaxValue).Display, "-1", StringComparison.Ordinal), "maximum password age INF sentinel");
        Check(string.Equals(SecurityPolicyReader.MaximumPasswordAge(86400).Display, "1", StringComparison.Ordinal), "finite password age");
        var rows = Catalog.LoadEmbedded().Where(r => string.Equals(r.Kind, "Security", StringComparison.Ordinal)).ToArray();
        var results = rows.Select(SecurityPolicyReader.Observe).ToArray();
        Console.WriteLine("READ-ONLY security known " + results.Count(r => r.Known).ToString(System.Globalization.CultureInfo.CurrentCulture) + "/" + rows.Length.ToString(System.Globalization.CultureInfo.CurrentCulture));
        Console.WriteLine("READ-ONLY assigned rights known " + rows.Zip(results).Count(x => string.Equals(x.First.Key, "Privilege Rights", StringComparison.Ordinal) && x.Second.Known).ToString(System.Globalization.CultureInfo.CurrentCulture));
        return count;
    }
}