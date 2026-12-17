// <copyright file="SecurityExportChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using System.Text;
using Hardening.Domain;
using Hardening.Windows;

/// <summary>Contains checks for security export parser mapping and unknown values.</summary>
internal static class SecurityExportChecks
{
    /// <summary>Executes the checks for security export parser mapping and unknown values.</summary>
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

        var catalog = Catalog.LoadEmbedded();
        byte[] Encode(string text) => Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes(text)).ToArray();
        const string text = "[System Access]\r\nPasswordComplexity = 1\r\nClearTextPassword = 0\r\nAllowAdministratorLockout = 1\r\n";
        var result = SecurityExportReader.Parse(Encode(text), catalog);
        Check(result.Count == 11 && result.Values.Count(r => r.Known) == 3, "export eleven supported security controls with three observed Boolean values");
        Check(string.Equals(result["S003"].Display, "1", StringComparison.Ordinal) && string.Equals(result["S004"].Display, "0", StringComparison.Ordinal) && string.Equals(result["S009"].Display, "1", StringComparison.Ordinal), "export exact mapping");
        Check(!SecurityExportReader.Parse(Encode("[System Access]\r\n"), catalog).Values.Any(r => r.Known), "missing values unknown");
        Check(!SecurityExportReader.Parse(Encode(text.Replace("PasswordComplexity = 1", "PasswordComplexity = 2", StringComparison.Ordinal)), catalog)["S003"].Known, "invalid Boolean unknown");
        CheckExtendedSystemAccess(catalog, Encode, Check);

        void Reject(byte[] bytes, string label)
        {
            try
            {
                SecurityExportReader.Parse(bytes, catalog);
            }
            catch (Exception ex) when (ex is InvalidDataException or DecoderFallbackException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        Reject(Encoding.UTF8.GetBytes(text), "unsupported export encoding");
        Reject(Encode(text + "PasswordComplexity = 0"), "duplicate export setting");
        Reject(new byte[] { 255, 254, 0 }, "truncated export");
        Reject(new byte[] { 255, 254, 0, 216 }, "invalid UTF16");
        var actual = SecurityExportReader.Read(catalog);
        Console.WriteLine("READ-ONLY exported security known " + actual.Values.Count(r => r.Known).ToString(System.Globalization.CultureInfo.CurrentCulture) + "/11");
        return count;
    }

    /// <summary>Checks the explicitly supported system-access mappings and invalid numeric encodings.</summary>
    private static void CheckExtendedSystemAccess(
        IReadOnlyList<CatalogEntry> catalog,
        Func<string, byte[]> encode,
        Action<bool, string> check)
    {
        const string allValues = """
            [System Access]
            MaximumPasswordAge = -1
            MinimumPasswordAge = 1
            MinimumPasswordLength = 014
            PasswordHistorySize = 24
            PasswordComplexity = 1
            ClearTextPassword = 0
            LockoutBadCount = 5
            ResetLockoutCount = 15
            LockoutDuration = 15
            EnableGuestAccount = 0
            AllowAdministratorLockout = 1
            """;
        var all = SecurityExportReader.Parse(encode(allValues), catalog);
        check(all.Count == 11 && all.Values.All(result => result.Known), "all eleven system access security values observed");
        check(string.Equals(all["S001"].Display, "-1", StringComparison.Ordinal), "maximum password unlimited sentinel preserved");
        check(string.Equals(all["S002"].Display, "14", StringComparison.Ordinal), "minimum length normalized with leading zeros");
        bool customMapping = string.Equals(all["C004"].Display, "24", StringComparison.Ordinal) &&
            string.Equals(all["C005"].Display, "1", StringComparison.Ordinal);
        check(customMapping, "custom security numeric policy mapping");
        check(string.Equals(all["S008"].Display, "0", StringComparison.Ordinal), "guest account Boolean mapped");
        bool privilegeRightsExcluded = !SecurityExportReader.Supports(catalog.Single(row => string.Equals(row.Id, "S010", StringComparison.Ordinal)));
        check(privilegeRightsExcluded, "privilege rights remain outside export support");

        void CheckUnknown(string from, string to, string id, string label)
        {
            var invalid = SecurityExportReader.Parse(encode(allValues.Replace(from, to, StringComparison.Ordinal)), catalog);
            check(!invalid[id].Known, label);
        }

        CheckUnknown("MinimumPasswordLength = 014", "MinimumPasswordLength = -1", "S002", "negative minimum password length not reported known");
        CheckUnknown("MinimumPasswordLength = 014", "MinimumPasswordLength = 2147483648", "S002", "overflow minimum password length not reported known");
        CheckUnknown("EnableGuestAccount = 0", "EnableGuestAccount = 2", "S008", "invalid guest Boolean not reported known");
        CheckUnknown("LockoutDuration = 15", "LockoutDuration = 1,5", "S007", "localized decimal separator not silently accepted");
        CheckUnknown("PasswordHistorySize = 24", "PasswordHistorySize = +24", "C004", "unqualified plus sign not silently accepted");
    }
}