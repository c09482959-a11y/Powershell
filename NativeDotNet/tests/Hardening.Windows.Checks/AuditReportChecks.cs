// <copyright file="AuditReportChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows.Checks;

using Hardening.Domain;
using Hardening.Windows;

/// <summary>Contains checks for audit report parsing, reconciliation and incomplete observations.</summary>
internal static class AuditReportChecks
{
    /// <summary>Executes the checks for audit report parsing, reconciliation and incomplete observations.</summary>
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
        var audit = catalog.Where(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal)).ToArray();
        var first = audit[0]; var second = audit[1];
        const string header = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting\r\n";
        string Row(CatalogEntry r, string setting) => $"HOST,System,\"Audit, test\",{r.Key},{setting},\r\n";
        var text = header + string.Concat(audit.Select((r, i) => Row(r, i == 0 ? "Success" : "No Auditing")));
        var parsed = AuditReportReader.Parse(text, "host");
        Check(parsed.Count == 19 && string.Equals(parsed[Guid.Parse(first.Key)], "1", StringComparison.Ordinal), "GUID report parse and quoted CSV");
        void Reject(string s, string label)
        {
            try
            {
                AuditReportReader.Parse(s);
            }
            catch (InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }
            throw new InvalidOperationException("Accepted " + label);
        }
        Reject(text + Row(first, "Success"), "duplicate audit GUID");
        Reject(text.Replace("HOST,System", "HOST,User", StringComparison.Ordinal), "non-system audit report");
        Reject(text.Replace("No Auditing", "Other", StringComparison.Ordinal), "unqualified locale or value");
        Reject(text.Replace("Machine Name", "Machine", StringComparison.Ordinal), "unsupported report schema");
        count += CheckMalformedAuditIdentities(header, first.Key);
        try
        {
            AuditReportReader.Parse(text, "OTHER");
            throw new InvalidOperationException("Wrong host accepted");
        }
        catch (InvalidDataException)
        {
            Check(ok: true, "wrong report host rejected");
        }
        var native = audit.ToDictionary(r => r.Id, r => string.Equals(r.Id, first.Id, StringComparison.Ordinal) ? new PolicyObservation("1", Known: true) : new PolicyObservation(AuditReportReader.ZeroFlagMessage, Known: false), StringComparer.Ordinal);
        Check(AuditReportReader.Reconcile(catalog, native, parsed).Values.All(v => v.Known), "reconciled zero flags");
        native[second.Id] = new("Unknown - access denied", Known: false);
        Check(!AuditReportReader.Reconcile(catalog, native, parsed)[second.Id].Known, "query failure not substituted");
        native[first.Id] = new("2", Known: true);
        var conflict = AuditReportReader.Reconcile(catalog, native, parsed);
        Check(!conflict[first.Id].Known && !conflict[audit[2].Id].Known, "disagreement blocks fallback");
        native[first.Id] = new("1", Known: true);
        var incomplete = parsed.Where(p => p.Key != Guid.Parse(second.Key)).ToDictionary();
        Check(!AuditReportReader.Reconcile(catalog, native, incomplete)[audit[2].Id].Known, "incomplete report blocks fallback");
        var actual = AuditReportReader.Read(catalog);
        Console.WriteLine("READ-ONLY reconciled audit known " + actual.Values.Count(r => r.Known).ToString(System.Globalization.CultureInfo.CurrentCulture) + "/" + audit.Length.ToString(System.Globalization.CultureInfo.CurrentCulture));
        return count;
    }

    /// <summary>Confirms that malformed audit CSV identities cannot be used as valid source evidence.</summary>
    /// <param name="header">The qualified audit CSV header.</param>
    /// <param name="guid">An admitted audit subcategory identifier.</param>
    /// <returns>The number of rejected synthetic identity fixtures.</returns>
    private static int CheckMalformedAuditIdentities(string header, string guid)
    {
        int count = 0;
        foreach (var (machine, subcategory, label) in new (string, string, string)[]
        {
            ("HOST\u0000", "Audit", "audit CSV machine NUL"),
            ("HOST\u202E", "Audit", "audit CSV machine bidi"),
            ("HOST\u2028", "Audit", "audit CSV machine separator"),
            ("HOST", "Audit\u001F", "audit CSV subcategory control"),
            ("HOST", "Audit\u2066", "audit CSV subcategory bidi"),
            ("HOST", string.Empty, "audit CSV empty subcategory"),
        })
        {
            try
            {
                _ = AuditReportReader.Parse(header + machine + ",System," + subcategory + "," + guid + ",Success,\r\n");
            }
            catch (InvalidDataException)
            {
                count++;
                Console.WriteLine("PASS " + label);
                continue;
            }

            throw new InvalidOperationException("Malformed audit CSV identity accepted.");
        }

        return count;
    }
}