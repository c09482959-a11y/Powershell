// <copyright file="PriorReportChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Security.Cryptography;
using System.Text;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for legacy prior report dispositions, source provenance and SID ambiguity.</summary>
internal static class PriorReportChecks
{
    /// <summary>Executes the checks for legacy prior report dispositions, source provenance and SID ambiguity.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        var catalog = Catalog.LoadEmbedded();
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        string Pair(string k, string v) => $"<En><S N=\"Key\">{k}</S><S N=\"Value\">{v}</S></En>";
        string Record(string id, string prior) => $"<En><S N=\"Key\">{id}</S><Obj N=\"Value\"><DCT>{Pair("Kind", "Security")}{Pair("Prior", prior)}</DCT></Obj></En>";
        string Fixture(string records) => $"<Objs xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj><MS><I32 N=\"Schema\">1</I32><S N=\"CatalogHash\">{Catalog.ExpectedHash}</S><B N=\"Pending\">true</B><S N=\"Preset\">Minimum</S><S N=\"Mode\">Custom</S><S N=\"RunDir\">fixture</S><Obj N=\"Desired\"><LST/></Obj><Obj N=\"Managed\"><DCT>{records}</DCT></Obj></MS></Obj></Objs>";
        LegacyPriorReport Read(string records) => LegacyPriorReport.Inspect(Encoding.UTF8.GetBytes(Fixture(records)), catalog);
        var xml = Fixture(Record("S010", "*S-1-5-32-544") + Record("S011", "Administrators") + Record("S014", string.Empty));
        var bytes = Encoding.UTF8.GetBytes(xml);
        var report = LegacyPriorReport.Inspect(bytes, catalog);
        Check(report.Items.Count == 3 && report.Items.Where(r => r.Inspected).Take(2).Count() == 1, "one disposition per managed ID");
        Check(string.Equals(report.SourceSha256, Convert.ToHexString(SHA256.HashData(bytes)), StringComparison.Ordinal), "exact source provenance");
        Check(report.Items.Single(r => string.Equals(r.Id, "S011", StringComparison.Ordinal)).Reason.Contains("principal", StringComparison.Ordinal), "named account unresolved");
        Check(report.Items.Single(r => string.Equals(r.Id, "S014", StringComparison.Ordinal)).Reason.Contains("absent", StringComparison.Ordinal), "empty ambiguity unresolved");
        Check(Read(Record("S010", "*S-1-5-32-544,*S-1-5-19")).Items.Single().Inspected, "distinct explicit SID list");
        Check(!Read(Record("S010", "*S-1-5-32-544,*S-1-5-32-0544")).Items.Single().Inspected, "duplicate canonical SID unresolved");
        Check(!Read(Record("S010", "*S-1-5-4294967296")).Items.Single().Inspected, "SID subauthority overflow unresolved");
        Check(!Read(Record("S010", "*S-1-281474976710656-1")).Items.Single().Inspected, "SID authority overflow unresolved");
        Check(!Read(Record("S010", "*S-1-5-32-544,")).Items.Single().Inspected, "empty SID member unresolved");
        Check(Read(Record("S001", "-1")).Items.Single().Inspected, "numeric sentinel preserved");
        return count;
    }
}