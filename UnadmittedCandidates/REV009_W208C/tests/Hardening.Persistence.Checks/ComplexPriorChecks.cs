// <copyright file="ComplexPriorChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Text;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for typed adapter, marker and audit prior fixture decoding.</summary>
internal static class ComplexPriorChecks
{
    /// <summary>Executes the checks for typed adapter, marker and audit prior fixture decoding.</summary>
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

        string Pair(string key, string value, string tag = "S") => $"<En><S N=\"Key\">{key}</S><{tag} N=\"Value\">{value}</{tag}></En>";
        string Fixture(string id, string kind, string prior, string nested) => $"<Objs xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><Obj><MS><I32 N=\"Schema\">1</I32><S N=\"CatalogHash\">{Catalog.ExpectedHash}</S><B N=\"Pending\">true</B><S N=\"Preset\">Minimum</S><S N=\"Mode\">Custom</S><S N=\"RunDir\">fixture</S><Obj N=\"Desired\"><LST><S>{id}</S></LST></Obj><Obj N=\"Managed\"><DCT>{Pair(id, "<DCT>" + Pair("Kind", kind) + Pair("Prior", prior) + nested + "</DCT>", "Obj")}</DCT></Obj></MS></Obj></Objs>";
        ComplexPrior Read(string s) => LegacyComplexPrior.Inspect(Encoding.UTF8.GetBytes(s), catalog).Single();
        void Reject(string s, string label)
        {
            try
            {
                Read(s);
            }
            catch (InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new NotSupportedException("Accepted " + label);
        }

        const string guid = "70c92db5-861f-46d7-a905-6ab860db120a";
        string adapter = "<Obj><DCT>" + Pair("Id", guid) + Pair("Option", "2", "U32") + "</DCT></Obj>";
        string Net(string list) => Fixture("L002", "Local", "Adapter snapshot", Pair("Adapters", "<LST>" + list + "</LST>", "Obj"));
        Check(Read(Net(adapter)).Adapters!.Single() == new AdapterPrior(new Guid(0x70c92db5, 0x861f, 0x46d7, 0xa9, 0x05, 0x6a, 0xb8, 0x60, 0xdb, 0x12, 0x0a), 2), "typed adapter capture");
        Reject(Net(adapter + adapter), "duplicate adapter identity");
        Reject(Net(adapter.Replace(">2<", ">3<", StringComparison.Ordinal)), "invalid adapter option");
        Reject(Net(string.Empty), "empty adapter population");
        string Adapter(int number) => "<Obj><DCT>" + Pair("Id", new Guid(number, 0, 0, new byte[8]).ToString("D")) + Pair("Option", "2", "U32") + "</DCT></Obj>";
        var boundaryAdapters = string.Concat(Enumerable.Range(1, 4096).Select(Adapter));
        Check(Read(Net(boundaryAdapters)).Adapters?.Count == 4096, "maximum adapter population accepted");
        Reject(Net(boundaryAdapters + Adapter(4097)), "adapter population above maximum rejected");

        string marker = "_x000D__x000A_255.255.255.255 wpad # ASD-Standalone-GUI-v2-" + new Guid(0x70c92db5, 0x861f, 0x46d7, 0xa9, 0x05, 0x6a, 0xb8, 0x60, 0xdb, 0x12, 0x0a).ToString("N") + "_x000D__x000A_";
        string wpad = Fixture("L003", "Local", "Absent", Pair("Marker", marker));
        Check(Read(wpad).Marker!.StartsWith("\r\n255.255.255.255", StringComparison.Ordinal), "exact WPAD marker decoding");
        Reject(wpad.Replace("255.255.255.255", "127.0.0.1", StringComparison.Ordinal), "foreign WPAD marker rejected");
        Reject(wpad.Replace(">Absent<", ">Unknown<", StringComparison.Ordinal), "invalid WPAD prior");
        var row = catalog.First(r => string.Equals(r.Kind, "Audit", StringComparison.Ordinal));
        string Prop(string name, string value) => $"<S N=\"{name}\">{value}</S>";
        var audit = Fixture(row.Id, "Audit", "3", Pair("AuditRow", "<MS>" + Prop("Machine Name", "FIXTURE") + Prop("Policy Target", "System") + Prop("Subcategory", "Fixture") + Prop("Subcategory GUID", row.Key) + Prop("Inclusion Setting", "Success and Failure") + Prop("Exclusion Setting", string.Empty) + Prop("Setting Value", "3") + "</MS>", "Obj"));
        Check(string.Equals(Read(audit).Prior, "3", StringComparison.Ordinal), "audit prior GUID and numeric setting");
        Reject(audit.Replace(row.Key, guid, StringComparison.Ordinal), "wrong audit GUID rejected");
        Reject(audit.Replace("Success and Failure", "No Auditing", StringComparison.Ordinal), "inconsistent audit text rejected");
        Reject(audit.Replace(">System<", ">User<", StringComparison.Ordinal), "non-system audit prior rejected");
        return count;
    }
}