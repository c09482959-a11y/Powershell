// <copyright file="Program.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

using System.Text;
using System.Xml;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Persistence.Checks;

if (args.Length > 0 && string.Equals(args[0], "--journal-process-fixture", StringComparison.Ordinal))
{
    Environment.ExitCode = JournalProcessChecks.Child(args);
    return;
}

var catalog = Catalog.LoadEmbedded();
string fixture = $"""
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">
<Obj RefId="0"><MS>
<I32 N="Schema">1</I32><S N="CatalogHash">{Catalog.ExpectedHash}</S>
<Obj N="Managed"><DCT><En><S N="Key">R001</S><Obj N="Value"><DCT /></Obj></En></DCT></Obj>
<B N="Pending">true</B><S N="Preset">Minimum</S><S N="Mode">Custom</S><S N="RunDir">fixture-only</S>
<Obj N="Desired"><LST><S>R001</S></LST></Obj>
</MS></Obj></Objs>
""";
LegacyStateHeader Inspect(string xml)
{
    using var s = new MemoryStream(Encoding.UTF8.GetBytes(xml));
    return LegacyStateInspection.Inspect(s, catalog);
}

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

void Reject(string xml, string name)
{
    try
    {
        Inspect(xml);
    }
    catch (Exception ex) when (ex is XmlException or InvalidDataException or InvalidOperationException)
    {
        Check(ok: true, name);
        return;
    }

    throw new NotSupportedException("Accepted " + name);
}

var h = Inspect(fixture);
Check(h.Pending && h.DesiredCount == 1 && h.ManagedCount == 1 && string.Equals(h.Mode, "Custom", StringComparison.Ordinal), "pending metadata preserved");
foreach (string alteredField in new[] { "Key", "Value", "Label" })
{
    var forged = catalog.ToArray();
    forged[0] = alteredField switch
    {
        "Key" => forged[0] with { Key = "untrusted registry path" },
        "Value" => forged[0] with { Value = "DWORD:2147483647" },
        _ => forged[0] with { Label = "Forged policy identity" },
    };
    try
    {
        using var input = new MemoryStream(Encoding.UTF8.GetBytes(fixture), writable: false);
        _ = LegacyStateInspection.Inspect(input, forged);
        throw new InvalidOperationException("Altered legacy inspection catalog accepted.");
    }
    catch (InvalidDataException)
    {
        Check(ok: true, name: "legacy inspection rejects forged " + alteredField);
    }
}

Check(!Inspect(fixture.Replace(">true<", ">false<", StringComparison.Ordinal)).Pending, "complete marker parsed");
Reject(fixture.Replace(Catalog.ExpectedHash, new string('0', 64), StringComparison.Ordinal), "catalog mismatch");
Reject(fixture.Replace("<S>R001</S>", "<S>R999</S>", StringComparison.Ordinal), "unknown desired ID");
Reject(fixture.Replace("<S>R001</S>", "<S>R001</S><S>R001</S>", StringComparison.Ordinal), "duplicate desired ID");
Reject(fixture.Replace("<I32 N=\"Schema\">1</I32>", "<I32 N=\"Schema\">2</I32>", StringComparison.Ordinal), "unknown schema");
Reject(fixture.Replace("<B N=\"Pending\">true</B>", "<S N=\"Pending\">true</S>", StringComparison.Ordinal), "wrong pending type");
Reject(fixture.Replace("<S N=\"Mode\">Custom</S>", "<S N=\"Mode\">Custom</S><S N=\"Mode\">Minimum</S>", StringComparison.Ordinal), "duplicate metadata");
Reject("<!DOCTYPE Objs [<!ENTITY x SYSTEM 'file:///C:/Windows/win.ini'>]>" + fixture, "external entity prohibited");
Check(Inspect(fixture.Replace("fixture-only", "untrusted-path", StringComparison.Ordinal)).Pending, "path never accessed");
Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {passed} synthetic metadata checks. No live state import or restoration."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalChecks.Run()} recovery journal contract checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {ScalarPriorChecks.Run()} scalar prior inspection checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalCodecChecks.Run()} journal codec checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {RegistryPriorChecks.Run()} registry prior metadata checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {TypedSnapshotChecks.Run()} typed snapshot checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {AuthenticatedJournalChecks.Run()} authenticated journal checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {RecoveryAssessmentChecks.Run()} recovery assessment checks."));

Check(h.DesiredIds.Count == 1 && string.Equals(h.DesiredIds[0], "R001", StringComparison.Ordinal), "copied selection IDs preserved");
Check(h.ManagedIds.Count == 1 && string.Equals(h.ManagedIds[0], "R001", StringComparison.Ordinal), "copied managed IDs preserved");
Console.WriteLine(new System.Resources.ResourceManager("Hardening.Persistence.Checks.Messages", typeof(Program).Assembly).GetString("MetadataSummary", System.Globalization.CultureInfo.InvariantCulture));
Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {ExploitXmlChecks.Run()} exploit XML checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalStoreChecks.Run()} journal store checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalProcessChecks.Run()} journal process checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalAnchorChecks.Run()} journal anchor checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {AnchoredStoreChecks.Run()} anchored store checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {JournalThreadChecks.Run()} journal thread checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {ComplexPriorChecks.Run()} complex prior checks."));

Console.WriteLine(string.Create(System.Globalization.CultureInfo.CurrentCulture, $"PASS {PriorReportChecks.Run()} prior report checks."));
