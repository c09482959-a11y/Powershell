// <copyright file="LegacyComplexPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

/// <summary>Inspects supported complex prior records from legacy state data.</summary>
public static class LegacyComplexPrior
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/powershell/2004/04";

    /// <summary>Inspects complex prior records in the supplied state data.</summary>
    /// <param name="input">The legacy state bytes.</param>
    /// <param name="catalog">The catalog used to identify entries.</param>
    /// <returns>The complex prior inspection results.</returns>
    public static IReadOnlyList<ComplexPrior> Inspect(byte[] input, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.Length > 8_000_000)
        {
            throw new InvalidDataException("Oversized state.");
        }

        using var memory = new MemoryStream((byte[])input.Clone(), writable: false);
        _ = LegacyStateInspection.Inspect(memory, catalog);
        memory.Position = 0;
        using var reader = XmlReader.Create(memory, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4_000_000 });
        var doc = XDocument.Load(reader);
        var records = doc.Root!.Element(Ns + "Obj")!.Element(Ns + "MS")!.Elements().Single(x => string.Equals((string?)x.Attribute("N"), "Managed", StringComparison.Ordinal));
        var result = new List<ComplexPrior>();
        var byId = catalog.ToDictionary(r => r.Id, StringComparer.Ordinal);
        foreach (var (id, obj) in Dictionary(records))
        {
            var row = byId[id];
            if (id is not ("L002" or "L003") && !string.Equals(row.Kind, "Audit", StringComparison.Ordinal))
            {
                continue;
            }

            var fields = Dictionary(obj);
            var prior = Scalar(fields, "Prior");
            if (fields.Count != 3 || !string.Equals(Scalar(fields, "Kind"), row.Kind, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Invalid complex prior.");
            }

            if (string.Equals(id, "L002", StringComparison.Ordinal))
            {
                result.Add(ReadAdapters(id, prior, fields));
            }
            else if (string.Equals(id, "L003", StringComparison.Ordinal))
            {
                var marker = RegistrySnapshotDecoder.DecodeString(Scalar(fields, "Marker"));
                const string prefix = "\r\n255.255.255.255 wpad # ASD-Standalone-GUI-v2-";
                if (prior is not ("Present" or "Absent") || !marker.StartsWith(prefix, StringComparison.Ordinal) ||
                   !marker.EndsWith("\r\n", StringComparison.Ordinal) || marker.Length != prefix.Length + 34 ||
                   !Guid.TryParseExact(marker.Substring(prefix.Length, 32), "N", out var guid) || guid == Guid.Empty)
                {
                    throw new InvalidDataException("Invalid WPAD marker.");
                }

                result.Add(new(id, prior, Marker: marker));
            }
            else
            {
                result.Add(ReadAuditPrior(id, prior, fields, row));
            }
        }

        return result.AsReadOnly();
    }

    private static ComplexPrior ReadAuditPrior(string id, string prior, Dictionary<string, XElement> fields, CatalogEntry row)
    {
        if (prior is not ("0" or "1" or "2" or "3") || !fields.TryGetValue("AuditRow", out var audit) || audit.Name != Ns + "Obj")
        {
            throw new InvalidDataException("Invalid audit prior.");
        }

        var props = LegacyXmlShape.RequireOne(audit.Elements(Ns + "MS"), "Missing audit row.");
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var field in props.Elements())
        {
            if (field.Name != Ns + "S" || field.HasElements || !values.TryAdd((string?)field.Attribute("N") ?? string.Empty, field.Value))
            {
                throw new InvalidDataException("Invalid audit row property.");
            }
        }

        string[] names = { "Machine Name", "Policy Target", "Subcategory", "Subcategory GUID", "Inclusion Setting", "Exclusion Setting", "Setting Value" };
        if (values.Count != 7 || !names.All(values.ContainsKey) || !string.Equals(values["Policy Target"], "System", StringComparison.Ordinal) || values["Exclusion Setting"].Length != 0 ||
           !Guid.TryParse(values["Subcategory GUID"], out var actual) || actual != Guid.Parse(row.Key) || !string.Equals(values["Setting Value"], prior, StringComparison.Ordinal) ||
!string.Equals(values["Inclusion Setting"], prior switch { "0" => "No Auditing", "1" => "Success", "2" => "Failure", _ => "Success and Failure" }, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Audit prior identity or setting mismatch.");
        }

        return new(id, prior);
    }

    private static Dictionary<string, XElement> Dictionary(XElement obj)
    {
        if (obj.Name != Ns + "Obj")
        {
            throw new InvalidDataException("Expected dictionary object.");
        }

        var dct = LegacyXmlShape.RequireOne(obj.Elements(Ns + "DCT"), "Missing dictionary.");
        var result = new Dictionary<string, XElement>(StringComparer.Ordinal);
        foreach (var entry in dct.Elements())
        {
            var kv = entry.Elements().ToArray();
            if (entry.Name != Ns + "En" || kv.Length != 2 || kv[0].Name != Ns + "S" || kv[0].HasElements ||
!string.Equals((string?)kv[0].Attribute("N"), "Key", StringComparison.Ordinal) || !string.Equals((string?)kv[1].Attribute("N"), "Value", StringComparison.Ordinal) ||
               !result.TryAdd(kv[0].Value, kv[1]))
            {
                throw new InvalidDataException("Invalid dictionary entry.");
            }
        }

        return result;
    }

    private static ComplexPrior ReadAdapters(string id, string prior, Dictionary<string, XElement> fields)
    {
        if (!string.Equals(prior, "Adapter snapshot", StringComparison.Ordinal) ||
            !fields.TryGetValue("Adapters", out var container) || container.Name != Ns + "Obj")
        {
            throw new InvalidDataException("Invalid adapter capture.");
        }

        var list = LegacyXmlShape.RequireOne(container.Elements(Ns + "LST"), "Missing adapter list.");
        var adapters = new List<AdapterPrior>();
        var ids = new HashSet<Guid>();
        foreach (var element in list.Elements())
        {
            // Reject the 4097th adapter before growing the captured-state collection.
            if (adapters.Count >= 4096)
            {
                throw new InvalidDataException("Unsupported adapter population.");
            }

            var adapter = Dictionary(element);
            if (adapter.Count != 2 || !Guid.TryParse(Scalar(adapter, "Id"), out var guid) ||
                guid == Guid.Empty || !ids.Add(guid) ||
                !uint.TryParse(Scalar(adapter, "Option", "U32"), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var option) ||
                option > 2)
            {
                throw new InvalidDataException("Invalid adapter identity or prior.");
            }

            adapters.Add(new(guid, option));
        }

        if (adapters.Count == 0)
        {
            throw new InvalidDataException("Unsupported adapter population.");
        }

        return new(id, prior, adapters.AsReadOnly());
    }

    private static string Scalar(Dictionary<string, XElement> fields, string name, string tag = "S")
    {
        if (!fields.TryGetValue(name, out var value) || value.Name != Ns + tag || value.HasElements)
        {
            throw new InvalidDataException("Invalid scalar field.");
        }

        return value.Value;
    }
}
