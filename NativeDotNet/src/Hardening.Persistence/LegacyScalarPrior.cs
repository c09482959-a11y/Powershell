// <copyright file="LegacyScalarPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

/// <summary>Inspects supported scalar prior records from legacy state data.</summary>
public static class LegacyScalarPrior
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/powershell/2004/04";

    /// <summary>Inspects scalar prior entries using the supplied catalog.</summary>
    /// <param name="input">The legacy state input stream.</param>
    /// <param name="catalog">The catalog used to identify entries.</param>
    /// <returns>The scalar prior inspection results.</returns>
    public static IReadOnlyList<ScalarPrior> Inspect(Stream input, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(input);
        using var memory = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (memory.Length + read > 8_000_000)
            {
                throw new InvalidDataException("Oversized state.");
            }

            memory.Write(buffer, 0, read);
        }

        memory.Position = 0;
        _ = LegacyStateInspection.Inspect(memory, catalog);
        memory.Position = 0;
        using var reader = XmlReader.Create(memory, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4_000_000 });
        var doc = XDocument.Load(reader);
        var records = doc.Root!.Element(Ns + "Obj")!.Element(Ns + "MS")!.Elements().Single(e => string.Equals((string?)e.Attribute("N"), "Managed", StringComparison.Ordinal)).Element(Ns + "DCT")!;
        var byId = catalog.ToDictionary(r => r.Id, StringComparer.Ordinal);
        var result = new List<ScalarPrior>();
        foreach (var entry in records.Elements())
        {
            var parts = entry.Elements().ToArray();
            var id = parts[0].Value;
            var row = byId[id];
            if (!string.Equals(row.Kind, "Security", StringComparison.Ordinal) && !string.Equals(id, "L001", StringComparison.Ordinal))
            {
                result.Add(new(id, PriorStatus.Deferred, Value: null));
                continue;
            }

            var dictionary = LegacyXmlShape.RequireOne(parts[1].Elements(Ns + "DCT"), "Missing prior dictionary.");
            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var item in dictionary.Elements())
            {
                var kv = item.Elements().ToArray();
                if (item.Name != Ns + "En" || kv.Length != 2 || kv[0].Name != Ns + "S" || kv[1].Name != Ns + "S" || kv.Any(x => x.HasElements) ||
!string.Equals((string?)kv[0].Attribute("N"), "Key", StringComparison.Ordinal) || !string.Equals((string?)kv[1].Attribute("N"), "Value", StringComparison.Ordinal) || !fields.TryAdd(kv[0].Value, kv[1].Value))
                {
                    throw new InvalidDataException("Invalid scalar prior dictionary.");
                }
            }

            if (fields.Count != 2 || !fields.TryGetValue("Kind", out var kind) ||
                !string.Equals(kind, row.Kind, StringComparison.Ordinal) || !fields.TryGetValue("Prior", out var value))
            {
                throw new InvalidDataException("Invalid scalar prior record.");
            }

            result.Add(InspectScalarValue(id, row, value));
        }

        return result.AsReadOnly();
    }

    private static ScalarPrior InspectScalarValue(string id, CatalogEntry row, string value)
    {
        if (string.Equals(id, "L001", StringComparison.Ordinal))
        {
            if (value is not ("Enabled" or "Disabled" or "DisabledWithPayloadRemoved" or "Absent"))
            {
                throw new InvalidDataException("Unsupported SMB prior.");
            }
        }
        else if (value.Length == 0)
        {
            return new(id, PriorStatus.EmptyOrAbsent, Value: null);
        }
        else if (string.Equals(row.Key, "System Access", StringComparison.Ordinal) && !int.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))
        {
            throw new InvalidDataException("Invalid security scalar.");
        }
        else if (string.Equals(row.Key, "Privilege Rights", StringComparison.Ordinal) && !SecurityPrincipalPrior.HasExplicitUniqueSids(value))
        {
            return new(id, PriorStatus.UnresolvedPrincipal, value);
        }

        // Explicit SID syntax is inspected; account existence and authorization remain unproved.
        return new(id, PriorStatus.ScalarInspected, value);
    }
}
