// <copyright file="LegacyRegistryPrior.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Xml;
using System.Xml.Linq;
using Hardening.Domain;

/// <summary>Inspects recorded legacy registry prior values and snapshots.</summary>
public static class LegacyRegistryPrior
{
    private static readonly string[] PolicyPrefixes = { "DWORD:", "QWORD:", "SZ:", "EXSZ:", "MULTISZ:", "BINARY:" };
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/powershell/2004/04";

    /// <summary>Inspects registry prior records in the supplied legacy state.</summary>
    /// <param name="input">The legacy state input stream.</param>
    /// <param name="catalog">The catalog used to identify entries.</param>
    /// <returns>The registry prior inspection results.</returns>
    public static IReadOnlyList<RegistryPrior> Inspect(Stream input, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(input);
        return InspectCore(input, catalog, typed: false);
    }

    /// <summary>Inspects registry prior records including supported typed snapshot data.</summary>
    /// <param name="input">The legacy state input stream.</param>
    /// <param name="catalog">The catalog used to identify entries.</param>
    /// <returns>The registry prior results with typed inspection information.</returns>
    public static IReadOnlyList<RegistryPrior> InspectTyped(Stream input, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(input);
        return InspectCore(input, catalog, typed: true);
    }

    private static System.Collections.ObjectModel.ReadOnlyCollection<RegistryPrior> InspectCore(Stream input, IReadOnlyList<CatalogEntry> catalog, bool typed)
    {
        using var memory = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = input.Read(buffer)) > 0)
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
        var document = XDocument.Load(reader);
        var managed = document.Root!.Element(Ns + "Obj")!.Element(Ns + "MS")!.Elements().Single(x => string.Equals((string?)x.Attribute("N"), "Managed", StringComparison.Ordinal)).Element(Ns + "DCT")!;
        var entries = catalog.ToDictionary(r => r.Id, StringComparer.Ordinal);
        var result = new List<RegistryPrior>();
        foreach (var record in managed.Elements())
        {
            var parts = record.Elements().ToArray();
            var id = parts[0].Value;
            var row = entries[id];
            if (!string.Equals(row.Kind, "Registry", StringComparison.Ordinal))
            {
                continue;
            }

            result.Add(InspectRegistryEntry(id, row, parts[1], typed));
        }

        return result.AsReadOnly();
    }

    private static RegistryPrior InspectRegistryEntry(string id, CatalogEntry row, XElement dictionary, bool typed)
    {
        var fields = ReadRegistryFields(dictionary);
        string Scalar(string name, string tag)
        {
            if (!fields.TryGetValue(name, out var value) || value.Name != Ns + tag || value.HasElements)
            {
                throw new InvalidDataException("Invalid scalar registry prior.");
            }

            return value.Value;
        }

        if (fields.Count != 4 || !string.Equals(Scalar("Kind", "S"), "Registry", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Invalid registry prior structure.");
        }

        bool hadPolicy = Scalar("HadPolicy", "B") switch
        {
            "true" => true,
            "false" => false,
            _ => throw new InvalidDataException("Invalid presence flag."),
        };
        string prior = Scalar("Prior", "S");
        if (!hadPolicy && !string.Equals(prior, "CLEAR", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Inconsistent absent policy.");
        }

        if (hadPolicy && !string.Equals(prior, "DELETE", StringComparison.Ordinal) &&
            !string.Equals(prior, "CLEAR", StringComparison.Ordinal) &&
            !PolicyPrefixes.Any(prefix => prior.StartsWith(prefix, StringComparison.Ordinal)))
        {
            throw new InvalidDataException("Unsupported registry prior.");
        }

        if (!fields.TryGetValue("Live", out var live))
        {
            throw new InvalidDataException("Missing live snapshot field.");
        }

        bool hasLive = live.Name == Ns + "Obj";
        if ((string.Equals(row.Scope, "Computer", StringComparison.Ordinal) && !hasLive) ||
            (string.Equals(row.Scope, "User", StringComparison.Ordinal) && (live.Name != Ns + "Nil" || live.HasElements)))
        {
            throw new InvalidDataException("Inconsistent live snapshot scope.");
        }

        // Raw policy values and snapshot presence are evidence, not restoration authority.
        bool inspected = false;
        if (typed)
        {
            prior = DecodeTypedPolicyPrior(prior, hadPolicy, out inspected);
        }

        return new(id, hadPolicy, prior, hasLive, typed && hasLive ? RegistrySnapshotDecoder.Decode(live) : null, inspected);
    }

    private static Dictionary<string, XElement> ReadRegistryFields(XElement dictionary)
    {
        var fields = new Dictionary<string, XElement>(StringComparer.Ordinal);
        var entries = LegacyXmlShape.RequireOne(dictionary.Elements(Ns + "DCT"), "Missing registry dictionary.");
        foreach (var element in entries.Elements())
        {
            var keyValue = element.Elements().ToArray();
            if (element.Name != Ns + "En" || keyValue.Length != 2 ||
                keyValue[0].Name != Ns + "S" || keyValue[0].HasElements ||
                !string.Equals((string?)keyValue[0].Attribute("N"), "Key", StringComparison.Ordinal) ||
                !string.Equals((string?)keyValue[1].Attribute("N"), "Value", StringComparison.Ordinal) ||
                !fields.TryAdd(keyValue[0].Value, keyValue[1]))
            {
                throw new InvalidDataException("Invalid registry prior field.");
            }
        }

        return fields;
    }

    private static string DecodeTypedPolicyPrior(string prior, bool hadPolicy, out bool inspected)
    {
        prior = RegistrySnapshotDecoder.DecodeString(prior);
        inspected = false;
        if (prior.StartsWith("DWORD:", StringComparison.Ordinal) || prior.StartsWith("QWORD:", StringComparison.Ordinal))
        {
            if (!RegistryPolicyScalar.TryUnsigned(prior[6..], prior.StartsWith("DWORD:", StringComparison.Ordinal) ? 32 : 64, out _))
            {
                throw new InvalidDataException("Invalid numeric registry policy prior.");
            }

            inspected = true;
        }
        else if (string.Equals(prior, "CLEAR", StringComparison.Ordinal))
        {
            inspected = !hadPolicy;
        }
        else if (string.Equals(prior, "DELETE", StringComparison.Ordinal))
        {
            inspected = true;
        }
        else if (prior.StartsWith("SZ:", StringComparison.Ordinal) || prior.StartsWith("EXSZ:", StringComparison.Ordinal))
        {
            inspected = true;
        }

        // LGPO MULTISZ/BINARY text encodings have not yet been independently qualified.
        return prior;
    }
}
