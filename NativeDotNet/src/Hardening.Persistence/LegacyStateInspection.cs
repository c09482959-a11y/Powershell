// <copyright file="LegacyStateInspection.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Collections.Frozen;

using System.Xml;
using System.Xml.Linq;

/// <summary>Provides inspection of the supported legacy state document structure.</summary>
public static class LegacyStateInspection
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/powershell/2004/04";

    /// <summary>Validates the supported legacy state header against the catalog.</summary>
    /// <param name="input">The legacy state input stream.</param>
    /// <param name="catalog">The catalog used during validation.</param>
    /// <returns>The inspected state header without restoration authority.</returns>
    public static LegacyStateHeader Inspect(Stream input, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(input);
        var (settings, verifiedCatalog) = ValidatedSettings(catalog);
        using var reader = XmlReader.Create(input, settings);
        var doc = XDocument.Load(reader, LoadOptions.None);
        LegacyXmlShape.ValidateDepth(doc);
        var fields = ReadFields(doc);

        string Scalar(string name, string tag)
        {
            if (!fields.TryGetValue(name, out var field) || field.Name != Ns + tag || field.HasElements)
            {
                throw new InvalidDataException("Invalid state property: " + name);
            }

            return field.Value;
        }

        if (fields.Count != 8 || !string.Equals(Scalar("Schema", "I32"), "1", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Unsupported state schema or property set.");
        }

        var hash = Scalar("CatalogHash", "S");
        if (!hash.Equals(Catalog.ExpectedHash, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Legacy catalog hash mismatch.");
        }

        var pending = Scalar("Pending", "B") switch { "true" => true, "false" => false, _ => throw new InvalidDataException("Invalid pending marker.") };
        var preset = Scalar("Preset", "S");
        var mode = Scalar("Mode", "S");
        if (preset is not ("Minimum" or "Medium" or "Maximal") || mode is not ("Minimum" or "Medium" or "Maximal" or "Custom"))
        {
            throw new InvalidDataException("Invalid selection mode.");
        }

        _ = Scalar("RunDir", "S"); // never follow or execute a path from state.
        var ids = verifiedCatalog.Select(row => row.Id).ToFrozenSet(StringComparer.Ordinal);
        XElement Container(string name, string tag)
        {
            if (!fields.TryGetValue(name, out var field) || field.Name != Ns + "Obj")
            {
                throw new InvalidDataException("Invalid state container: " + name);
            }

            return LegacyXmlShape.RequireOne(field.Elements(Ns + tag), "Unsupported state container: " + name);
        }

        var desired = ReadDesiredIds(Container("Desired", "LST"), ids);
        var managed = ReadManagedIds(Container("Managed", "DCT"), ids);

        // Nested prior values, ACLs and journal reconciliation remain unqualified.
        return new(1, hash, pending, preset, mode, desired.Count, managed.Count, Array.AsReadOnly(desired.Order(StringComparer.Ordinal).ToArray()), Array.AsReadOnly(managed.Order(StringComparer.Ordinal).ToArray()));
    }

    private static Dictionary<string, XElement> ReadFields(XDocument doc)
    {
        var root = doc.Root ?? throw new InvalidDataException("Missing state root.");
        if (root.Name != Ns + "Objs")
        {
            throw new InvalidDataException("Unsupported CLIXML root.");
        }

        var obj = LegacyXmlShape.RequireOne(root.Elements(), "Expected one state object.");
        if (obj.Name != Ns + "Obj")
        {
            throw new InvalidDataException("Expected one state object.");
        }

        var props = LegacyXmlShape.RequireOne(obj.Elements(Ns + "MS"), "Missing state properties.");
        var fields = new Dictionary<string, XElement>(StringComparer.Ordinal);
        foreach (var child in props.Elements())
        {
            var name = (string?)child.Attribute("N") ?? throw new InvalidDataException("Unnamed state property.");
            if (!fields.TryAdd(name, child))
            {
                throw new InvalidDataException("Duplicate state property.");
            }
        }

        return fields;
    }

    private static HashSet<string> ReadDesiredIds(XElement list, FrozenSet<string> admitted)
    {
        var desired = new HashSet<string>(StringComparer.Ordinal);
        foreach (var element in list.Elements())
        {
            if (element.Name != Ns + "S" || element.HasElements || !admitted.Contains(element.Value) || !desired.Add(element.Value))
            {
                throw new InvalidDataException("Invalid or duplicate desired control.");
            }
        }

        return desired;
    }

    private static HashSet<string> ReadManagedIds(XElement entries, FrozenSet<string> admitted)
    {
        var managed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in entries.Elements())
        {
            if (entry.Name != Ns + "En")
            {
                throw new InvalidDataException("Invalid managed dictionary entry.");
            }

            var parts = entry.Elements().ToArray();
            if (parts.Length != 2 || parts[0].Name != Ns + "S" || parts[0].HasElements ||
                !string.Equals((string?)parts[0].Attribute("N"), "Key", StringComparison.Ordinal) ||
                !admitted.Contains(parts[0].Value) || !managed.Add(parts[0].Value) ||
                !string.Equals((string?)parts[1].Attribute("N"), "Value", StringComparison.Ordinal) ||
                parts[1].Name != Ns + "Obj")
            {
                throw new InvalidDataException("Invalid managed record identity.");
            }
        }

        return managed;
    }

    /// <summary>Validates the catalog and returns bounded, DTD-disabled legacy XML reader settings.</summary>
    /// <param name="catalog">The complete, unambiguous reference catalog.</param>
    /// <returns>The qualified bounded XML reader settings.</returns>
    private static (XmlReaderSettings Settings, CatalogEntry[] VerifiedCatalog) ValidatedSettings(
        IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);

        var admittedCatalog = Catalog.LoadEmbedded();

        // Oversized or negative declared counts fail before enumerating.
        // Undersized catalogs still receive bounded identity validation so
        // null controls retain their established fail-closed diagnostic.
        int declaredCount = catalog.Count;
        if (declaredCount <= 0 || declaredCount > admittedCatalog.Count)
        {
            throw new InvalidDataException("Legacy state inspection requires the exact admitted embedded catalog.");
        }

        // Validate a bounded, single enumeration and reuse that admitted snapshot
        // for XML identity checks. A caller collection must not change the admitted
        // identities between validation and use.
        var snapshot = new CatalogEntry[admittedCatalog.Count];
        int index = 0;
        foreach (CatalogEntry row in catalog)
        {
            if (index >= snapshot.Length || row is null || string.IsNullOrWhiteSpace(row.Id))
            {
                throw new InvalidDataException("Invalid reference catalog identities.");
            }

            snapshot[index++] = row;
        }

        if (index != snapshot.Length || catalog.Count != snapshot.Length ||
            !snapshot.OrderBy(row => row.Id, StringComparer.Ordinal).SequenceEqual(
                admittedCatalog.OrderBy(row => row.Id, StringComparer.Ordinal)))
        {
            throw new InvalidDataException("Legacy state inspection requires the exact admitted embedded catalog.");
        }

        return (
            new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4_000_000, MaxCharactersFromEntities = 0 },
            snapshot);
    }
}
