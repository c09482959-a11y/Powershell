// <copyright file="ReadOnlyCodeIntegrityEventXmlPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Globalization;
using System.Xml;
using System.Xml.Linq;

/// <summary>
/// Summarizes only numeric event identifiers in bounded, copied Code Integrity XML.
/// This untrusted source never proves event authenticity, effective enforcement or compliance.
/// </summary>
public static class ReadOnlyCodeIntegrityEventXmlPreview
{
    private const int MaximumSourceBytes = 262144;
    private const int MaximumEvents = 32;
    private const int MaximumElements = 1024;

    /// <summary>Summarizes copied source event IDs, without querying or changing Windows.</summary>
    /// <param name="source">Copied XML, not a trusted live event log.</param>
    /// <returns>Only event IDs, counts and explicit Unknown enforcement.</returns>
    public static string Summarize(ReadOnlyMemory<byte> source)
    {
        IReadOnlyDictionary<int, int> counts = CountEventIds(source);
        return "Code Integrity copied event IDs: " +
            string.Join("; ", counts.Select(pair =>
                pair.Key.ToString(CultureInfo.InvariantCulture) + "=" +
                pair.Value.ToString(CultureInfo.InvariantCulture))) +
            " (source metadata only; authenticity, effective App Control enforcement and compliance Unknown).";
    }

    /// <summary>Returns immutable, bounded copied numeric event-ID counts, never authenticated live events.</summary>
    /// <param name="source">Untrusted copied XML bytes.</param>
    /// <returns>Sorted read-only event counts without EventData or personal metadata.</returns>
    public static IReadOnlyDictionary<int, int> CountEventIds(ReadOnlyMemory<byte> source) =>
        InspectSourceIdsAndNamespace(source).Counts;

    /// <summary>Inspects untrusted copied event IDs and their shared XML namespace, not event authenticity.</summary>
    /// <param name="source">Only bounded copied XML bytes.</param>
    /// <returns>Read-only counts and the shared event-entry namespace.</returns>
    internal static (IReadOnlyDictionary<int, int> Counts, string EventNamespace)
        InspectSourceIdsAndNamespace(ReadOnlyMemory<byte> source)
    {
        XDocument document = LoadBounded(source);
        XElement root = document.Root ??
            throw new InvalidDataException("Copied event source has no root.");

        if (root.Descendants().Take(MaximumElements + 1).Count() > MaximumElements)
        {
            throw new InvalidDataException("Copied event XML has too many elements.");
        }

        SortedDictionary<int, int> counts = CountEventIdentifiers(root);
        XElement firstEntry = root;
        if (!string.Equals(root.Name.LocalName, "Event", StringComparison.Ordinal))
        {
            firstEntry = root.Elements().First();
        }

        return (new System.Collections.ObjectModel.ReadOnlyDictionary<int, int>(counts),
            firstEntry.Name.NamespaceName);
    }

    private static XDocument LoadBounded(ReadOnlyMemory<byte> source)
    {
        if (source.IsEmpty || source.Length > MaximumSourceBytes)
        {
            throw new InvalidDataException("Copied Code Integrity XML must be bounded and nonempty.");
        }

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaximumSourceBytes,
            MaxCharactersFromEntities = 0,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };

        try
        {
            using var stream = new MemoryStream(source.ToArray(), writable: false);
            using var reader = XmlReader.Create(stream, settings);
            return XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException error)
        {
            throw new InvalidDataException("Malformed or unsafe copied Code Integrity XML.", error);
        }
    }

    private static SortedDictionary<int, int> CountEventIdentifiers(XElement root)
    {
        IEnumerable<XElement> entries;
        if (string.Equals(root.Name.LocalName, "Event", StringComparison.Ordinal))
        {
            entries = [root];
        }
        else if (root.Name == XName.Get("Events"))
        {
            entries = root.Elements();
        }
        else
        {
            throw new InvalidDataException("Unsupported copied event XML root.");
        }

        var counts = new SortedDictionary<int, int>();
        int records = 0;
        string? namespaceName = null;
        foreach (XElement entry in entries)
        {
            if (++records > MaximumEvents ||
                !string.Equals(entry.Name.LocalName, "Event", StringComparison.Ordinal) ||
                entry.Name.NamespaceName.Length is < 1 or > 128)
            {
                throw new InvalidDataException("Unsupported or excessive copied event entry.");
            }

            if (namespaceName is not null &&
                !string.Equals(namespaceName, entry.Name.NamespaceName, StringComparison.Ordinal))
            {
                throw new InvalidDataException("Mixed copied event XML namespaces.");
            }

            namespaceName = entry.Name.NamespaceName;
            int id = ReadEventIdentifier(entry);
            counts[id] = counts.TryGetValue(id, out int prior) ? prior + 1 : 1;
        }

        if (records == 0)
        {
            throw new InvalidDataException("Copied Code Integrity XML contains no event records.");
        }

        return counts;
    }

    private static int ReadEventIdentifier(XElement entry)
    {
        XNamespace ns = entry.Name.Namespace;
        XElement system = ExactlyOne(entry.Elements(ns + "System"));
        XElement provider = ExactlyOne(system.Elements(ns + "Provider"));
        XElement eventId = ExactlyOne(system.Elements(ns + "EventID"));
        XElement channel = ExactlyOne(system.Elements(ns + "Channel"));

        if (provider.HasElements || eventId.HasElements || channel.HasElements ||
            !string.Equals((string?)provider.Attribute("Name"), "Microsoft-Windows-CodeIntegrity", StringComparison.Ordinal) ||
            !string.Equals(channel.Value, "Microsoft-Windows-CodeIntegrity/Operational", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Copied Code Integrity provider, channel or metadata is ambiguous.");
        }

        string numeric = eventId.Value;
        if (numeric.Length is < 1 or > 5 ||
            numeric.Any(character => character is < '0' or > '9') ||
            !int.TryParse(numeric, NumberStyles.None, CultureInfo.InvariantCulture, out int id) ||
            id is < 1 or > 65535)
        {
            throw new InvalidDataException("Invalid copied Code Integrity event identity.");
        }

        return id;
    }

    private static XElement ExactlyOne(IEnumerable<XElement> elements)
    {
        XElement[] items = elements.Take(2).ToArray();
        if (items.Length != 1)
        {
            throw new InvalidDataException("Copied Code Integrity system metadata is missing or duplicated.");
        }

        return items[0];
    }
}
