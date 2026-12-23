// <copyright file="ReadOnlyAppLockerXmlPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Xml;
using System.Xml.Linq;

/// <summary>Parses a bounded copied AppLocker XML document without querying or changing Windows.</summary>
public static class ReadOnlyAppLockerXmlPreview
{
    private const int MaxSourceBytes = 1_000_000;
    private const int MaxElements = 4096;
    private const int MaxRuleEntries = 1024;

    private static readonly HashSet<string> Categories =
        new(StringComparer.Ordinal) { "Exe", "Dll", "Msi", "Script", "Appx", "ManagedInstaller" };

    private static readonly HashSet<string> Modes =
        new(StringComparer.Ordinal) { "Enabled", "AuditOnly", "NotConfigured" };

    private static readonly HashSet<string> Kinds =
        new(StringComparer.Ordinal) { "FilePathRule", "FileHashRule", "FilePublisherRule" };

    /// <summary>Inspect XML bytes only; never execute source rule conditions or import policies.</summary>
    /// <param name="source">Untrusted copied AppLocker XML document.</param>
    /// <returns>Source collection counts with explicit unknown runtime enforcement.</returns>
    public static AppLockerXmlPreview Parse(ReadOnlyMemory<byte> source)
    {
        if (source.IsEmpty || source.Length > MaxSourceBytes)
        {
            throw new InvalidDataException("AppLocker source must be bounded, nonempty XML.");
        }

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxSourceBytes,
            MaxCharactersFromEntities = 0,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            using var buffer = new MemoryStream(source.ToArray(), writable: false);
            using var reader = XmlReader.Create(buffer, settings);
            XDocument document = XDocument.Load(reader, LoadOptions.None);
            XElement root = document.Root ??
                throw new InvalidDataException("AppLocker XML has no root element.");
            if (root.Name != XName.Get("AppLockerPolicy") ||
                (string?)root.Attribute("Version") is not "1")
            {
                throw new InvalidDataException("Unsupported AppLocker XML root or source version.");
            }

            int elements = 0;
            foreach (XElement element in root.Descendants())
            {
                if (++elements > MaxElements ||
                    element.Name.NamespaceName.Length != 0)
                {
                    throw new InvalidDataException("AppLocker source exceeds limits or uses a foreign namespace.");
                }
            }

            var collections = new List<AppLockerXmlCollectionPreview>();
            var copiedRules = new List<AppLockerXmlRuleSourceEntry>();
            int unreviewedPolicyExtensions = ReadCollections(root, collections, copiedRules);

            // The pinned upstream native implementation also represents an empty
            // copied policy as <AppLockerPolicy Version="1" />. Zero source collections
            // says nothing about installed AppLocker enforcement.
            return new("1", new ReadOnlyCollection<AppLockerXmlCollectionPreview>(collections), unreviewedPolicyExtensions)
            {
                SourceRules = new ReadOnlyCollection<AppLockerXmlRuleSourceEntry>(copiedRules),
            };
        }
        catch (XmlException error)
        {
            throw new InvalidDataException("Malformed or unsafe AppLocker XML.", error);
        }
    }

    /// <summary>Inventories the original bounded AppLocker source collections without granting enforcement authority.</summary>
    private static int ReadCollections(
        XElement root,
        List<AppLockerXmlCollectionPreview> collections,
        List<AppLockerXmlRuleSourceEntry> copiedRules)
    {
        var observedCategories = new HashSet<string>(StringComparer.Ordinal);
        var observedRuleIds = new HashSet<Guid>();
        int unreviewedPolicyExtensions = 0;
        foreach (XElement group in root.Elements())
        {
            if (group.Name == XName.Get("PolicyExtensions"))
            {
                if (++unreviewedPolicyExtensions > 1)
                {
                    throw new InvalidDataException("Ambiguous duplicate AppLocker policy extensions.");
                }

                // This known schema container is inventoried, not validated or applied.
                continue;
            }

            if (group.Name != XName.Get("RuleCollection"))
            {
                throw new InvalidDataException("Unsupported AppLocker source section.");
            }

            string? category = (string?)group.Attribute("Type");
            string? mode = (string?)group.Attribute("EnforcementMode");
            if (category is null || !Categories.Contains(category) ||
                !observedCategories.Add(category) || (mode is not null && !Modes.Contains(mode)))
            {
                throw new InvalidDataException("Unsupported or duplicate AppLocker source collection.");
            }

            (int allowed, int denied, int unreviewedExtensions) = ReadRuleCollection(group, category, copiedRules, observedRuleIds);
            collections.Add(new(category, mode ?? "Unspecified", allowed, denied, unreviewedExtensions));
        }

        return unreviewedPolicyExtensions;
    }

    /// <summary>Preserves the exact rule-kind, ID, action, extension, and count rejection sequence.</summary>
    private static (int Allowed, int Denied, int UnreviewedExtensions) ReadRuleCollection(
        XElement group, string category, List<AppLockerXmlRuleSourceEntry> copiedRules, HashSet<Guid> observedRuleIds)
    {
        int allowed = 0;
        int denied = 0;
        int unreviewedExtensions = 0;
        foreach (XElement rule in group.Elements())
        {
            if (string.Equals(rule.Name.LocalName, "RuleCollectionExtensions", StringComparison.Ordinal))
            {
                if (++unreviewedExtensions > 1)
                {
                    throw new InvalidDataException("Ambiguous duplicate AppLocker source extensions.");
                }

                // Preserve this known upstream metadata as explicitly unreviewed,
                // never as a validated rule condition, effective policy or deployment permission.
                continue;
            }

            if (!Kinds.Contains(rule.Name.LocalName))
            {
                throw new InvalidDataException("Unsupported AppLocker source rule kind.");
            }

            string? action = (string?)rule.Attribute("Action");
            string? id = (string?)rule.Attribute("Id");
            if (id is null || !Guid.TryParse(id, out Guid guid) ||
                guid == Guid.Empty || !observedRuleIds.Add(guid))
            {
                throw new InvalidDataException("Invalid or duplicate AppLocker source rule identity.");
            }

            if (string.Equals(action, "Allow", StringComparison.Ordinal))
            {
                allowed++;
            }
            else if (string.Equals(action, "Deny", StringComparison.Ordinal))
            {
                denied++;
            }
            else
            {
                throw new InvalidDataException("Unsupported AppLocker source rule action.");
            }

            if (copiedRules.Count >= MaxRuleEntries)
            {
                throw new InvalidDataException("AppLocker source has too many individually indexed rules.");
            }

            copiedRules.Add(new(category, rule.Name.LocalName, guid.ToString("D"), action!));
        }

        return (allowed, denied, unreviewedExtensions);
    }
}
