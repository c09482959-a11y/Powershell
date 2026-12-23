// <copyright file="ReadOnlyWdacXmlPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Linq;

/// <summary>Safe bounded parser for the native WDAC SiPolicy XML input format.</summary>
public static class ReadOnlyWdacXmlPreview
{
    private const int MaxSourceBytes = 1_000_000;
    private const int MaxElements = 4096;
    private const int MaxIndexedFileRules = 1024;
    private const int MaxSignerDefinitions = 1024;
    private const int MaxSignerReferences = 1024;
    private const int MaxCopiedOptions = 1024;
    private const int MaxCopiedOptionText = 256;
    private const string NamespaceUri = "urn:schemas-microsoft-com:sipolicy";

    /// <summary>Inspects a copied XML source; never opens live policy files or changes Windows.</summary>
    /// <param name="source">Untrusted user-supplied XML bytes, never executable policy.</param>
    /// <returns>Bounded source-only candidate. No applicability or policy authority.</returns>
    public static ReadOnlyWdacXmlCandidate Parse(ReadOnlyMemory<byte> source)
    {
        if (source.IsEmpty || source.Length > MaxSourceBytes)
        {
            throw new InvalidDataException("WDAC XML source has an invalid length.");
        }

        using var bytes = new MemoryStream(source.ToArray(), writable: false);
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
            using var reader = XmlReader.Create(bytes, settings);
            XDocument document = XDocument.Load(reader, LoadOptions.None);
            XNamespace ns = NamespaceUri;
            XElement root = document.Root
                ?? throw new InvalidDataException("WDAC XML source has no root element.");
            if (root.Name != ns + "SiPolicy")
            {
                throw new InvalidDataException("WDAC XML is not an SiPolicy source.");
            }

            var nodes = root.Descendants().ToArray();
            if (nodes.Length > MaxElements ||
                nodes.Any(x => string.Equals(x.Name.NamespaceName, "http://www.w3.org/2001/XInclude", StringComparison.Ordinal)))
            {
                throw new InvalidDataException("WDAC XML exceeds source limits or contains an inclusion.");
            }

            string? policyId = ReadGuid(root, ns + "PolicyID");
            string? basePolicyId = ReadGuid(root, ns + "BasePolicyID");
            string? version = ReadVersion(root, ns + "VersionEx");
            XElement? fileRules = SingleOptional(root, ns + "FileRules");
            XElement? signers = SingleOptional(root, ns + "Signers");
            XElement? rules = SingleOptional(root, ns + "Rules");
            IReadOnlyList<WdacFileRuleSourceEntry> entries = ReadFileRuleEntries(fileRules, ns);
            var signerInventory = ReadSignerSourceInventory(signers, root, ns);
            ReadOnlyCollection<WdacRuleOptionSourceEntry> copiedOptions = ReadRuleOptionEntries(rules, ns);
            return new(policyId, basePolicyId, version, Count(fileRules, ns + "Allow"), Count(fileRules, ns + "Deny"), Count(fileRules, ns + "FileAttrib"), Count(signers, ns + "Signer"), copiedOptions.Count)
            {
                SourceFileRules = entries,
                SourceSignerDefinitions = signerInventory.Definitions,
                SourceSignerReferences = signerInventory.References,
                SourceRuleOptions = copiedOptions,
            };
        }
        catch (XmlException ex)
        {
            throw new InvalidDataException("Malformed or unsafe WDAC XML source.", ex);
        }
    }

    private static ReadOnlyCollection<WdacFileRuleSourceEntry> ReadFileRuleEntries(
        XElement? source, XNamespace ns)
    {
        var entries = new List<WdacFileRuleSourceEntry>();
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (source is null)
        {
            return new ReadOnlyCollection<WdacFileRuleSourceEntry>(entries);
        }

        foreach (XElement element in source.Elements())
        {
            string kind = element.Name.LocalName;
            if (element.Name != ns + "Allow" && element.Name != ns + "Deny" &&
                element.Name != ns + "FileAttrib")
            {
                // Other copied-source schema elements are not interpreted as validated rules.
                continue;
            }

            string? id = (string?)element.Attribute("ID");
            if (id is null || id.Length is < 1 or > 128 ||
                !id.All(ch => ch is (>= 'A' and <= 'Z') or
                    (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-' or '.') ||
                !ids.Add(id) || entries.Count >= MaxIndexedFileRules)
            {
                throw new InvalidDataException("Missing, duplicate or unbounded WDAC copied file-rule ID.");
            }

            // Copy source XML only. Normalize ID case to avoid treating ASCII-only case changes as
            // distinct sources, but retain all other source attributes and child elements verbatim.
            // This is lexical evidence; XML semantic or signer equivalence is not established.
            var normalized = new XElement(element);
            normalized.SetAttributeValue("ID", id.ToUpperInvariant());
            string lexical = normalized.ToString(SaveOptions.DisableFormatting);
            string sourceHash = Convert.ToHexString(
                SHA256.HashData(Encoding.UTF8.GetBytes(lexical)));
            entries.Add(new(kind, id) { SourceXmlSha256 = sourceHash });
        }

        return new ReadOnlyCollection<WdacFileRuleSourceEntry>(entries);
    }

    private static (
        IReadOnlyList<WdacSignerSourceEntry> Definitions,
        IReadOnlyList<WdacSignerSourceReference> References)
        ReadSignerSourceInventory(XElement? signers, XElement root, XNamespace ns)
    {
        var definitions = new List<WdacSignerSourceEntry>();
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (signers is not null)
        {
            foreach (XElement signer in signers.Elements(ns + "Signer"))
            {
                string? id = (string?)signer.Attribute("ID");
                if (!IsSafeSignerSourceId(id) || !ids.Add(id!) ||
                    definitions.Count >= MaxSignerDefinitions)
                {
                    throw new InvalidDataException("Missing, duplicate or unbounded copied WDAC signer ID.");
                }

                definitions.Add(new(id!));
            }
        }

        // This is a source occurrence census only. It does not interpret allowed/denied
        // signer semantics, schema completeness, trust chains or effective Windows policy.
        var references = new List<WdacSignerSourceReference>();
        foreach (XElement node in root.Descendants())
        {
            if (node.Name.Namespace != ns)
            {
                continue;
            }

            XAttribute? attribute = node.Attribute("SignerId");
            if (attribute is null)
            {
                continue;
            }

            string id = attribute.Value;
            if (!IsSafeSignerSourceId(id) || references.Count >= MaxSignerReferences)
            {
                throw new InvalidDataException("Unsafe or unbounded copied WDAC SignerId reference.");
            }

            references.Add(new(node.Name.LocalName, id, ids.Contains(id)));
        }

        return (
            new ReadOnlyCollection<WdacSignerSourceEntry>(definitions),
            new ReadOnlyCollection<WdacSignerSourceReference>(references));
    }

    private static bool IsSafeSignerSourceId(string? value) =>
        value is { Length: >= 1 and <= 128 } &&
        value.All(ch => ch is (>= 'A' and <= 'Z') or
            (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-' or '.');

    private static ReadOnlyCollection<WdacRuleOptionSourceEntry> ReadRuleOptionEntries(
        XElement? rules, XNamespace ns)
    {
        var entries = new List<WdacRuleOptionSourceEntry>();
        var observed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (rules is null)
        {
            return new ReadOnlyCollection<WdacRuleOptionSourceEntry>(entries);
        }

        // The locally installed SiPolicy RuleType has a single Option child, and Rules
        // contains Rule elements only. This checks one bounded source-structure invariant;
        // it does NOT perform full XSD validation or authenticate policy provenance.
        if (rules.Elements().Any(x => x.Name != ns + "Rule"))
        {
            throw new InvalidDataException("Unrecognized copied WDAC Rules source structure.");
        }

        foreach (XElement rule in rules.Elements(ns + "Rule"))
        {
            XElement[] nested = rule.Elements(ns + "Option").Take(2).ToArray();
            if (nested.Length != 1 || rule.Elements().Count() != 1)
            {
                throw new InvalidDataException("Copied WDAC Rule source must have one Option element.");
            }

            foreach (XElement option in nested)
            {
                string copied = option.Value.Trim();
                if (string.IsNullOrWhiteSpace(copied) || copied.Length > MaxCopiedOptionText ||
                    entries.Count >= MaxCopiedOptions || option.HasElements ||
                    copied.Any(char.IsControl))
                {
                    throw new InvalidDataException("Invalid or unbounded copied WDAC rule option text.");
                }

                entries.Add(new(copied, entries.Count + 1, !observed.Add(copied)));
            }
        }

        return new ReadOnlyCollection<WdacRuleOptionSourceEntry>(entries);
    }

    private static XElement? SingleOptional(XElement root, XName name)
    {
        XElement[] matches = root.Elements(name).Take(2).ToArray();
        if (matches.Length > 1)
        {
            throw new InvalidDataException("Ambiguous duplicate WDAC source section.");
        }

        return matches.Length == 0 ? null : matches[0];
    }

    private static string? ReadGuid(XElement root, XName key)
    {
        XElement? element = SingleOptional(root, key);
        if (element is null)
        {
            return null;
        }

        string value = element.Value.Trim();
        if (value.Length > 64 || !Guid.TryParse(value, out Guid id) || id == Guid.Empty)
        {
            throw new InvalidDataException("Invalid WDAC source policy identity.");
        }

        return id.ToString("D", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static string? ReadVersion(XElement root, XName key)
    {
        XElement? element = SingleOptional(root, key);
        if (element is null)
        {
            return null;
        }

        string version = element.Value.Trim();
        if (version.Length > 64 || !System.Version.TryParse(version, out _))
        {
            throw new InvalidDataException("Invalid WDAC source version.");
        }

        return version;
    }

    private static int Count(XElement? source, XName key) =>
        source?.Elements(key).Count() ?? 0;
}
