// <copyright file="ReadOnlyDisaStigXccdfPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Xml;
using System.Xml.Linq;

/// <summary>Bounded native C# parser for copied DISA Windows 11 XCCDF 1.1 source.</summary>
public static class ReadOnlyDisaStigXccdfPreview
{
    private const int MaxBytes = 4_000_000;
    private const int MaxElements = 50_000;
    private const int MaxRules = 1024;
    private const int MaxProfiles = 20;
    private const int MaxFieldCharacters = 16_384;
    private static readonly XNamespace Xccdf = string.Concat(Uri.UriSchemeHttp, "://checklists.nist.gov/xccdf/1.1");

    // These URI strings are registered XML identifiers, not transport endpoints.
    private static readonly string CciIdentifierSystem = string.Concat(Uri.UriSchemeHttp, "://cyber.mil/cci");
    private static readonly XNamespace DublinCore = "http://purl.org/dc/elements/1.1/";

    /// <summary>Parses untrusted bytes only, never follows XCCDF hrefs or accesses Windows policy.</summary>
    /// <param name="source">Copied XCCDF XML document, never a policy execution instruction.</param>
    /// <returns>Original V/SV rule IDs, checks, fixes and profile counts for review.</returns>
    public static DisaStigXccdfSnapshot Parse(ReadOnlyMemory<byte> source)
    {
        if (source.IsEmpty || source.Length > MaxBytes)
        {
            throw new InvalidDataException("DISA XCCDF source is empty or exceeds its byte limit.");
        }

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxBytes,
            MaxCharactersFromEntities = 0,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            XElement benchmark = ReadBenchmark(source, settings);
            if (benchmark.Elements(Xccdf + "version").Skip(1).Any() ||
                benchmark.Elements(Xccdf + "status").Skip(1).Any())
            {
                throw new InvalidDataException("Ambiguous DISA benchmark version or status.");
            }

            string version = RequiredText(benchmark.Element(Xccdf + "version"), "benchmark version");
            string? statusDate = (string?)benchmark.Element(Xccdf + "status")?.Attribute("date");
            if (statusDate is { Length: > 32 })
            {
                throw new InvalidDataException("Unbounded benchmark status date.");
            }

            List<DisaStigSourceRule> sourceRules = ReadRules(benchmark, out HashSet<string> vulnerabilityIds);
            if (sourceRules.Count == 0 ||
                benchmark.Descendants(Xccdf + "Rule").Count() != sourceRules.Count ||
                benchmark.Descendants(Xccdf + "Group").Count() != sourceRules.Count)
            {
                throw new InvalidDataException("Unreviewed or nested DISA source rule structure.");
            }

            List<DisaStigSourceProfile> profiles = ReadProfiles(benchmark, vulnerabilityIds);
            if (benchmark.Descendants(Xccdf + "select").Count() !=
                profiles.Sum(x => x.SelectedTrue + x.SelectedFalse))
            {
                throw new InvalidDataException("Unreviewed DISA source profile selection structure.");
            }

            return new("Microsoft_Windows_11_STIG", version, statusDate, new ReadOnlyCollection<DisaStigSourceRule>(sourceRules), new ReadOnlyCollection<DisaStigSourceProfile>(profiles));
        }
        catch (XmlException error)
        {
            throw new InvalidDataException("Malformed or unsafe DISA XCCDF XML.", error);
        }
    }

    /// <summary>Validates the bounded copied XCCDF root and original namespaces using the caller's fail-closed XML settings.</summary>
    private static XElement ReadBenchmark(ReadOnlyMemory<byte> source, XmlReaderSettings settings)
    {
        using var input = new MemoryStream(source.ToArray(), writable: false);
        using var reader = XmlReader.Create(input, settings);
        XDocument document = XDocument.Load(reader, LoadOptions.None);
        XElement benchmark = document.Root ??
            throw new InvalidDataException("Missing XCCDF Benchmark root.");
        if (benchmark.Name != Xccdf + "Benchmark" ||
            (string?)benchmark.Attribute("id") is not "Microsoft_Windows_11_STIG")
        {
            throw new InvalidDataException("Unexpected DISA Windows 11 XCCDF benchmark identity.");
        }

        int elementCount = 0;

        // Any retains bounded, lazy traversal and fails at the first unexpected namespace.
        if (benchmark.Descendants().Select(element => element.Name.NamespaceName)
            .Any(namespaceName => ++elementCount > MaxElements ||
                (!string.Equals(namespaceName, Xccdf.NamespaceName, StringComparison.Ordinal) &&
                 !string.Equals(namespaceName, DublinCore.NamespaceName, StringComparison.Ordinal))))
        {
            throw new InvalidDataException("Unrecognized namespace or oversized XCCDF document.");
        }

        return benchmark;
    }

    /// <summary>Reads only bounded, unique DISA source groups in their original source order.</summary>
    private static List<DisaStigSourceRule> ReadRules(
        XElement benchmark, out HashSet<string> vulnerabilityIds)
    {
        var sourceRules = new List<DisaStigSourceRule>();
        vulnerabilityIds = new HashSet<string>(StringComparer.Ordinal);
        var ruleIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (XElement group in benchmark.Elements(Xccdf + "Group"))
        {
            sourceRules.Add(ReadSourceRule(group, sourceRules.Count, vulnerabilityIds, ruleIds));
        }

        return sourceRules;
    }

    /// <summary>Preserves DISA vulnerability, rule, severity, reference and CCI admission for one copied group.</summary>
    private static DisaStigSourceRule ReadSourceRule(
        XElement group, int recordCount, HashSet<string> vulnerabilityIds, HashSet<string> ruleIds)
    {
        if (recordCount == MaxRules)
        {
            throw new InvalidDataException("Unbounded DISA rule population.");
        }

        string vulnerabilityId = (string?)group.Attribute("id") ??
            throw new InvalidDataException("Missing DISA V identifier.");
        XElement[] groupRules = group.Elements(Xccdf + "Rule").Take(2).ToArray();
        if (groupRules.Length != 1 ||
            vulnerabilityId.Length is <= 2 or > 40 ||
            !vulnerabilityId.StartsWith("V-", StringComparison.Ordinal) ||
            !vulnerabilityId.AsSpan(2).ToString().All(char.IsAsciiDigit) ||
            !vulnerabilityIds.Add(vulnerabilityId))
        {
            throw new InvalidDataException("Duplicate or malformed V identity or group rules.");
        }

        XElement rule = groupRules[0];
        RejectAmbiguousRuleFields(group, rule);
        string ruleId = (string?)rule.Attribute("id") ??
            throw new InvalidDataException("Missing DISA SV identifier.");
        string revisionPrefix = "SV-" + vulnerabilityId[2..] + "r";
        if (ruleId.Length > 96 ||
            ruleId.Length <= revisionPrefix.Length + 5 ||
            !ruleId.StartsWith(revisionPrefix, StringComparison.Ordinal) ||
            !ruleId.EndsWith("_rule", StringComparison.Ordinal) ||
            !ruleId[revisionPrefix.Length..^5].All(char.IsAsciiDigit) ||
            !ruleIds.Add(ruleId))
        {
            throw new InvalidDataException("Unqualified or duplicated DISA SV identity.");
        }

        string? severity = (string?)rule.Attribute("severity");
        if (severity is not ("high" or "medium" or "low"))
        {
            throw new InvalidDataException("Unexpected DISA source severity.");
        }

        XElement check = rule.Element(Xccdf + "check") ??
            throw new InvalidDataException("DISA source is missing check text.");
        RejectAmbiguousCheckContent(check);

        XElement[] checkRefs = check.Elements(Xccdf + "check-content-ref").Take(2).ToArray();
        if (checkRefs.Length > 1)
        {
            throw new InvalidDataException("Ambiguous DISA check-content reference.");
        }

        XElement? checkRef = checkRefs.FirstOrDefault();
        string[] cciIdentifiers = ReadCciIdentifiers(rule);
        return new(vulnerabilityId, ruleId, RequiredText(rule.Element(Xccdf + "version"), "rule version"), severity, RequiredText(rule.Element(Xccdf + "title"), "rule title"), RequiredText(check.Element(Xccdf + "check-content"), "check content"), RequiredText(rule.Element(Xccdf + "fixtext"), "fix text"))
        {
            SourceGroupTitle = OptionalText(group.Element(Xccdf + "title"), "group title"),
            SourceDescription = OptionalText(rule.Element(Xccdf + "description"), "rule description"),
            CheckReferenceHref = (string?)checkRef?.Attribute("href") ?? string.Empty,
            CheckReferenceName = (string?)checkRef?.Attribute("name") ?? string.Empty,
            FixReferenceId = (string?)rule.Element(Xccdf + "fixtext")?.Attribute("fixref") ?? string.Empty,
            CciIdentifiers = new ReadOnlyCollection<string>(cciIdentifiers),
        };
    }

    /// <summary>Rejects contradictory original titles, versions, fixes and checks.</summary>
    private static void RejectAmbiguousRuleFields(XElement group, XElement rule)
    {
        if (group.Elements(Xccdf + "title").Skip(1).Any() ||
            rule.Elements(Xccdf + "version").Skip(1).Any() ||
            rule.Elements(Xccdf + "title").Skip(1).Any() ||
            rule.Elements(Xccdf + "description").Skip(1).Any() ||
            rule.Elements(Xccdf + "fixtext").Skip(1).Any() ||
            rule.Elements(Xccdf + "check").Skip(1).Any())
        {
            throw new InvalidDataException("Ambiguous DISA rule, fix or check source fields.");
        }
    }

    /// <summary>Rejects contradictory checks rather than silently taking the first.</summary>
    private static void RejectAmbiguousCheckContent(XElement check)
    {
        if (check.Elements(Xccdf + "check-content").Skip(1).Any())
        {
            throw new InvalidDataException("Ambiguous DISA check-content fields.");
        }
    }

    /// <summary>Requires bounded, unique copied DISA CCI references without dereferencing any external link.</summary>
    private static string[] ReadCciIdentifiers(XElement rule)
    {
        // Unknown or substituted CCI systems must not silently erase source identifiers.
        XElement[] identifiers = rule.Elements(Xccdf + "ident").Take(17).ToArray();
        if (identifiers.Length > 16 ||
            identifiers.Any(x => !string.Equals((string?)x.Attribute("system"), CciIdentifierSystem, StringComparison.Ordinal)))
        {
            throw new InvalidDataException("Unqualified DISA CCI reference system or population.");
        }

        string[] cciIdentifiers = identifiers
            .Select(x => RequiredText(x, "CCI identifier")).ToArray();
        if (cciIdentifiers.Length > 16 ||
            cciIdentifiers.Any(x => x.Length is <= 4 or > 96 ||
                !x.StartsWith("CCI-", StringComparison.Ordinal) || !x[4..].All(char.IsAsciiDigit)) ||
            cciIdentifiers.Distinct(StringComparer.Ordinal).Count() != cciIdentifiers.Length)
        {
            throw new InvalidDataException("Unsupported DISA CCI identifier population.");
        }

        return cciIdentifiers;
    }

    /// <summary>Admits only bounded copied DISA profiles and exact selections without applying policy.</summary>
    private static List<DisaStigSourceProfile> ReadProfiles(
        XElement benchmark, HashSet<string> vulnerabilityIds)
    {
        var profiles = new List<DisaStigSourceProfile>();
        var observedProfiles = new HashSet<string>(StringComparer.Ordinal);
        foreach (XElement profile in benchmark.Elements(Xccdf + "Profile"))
        {
            if (profiles.Count == MaxProfiles)
            {
                throw new InvalidDataException("Unbounded DISA source profile count.");
            }

            string id = (string?)profile.Attribute("id") ??
                throw new InvalidDataException("Missing DISA profile identity.");
            if (id.Length is 0 or > 120 || !observedProfiles.Add(id))
            {
                throw new InvalidDataException("Duplicate or oversized DISA source profile identity.");
            }

            if (profile.Elements(Xccdf + "title").Skip(1).Any())
            {
                throw new InvalidDataException("Ambiguous DISA profile title.");
            }

            var selected = new HashSet<string>(StringComparer.Ordinal);
            int trueCount = 0;
            int falseCount = 0;
            var selectedIds = new List<string>();
            var excludedIds = new List<string>();
            foreach (XElement select in profile.Elements(Xccdf + "select"))
            {
                string? idref = (string?)select.Attribute("idref");
                string? state = (string?)select.Attribute("selected");
                if (idref is null || !vulnerabilityIds.Contains(idref) ||
                    !selected.Add(idref) || state is not ("true" or "false"))
                {
                    throw new InvalidDataException("Unresolved, duplicated or invalid DISA profile selection.");
                }

                if (string.Equals(state, "true", StringComparison.Ordinal))
                {
                    trueCount++;
                    selectedIds.Add(idref);
                }
                else
                {
                    falseCount++;
                    excludedIds.Add(idref);
                }
            }

            profiles.Add(new(id, trueCount, falseCount)
            {
                SourceTitle = OptionalText(profile.Element(Xccdf + "title"), "profile title"),
                SelectedVulnerabilityIds = new ReadOnlyCollection<string>(selectedIds),
                ExcludedVulnerabilityIds = new ReadOnlyCollection<string>(excludedIds),
            });
        }

        return profiles;
    }

    /// <summary>Reads a scalar optional source label without accepting nested XML semantics.</summary>
    private static string OptionalText(XElement? node, string field)
    {
        if (node is null)
        {
            return string.Empty;
        }

        if (node.HasElements)
        {
            throw new InvalidDataException("Nested XCCDF " + field + " text is not admitted.");
        }

        string text = node.Value.Trim();
        if (text.Length > MaxFieldCharacters)
        {
            throw new InvalidDataException("Oversized XCCDF " + field + " text.");
        }

        return text;
    }

    private static string RequiredText(XElement? node, string field)
    {
        if (node is null)
        {
            throw new InvalidDataException("Missing XCCDF " + field + ".");
        }

        if (node.HasElements)
        {
            throw new InvalidDataException("Nested XCCDF " + field + " text is not admitted.");
        }

        string text = node.Value.Trim();
        if (text.Length is 0 or > MaxFieldCharacters)
        {
            throw new InvalidDataException("Missing or oversized XCCDF " + field + ".");
        }

        return text;
    }
}
