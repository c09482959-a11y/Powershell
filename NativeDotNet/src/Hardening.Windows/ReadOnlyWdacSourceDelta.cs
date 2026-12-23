// <copyright file="ReadOnlyWdacSourceDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Fail-closed, read-only ID-based WDAC source comparison, never a deployment or simulation engine.</summary>
public static class ReadOnlyWdacSourceDelta
{
    private const int MaxIndexedRules = 1024;

    /// <summary>Compares copied rule IDs, kinds, and serialized-source fingerprints without interpreting effective semantics.</summary>
    /// <param name="previous">First copied policy source, already strictly parsed.</param>
    /// <param name="next">Second copied policy source, already strictly parsed.</param>
    /// <returns>Bounded source-only differences, not validated policy effects.</returns>
    public static WdacSourceDeltaPreview Compare(ReadOnlyWdacXmlCandidate previous, ReadOnlyWdacXmlCandidate next)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(next);
        Dictionary<string, WdacFileRuleSourceEntry> a = Index(previous);
        Dictionary<string, WdacFileRuleSourceEntry> b = Index(next);
        var result = new List<WdacSourceDeltaRow>();
        foreach (string id in a.Keys.Union(b.Keys, StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            bool foundA = a.TryGetValue(id, out WdacFileRuleSourceEntry? old);
            bool foundB = b.TryGetValue(id, out WdacFileRuleSourceEntry? current);
            string type = ClassifyDeltaType(foundA, foundB, old, current);
            result.Add(new(id, old?.Kind, current?.Kind, type));
        }

        return new(new ReadOnlyCollection<WdacSourceDeltaRow>(result), !string.Equals(previous.PolicyId, next.PolicyId, StringComparison.Ordinal), !string.Equals(previous.BasePolicyId, next.BasePolicyId, StringComparison.Ordinal), !string.Equals(previous.Version, next.Version, StringComparison.Ordinal));
    }

    private static Dictionary<string, WdacFileRuleSourceEntry> Index(ReadOnlyWdacXmlCandidate source)
    {
        if (source.MayApply || source.SourceIndependentlyVerified || source.EffectiveEnforcementKnown ||
            source.SourceFileRules is null || source.SourceFileRules.Count > MaxIndexedRules ||
            source.AllowRules < 0 || source.DenyRules < 0 || source.FileAttributes < 0 ||
            source.SourceFileRules.Count != source.AllowRules + source.DenyRules + source.FileAttributes)
        {
            throw new InvalidDataException("Invalid or unqualified copied WDAC file-rule inventory.");
        }

        var lookup = new Dictionary<string, WdacFileRuleSourceEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (WdacFileRuleSourceEntry? entry in source.SourceFileRules)
        {
            if (entry is null || entry.Kind is not ("Allow" or "Deny" or "FileAttrib") ||
                string.IsNullOrEmpty(entry.SourceId) || entry.SourceId.Length > 128 ||
                string.IsNullOrEmpty(entry.SourceXmlSha256) ||
                entry.SourceXmlSha256.Length != 64 ||
                !entry.SourceXmlSha256.All(Uri.IsHexDigit) ||
                !entry.SourceId.All(ch => ch is (>= 'A' and <= 'Z') or
                    (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-' or '.') ||
                !lookup.TryAdd(entry.SourceId, entry))
            {
                throw new InvalidDataException("Copied WDAC comparison source has an ambiguous file-rule identity.");
            }
        }

        return lookup;
    }

    /// <summary>Preserves file-rule ID, kind, and source-fingerprint comparison priority.</summary>
    private static string ClassifyDeltaType(
        bool foundA,
        bool foundB,
        WdacFileRuleSourceEntry? old,
        WdacFileRuleSourceEntry? current)
    {
        if (!foundA)
        {
            return "Added";
        }

        if (!foundB)
        {
            return "Removed";
        }

        if (!string.Equals(old!.Kind, current!.Kind, StringComparison.Ordinal))
        {
            return "KindChanged";
        }

        if (!string.Equals(old.SourceXmlSha256, current.SourceXmlSha256, StringComparison.Ordinal))
        {
            return "SourceXmlChanged";
        }

        return "SameSourceKind";
    }
}
