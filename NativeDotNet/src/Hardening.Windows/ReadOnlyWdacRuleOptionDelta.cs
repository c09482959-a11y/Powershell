// <copyright file="ReadOnlyWdacRuleOptionDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Compares copied WDAC Rules/Rule/Option occurrences without interpreting their effects.</summary>
public static class ReadOnlyWdacRuleOptionDelta
{
    private const int MaxOptions = 1024;
    private const int MaxOptionTextLength = 256;

    /// <summary>Compares bounded copied XML option text/counts; never changes host policy.</summary>
    /// <param name="previous">Earlier strictly parsed copied policy candidate.</param>
    /// <param name="next">Later strictly parsed copied policy candidate.</param>
    /// <returns>Lexical source differences without any deployment or applicability authority.</returns>
    public static WdacRuleOptionDeltaPreview Compare(
        ReadOnlyWdacXmlCandidate previous,
        ReadOnlyWdacXmlCandidate next)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(next);
        Dictionary<string, int> earlier = Index(previous);
        Dictionary<string, int> later = Index(next);
        var result = new List<WdacRuleOptionDeltaRow>();
        foreach (string text in earlier.Keys.Union(later.Keys, StringComparer.OrdinalIgnoreCase)
            .OrderBy(value => value, StringComparer.OrdinalIgnoreCase))
        {
            earlier.TryGetValue(text, out int a);
            later.TryGetValue(text, out int b);
            string kind;
            if (a == 0)
            {
                kind = "Added";
            }
            else if (b == 0)
            {
                kind = "Removed";
            }
            else
            {
                kind = a == b ? "SameCopiedCount" : "CountChanged";
            }

            result.Add(new(text, a, b, kind));
        }

        return new(new ReadOnlyCollection<WdacRuleOptionDeltaRow>(result));
    }

    private static Dictionary<string, int> Index(ReadOnlyWdacXmlCandidate candidate)
    {
        if (candidate.MayApply || candidate.SourceIndependentlyVerified ||
            candidate.EffectiveEnforcementKnown || candidate.RuleOptions < 0 ||
            candidate.RuleOptions > MaxOptions || candidate.SourceRuleOptions is null ||
            candidate.SourceRuleOptions.Count != candidate.RuleOptions)
        {
            throw new InvalidDataException("Unqualified or inconsistent copied WDAC rule-option inventory.");
        }

        var observed = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < candidate.RuleOptions; i++)
        {
            WdacRuleOptionSourceEntry? entry = candidate.SourceRuleOptions[i];
            if (entry is null || string.IsNullOrWhiteSpace(entry.CopiedText) ||
                entry.CopiedText.Length > MaxOptionTextLength ||
                !string.Equals(entry.CopiedText, entry.CopiedText.Trim(), StringComparison.Ordinal) ||
                entry.CopiedText.Any(char.IsControl) || entry.SourceOrdinal != i + 1)
            {
                throw new InvalidDataException("Invalid copied WDAC option text or source ordering.");
            }

            bool duplicate = observed.TryGetValue(entry.CopiedText, out int current);
            if (entry.DuplicateInCopiedSource != duplicate)
            {
                throw new InvalidDataException("Ambiguous copied WDAC option duplicate evidence.");
            }

            observed[entry.CopiedText] = checked(current + 1);
        }

        return observed;
    }
}
