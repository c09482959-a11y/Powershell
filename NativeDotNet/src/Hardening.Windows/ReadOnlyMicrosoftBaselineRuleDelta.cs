// <copyright file="ReadOnlyMicrosoftBaselineRuleDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>Fail-closed and ambiguity-preserving typed policy identity comparison.</summary>
public static class ReadOnlyMicrosoftBaselineRuleDelta
{
    private const int MaximumInputRules = 20000;

    /// <summary>Reports additions, removals, changed typed values, and multiple GPO origins.</summary>
    /// <param name="previous">Untrusted previous input for the bounded, read-only admission or source-inspection operation.</param>
    /// <param name="current">Untrusted current input for the bounded, read-only admission or source-inspection operation.</param>
    /// <returns>The bounded read-only result; no Windows policy or persistence authority is granted.</returns>
    public static MicrosoftBaselineRuleDelta Compare(
        MicrosoftBaselineRuleLedger previous,
        MicrosoftBaselineRuleLedger current)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(current);
        if (previous.MayApply || current.MayApply ||
            previous.SourceIndependentlyVerified || current.SourceIndependentlyVerified ||
            previous.Rules.Count is < 1 or > MaximumInputRules ||
            current.Rules.Count is < 1 or > MaximumInputRules)
        {
            throw new InvalidDataException("Only bounded, non-authorizing Microsoft source inventories are comparable.");
        }

        Dictionary<string, MicrosoftBaselineSourceRule[]> left = Index(previous.Rules);
        Dictionary<string, MicrosoftBaselineSourceRule[]> right = Index(current.Rules);
        var result = new List<MicrosoftBaselineRuleDeltaRow>();
        foreach (string identity in left.Keys.Union(right.Keys, StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal))
        {
            MicrosoftBaselineSourceRule[] a = left.GetValueOrDefault(identity) ?? [];
            MicrosoftBaselineSourceRule[] b = right.GetValueOrDefault(identity) ?? [];
            bool metadataOnly = a.Concat(b).All(x => x.IsSourceMetadata);
            bool ambiguous = a.Length > 1 || b.Length > 1 ||
                a.Any(x => string.Equals(x.CandidateDisposition, "DuplicateSourceIdentity", StringComparison.Ordinal)) ||
                b.Any(x => string.Equals(x.CandidateDisposition, "DuplicateSourceIdentity", StringComparison.Ordinal));
            string status = ClassifyDeltaStatus(a, b, metadataOnly, ambiguous);
            result.Add(new(identity, status, a.Length == 1 ? a[0].Value : null, b.Length == 1 ? b[0].Value : null, a.Length, b.Length, a.Length == 1 ? a[0].TentativeCatalogId : null, b.Length == 1 ? b[0].TentativeCatalogId : null, metadataOnly));
        }

        return new(previous.ArchiveSha256, current.ArchiveSha256, new ReadOnlyCollection<MicrosoftBaselineRuleDeltaRow>(result));
    }

    private static Dictionary<string, MicrosoftBaselineSourceRule[]> Index(
        IReadOnlyList<MicrosoftBaselineSourceRule> input)
    {
        if (input.Any(x => x is null || string.IsNullOrWhiteSpace(x.StableIdentity) ||
            string.IsNullOrWhiteSpace(x.ArchiveMember) || x.MemberSha256.Length != 64))
        {
            throw new InvalidDataException("Microsoft source rule identity or provenance is malformed.");
        }

        return input.GroupBy(x => x.StableIdentity, StringComparer.Ordinal)
            .ToDictionary(x => x.Key, x => x.ToArray(), StringComparer.Ordinal);
    }

    /// <summary>Preserves ordered, ambiguous-source-first non-authorizing policy comparisons.</summary>
    private static string ClassifyDeltaStatus(
        MicrosoftBaselineSourceRule[] a,
        MicrosoftBaselineSourceRule[] b,
        bool metadataOnly,
        bool ambiguous)
    {
        if (metadataOnly)
        {
            return "NonPolicySourceMetadata";
        }

        if (ambiguous)
        {
            return "AmbiguousSourceIdentity";
        }

        if (a.Length == 0)
        {
            return "AddedInNext";
        }

        if (b.Length == 0)
        {
            return "RemovedInNext";
        }

        if (!string.Equals(a[0].Value, b[0].Value, StringComparison.Ordinal))
        {
            return "ChangedValue";
        }

        if (!string.Equals(a[0].CandidateDisposition, b[0].CandidateDisposition, StringComparison.Ordinal) ||
            !string.Equals(a[0].TentativeCatalogId, b[0].TentativeCatalogId, StringComparison.Ordinal))
        {
            return "ChangedTentativeCatalogCandidate";
        }

        return "SameTypedValue";
    }
}
