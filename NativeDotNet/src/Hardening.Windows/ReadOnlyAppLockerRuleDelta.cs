// <copyright file="ReadOnlyAppLockerRuleDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Compares strictly inventoried copied AppLocker rules without policy evaluation or deployment.</summary>
public static class ReadOnlyAppLockerRuleDelta
{
    private const int MaxRuleCount = 1024;
    private static readonly HashSet<string> Categories = new(StringComparer.Ordinal)
    {
        "Exe", "Dll", "Msi", "Script", "Appx", "ManagedInstaller",
    };

    private static readonly HashSet<string> Modes = new(StringComparer.Ordinal)
    {
        "Enabled", "AuditOnly", "NotConfigured", "Unspecified",
    };

    private static readonly HashSet<string> Kinds = new(StringComparer.Ordinal)
    {
        "FilePathRule", "FileHashRule", "FilePublisherRule",
    };

    /// <summary>Compares source inventories only; never reads or changes installed Windows policy.</summary>
    /// <param name="previous">Previously parsed untrusted copied source.</param>
    /// <param name="next">Subsequently parsed untrusted copied source.</param>
    /// <returns>Source-only differences with explicitly unreviewed rule conditions.</returns>
    public static AppLockerRuleDeltaPreview Compare(AppLockerXmlPreview previous, AppLockerXmlPreview next)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(next);
        Dictionary<Guid, AppLockerXmlRuleSourceEntry> before = Index(previous);
        Dictionary<Guid, AppLockerXmlRuleSourceEntry> after = Index(next);
        var changes = new List<AppLockerRuleDeltaRow>();

        foreach (Guid id in before.Keys.Union(after.Keys).OrderBy(value => value))
        {
            before.TryGetValue(id, out AppLockerXmlRuleSourceEntry? prior);
            after.TryGetValue(id, out AppLockerXmlRuleSourceEntry? later);
            changes.Add(new(
                id.ToString("D", System.Globalization.CultureInfo.InvariantCulture),
                prior?.CollectionType,
                later?.CollectionType,
                prior?.RuleKind,
                later?.RuleKind,
                prior?.RequestedAction,
                later?.RequestedAction,
                Classify(prior, later)));
        }

        return new(new ReadOnlyCollection<AppLockerRuleDeltaRow>(changes), ModesChanged(previous, next));
    }

    private static Dictionary<Guid, AppLockerXmlRuleSourceEntry> Index(AppLockerXmlPreview source)
    {
        if (source.MayApply || source.EffectiveEnforcementKnown || source.SourceIndependentlyVerified ||
            !string.Equals(source.SourceVersion, "1", StringComparison.Ordinal) || source.Collections is null || source.SourceRules is null ||
            source.Collections.Count > Categories.Count || source.SourceRules.Count > MaxRuleCount ||
            source.UnreviewedPolicyExtensions is < 0 or > 1)
        {
            throw new InvalidDataException("Unqualified or inconsistent copied AppLocker source.");
        }

        var counts = new Dictionary<string, (int Allowed, int Denied)>(StringComparer.Ordinal);
        foreach (AppLockerXmlCollectionPreview? group in source.Collections)
        {
            if (group is null || !Categories.Contains(group.Type) || !Modes.Contains(group.RequestedMode) ||
                group.AllowRuleCount < 0 || group.DenyRuleCount < 0 ||
                group.UnreviewedExtensions is < 0 or > 1 || !counts.TryAdd(group.Type, (0, 0)))
            {
                throw new InvalidDataException("Unsupported or duplicated copied AppLocker collection.");
            }
        }

        var indexed = new Dictionary<Guid, AppLockerXmlRuleSourceEntry>();
        foreach (AppLockerXmlRuleSourceEntry? entry in source.SourceRules)
        {
            if (entry is null || !counts.TryGetValue(entry.CollectionType, out var count) ||
                !Kinds.Contains(entry.RuleKind) || entry.RequestedAction is not ("Allow" or "Deny") ||
                !Guid.TryParseExact(entry.RuleId, "D", out Guid id) || id == Guid.Empty ||
                !string.Equals(entry.RuleId, id.ToString("D", System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal) ||
                !indexed.TryAdd(id, entry))
            {
                throw new InvalidDataException("Ambiguous or forged copied AppLocker rule identity.");
            }

            counts[entry.CollectionType] = string.Equals(entry.RequestedAction, "Allow", StringComparison.Ordinal)
                ? (checked(count.Allowed + 1), count.Denied)
                : (count.Allowed, checked(count.Denied + 1));
        }

        foreach (AppLockerXmlCollectionPreview group in source.Collections)
        {
            var observed = counts[group.Type];
            if (observed.Allowed != group.AllowRuleCount || observed.Denied != group.DenyRuleCount)
            {
                throw new InvalidDataException("Copied AppLocker source counts disagree with rule inventory.");
            }
        }

        return indexed;
    }

    private static string Classify(AppLockerXmlRuleSourceEntry? previous, AppLockerXmlRuleSourceEntry? next)
    {
        if (previous is null)
        {
            return "Added";
        }

        if (next is null)
        {
            return "Removed";
        }

        if (!string.Equals(previous.CollectionType, next.CollectionType, StringComparison.Ordinal))
        {
            return "CollectionChanged";
        }

        if (!string.Equals(previous.RuleKind, next.RuleKind, StringComparison.Ordinal))
        {
            return "KindChanged";
        }

        return string.Equals(previous.RequestedAction, next.RequestedAction, StringComparison.Ordinal)
            ? "SameIndexedMetadataConditionsUnreviewed"
            : "RequestedActionChanged";
    }

    private static bool ModesChanged(AppLockerXmlPreview previous, AppLockerXmlPreview next)
    {
        var before = previous.Collections.ToDictionary(x => x.Type, x => x.RequestedMode, StringComparer.Ordinal);
        var after = next.Collections.ToDictionary(x => x.Type, x => x.RequestedMode, StringComparer.Ordinal);
        return before.Count != after.Count || before.Any(x =>
            !after.TryGetValue(x.Key, out string? current) ||
            !string.Equals(x.Value, current, StringComparison.Ordinal));
    }
}
