// <copyright file="ReadOnlyAppLockerCollectionDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Strictly compares copied AppLocker collection metadata without evaluating runtime policy.</summary>
public static class ReadOnlyAppLockerCollectionDelta
{
    /// <summary>Produces a bounded collection comparison after strict copied-rule inventory admission.</summary>
    /// <param name="previous">Previously parsed copied AppLocker source.</param>
    /// <param name="next">Subsequently parsed copied AppLocker source.</param>
    /// <returns>Copied collection metadata changes only, with independent policy-effect qualification required.</returns>
    public static AppLockerCollectionDeltaPreview Compare(AppLockerXmlPreview previous, AppLockerXmlPreview next)
    {
        // Reuse the strict rule-ID, source-version, collection, action and count
        // admission boundary; do not accept crafted partially populated previews.
        _ = ReadOnlyAppLockerRuleDelta.Compare(previous, next);
        var before = previous.Collections.ToDictionary(x => x.Type, StringComparer.Ordinal);
        var after = next.Collections.ToDictionary(x => x.Type, StringComparer.Ordinal);
        var rows = new List<AppLockerCollectionDeltaRow>();

        foreach (string category in before.Keys.Union(after.Keys, StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal))
        {
            before.TryGetValue(category, out AppLockerXmlCollectionPreview? prior);
            after.TryGetValue(category, out AppLockerXmlCollectionPreview? later);
            bool bothPresent = prior is not null && later is not null;
            rows.Add(new(
                category,
                prior,
                later,
                bothPresent && !string.Equals(prior!.RequestedMode, later!.RequestedMode, StringComparison.Ordinal),
                bothPresent && (prior!.AllowRuleCount != later!.AllowRuleCount || prior.DenyRuleCount != later.DenyRuleCount),
                bothPresent && prior!.UnreviewedExtensions != later!.UnreviewedExtensions));
        }

        return new(new ReadOnlyCollection<AppLockerCollectionDeltaRow>(rows));
    }
}
