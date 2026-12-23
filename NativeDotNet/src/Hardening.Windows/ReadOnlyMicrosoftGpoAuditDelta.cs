// <copyright file="ReadOnlyMicrosoftGpoAuditDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Compares seven-column Microsoft GPO audit-source rows without merging or approving policies.</summary>
public static class ReadOnlyMicrosoftGpoAuditDelta
{
    private const int MaxRows = 1024;

    /// <summary>Preserves missing, changed, label-changed and unchanged source rules in GUID order.</summary>
    /// <param name="previous">Untrusted prior source-format baseline candidate.</param>
    /// <param name="next">Untrusted subsequent source-format baseline candidate.</param>
    /// <returns>Complete copied-source deltas, never a safe or approved Windows policy change set.</returns>
    public static MicrosoftGpoAuditDeltaPreview Compare(
        MicrosoftGpoAuditPreview previous, MicrosoftGpoAuditPreview next)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(next);
        if (previous.MayApply || next.MayApply ||
            previous.Records.Count is < 1 or > MaxRows ||
            next.Records.Count is < 1 or > MaxRows)
        {
            throw new InvalidDataException("Copied Microsoft baseline comparison is not qualified.");
        }

        Dictionary<Guid, MicrosoftGpoAuditCandidate> left = Index(previous.Records);
        Dictionary<Guid, MicrosoftGpoAuditCandidate> right = Index(next.Records);
        var records = new List<MicrosoftGpoAuditDeltaRow>();
        foreach (Guid id in left.Keys.Union(right.Keys).OrderBy(x => x))
        {
            bool hasLeft = left.TryGetValue(id, out MicrosoftGpoAuditCandidate? old);
            bool hasRight = right.TryGetValue(id, out MicrosoftGpoAuditCandidate? current);
            string status = ClassifyDeltaStatus(hasLeft, hasRight, old, current);
            records.Add(new(id, old?.Setting, current?.Setting, status));
        }

        return new(new ReadOnlyCollection<MicrosoftGpoAuditDeltaRow>(records));
    }

    private static Dictionary<Guid, MicrosoftGpoAuditCandidate> Index(
        IReadOnlyList<MicrosoftGpoAuditCandidate> input)
    {
        var result = new Dictionary<Guid, MicrosoftGpoAuditCandidate>();
        foreach (MicrosoftGpoAuditCandidate item in input)
        {
            if (item is null || item.SubcategoryId == Guid.Empty ||
                item.SubcategoryName.Length is < 1 or > 180 ||
                item.Setting is not ("0" or "1" or "2" or "3") ||
                string.Equals(item.Disposition, "DuplicateSourceIdentity", StringComparison.Ordinal) ||
                !result.TryAdd(item.SubcategoryId, item))
            {
                throw new InvalidDataException("Duplicate, malformed or unqualified baseline source GUID.");
            }
        }

        return result;
    }

    /// <summary>Classifies bounded GUID source comparisons in the original first-match order.</summary>
    private static string ClassifyDeltaStatus(
        bool hasLeft,
        bool hasRight,
        MicrosoftGpoAuditCandidate? old,
        MicrosoftGpoAuditCandidate? current)
    {
        if (!hasLeft)
        {
            return "AddedInNext";
        }

        if (!hasRight)
        {
            return "RemovedInNext";
        }

        if (!string.Equals(old!.Setting, current!.Setting, StringComparison.Ordinal))
        {
            return "ChangedValue";
        }

        if (!string.Equals(old.SubcategoryName, current.SubcategoryName, StringComparison.Ordinal))
        {
            return "LabelChanged";
        }

        return "SameValue";
    }
}
