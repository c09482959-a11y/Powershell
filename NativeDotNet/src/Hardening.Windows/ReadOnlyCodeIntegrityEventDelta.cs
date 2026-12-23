// <copyright file="ReadOnlyCodeIntegrityEventDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;

/// <summary>Compares only numeric Code Integrity event identifiers from two bounded copied XML sources.</summary>
public static class ReadOnlyCodeIntegrityEventDelta
{
    /// <summary>Returns sorted copied event-ID count changes, without claiming time ordering or policy enforcement.</summary>
    /// <param name="previous">First untrusted copied Code Integrity XML source, not a trusted earlier time window.</param>
    /// <param name="next">Second untrusted copied Code Integrity XML source, not a trusted later time window.</param>
    /// <returns>Source-only count deltas, without copied event details, policy action or authenticity claims.</returns>
    public static CodeIntegrityCopiedEventDeltaPreview Compare(ReadOnlyMemory<byte> previous, ReadOnlyMemory<byte> next)
    {
        var firstSource = ReadOnlyCodeIntegrityEventXmlPreview.InspectSourceIdsAndNamespace(previous);
        var secondSource = ReadOnlyCodeIntegrityEventXmlPreview.InspectSourceIdsAndNamespace(next);
        if (!string.Equals(firstSource.EventNamespace, secondSource.EventNamespace, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Copied Code Integrity sources use different event XML namespaces.");
        }

        IReadOnlyDictionary<int, int> before = firstSource.Counts;
        IReadOnlyDictionary<int, int> after = secondSource.Counts;
        var rows = new List<CodeIntegrityCopiedEventDeltaRow>();
        foreach (int id in before.Keys.Union(after.Keys).OrderBy(static value => value))
        {
            int first = before.TryGetValue(id, out int prior) ? prior : 0;
            int second = after.TryGetValue(id, out int later) ? later : 0;
            string status;
            if (first == 0)
            {
                status = "Added";
            }
            else if (second == 0)
            {
                status = "Removed";
            }
            else
            {
                status = first == second ? "SameCopiedCount" : "CountChanged";
            }

            rows.Add(new(id, first, second, status));
        }

        return new(new ReadOnlyCollection<CodeIntegrityCopiedEventDeltaRow>(rows));
    }
}
