// <copyright file="RecoveryAssessment.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>Compares recorded recovery evidence without authorizing replay or commit.</summary>
public static class RecoveryAssessment
{
    // Evidence only. Even a desired-value match cannot authorize replay or commit.

    /// <summary>Assesses observations only after an independently supplied journal anchor is authenticated and validated.</summary>
    /// <param name="envelope">The untrusted encoded recovery journal envelope.</param>
    /// <param name="expected">The independently supplied operation, generation and envelope digest anchor.</param>
    /// <param name="key">The caller-supplied protected authentication key.</param>
    /// <param name="catalog">The admitted control catalog used to validate the journal.</param>
    /// <param name="observations">Current read-only observed digests indexed by exact control identity.</param>
    /// <returns>Read-only comparison rows, never authorization to apply or restore policy.</returns>
    public static IReadOnlyList<RecoveryAssessmentRow> AssessAnchored(
        byte[] envelope,
        JournalAnchor expected,
        ReadOnlySpan<byte> key,
        IReadOnlyList<Hardening.Domain.CatalogEntry> catalog,
        IReadOnlyDictionary<string, string?> observations)
    {
        ArgumentNullException.ThrowIfNull(observations);
        var journal = JournalAnchorValidation.Open(envelope, expected, key, catalog);
        return Assess(journal, observations);
    }

    /// <summary>Compares observed digests with the recorded prior and desired digests for each step.</summary>
    /// <param name="journal">The journal containing recorded steps.</param>
    /// <param name="observations">The available observed digests keyed by catalog entry identifier.</param>
    /// <returns>The read-only collection of assessment rows.</returns>
    public static IReadOnlyList<RecoveryAssessmentRow> Assess(RecoveryJournal journal, IReadOnlyDictionary<string, string?> observations)
    {
        ArgumentNullException.ThrowIfNull(journal);
        ArgumentNullException.ThrowIfNull(observations);
        var capturedIds = journal.Steps.Select(step => step.Id).ToHashSet(StringComparer.Ordinal);
        if (observations.Keys.Any(id => !capturedIds.Contains(id)))
        {
            throw new InvalidDataException("Unknown recovery observation identity.");
        }

        var rows = new List<RecoveryAssessmentRow>();
        foreach (var step in journal.Steps)
        {
            observations.TryGetValue(step.Id, out var observed);
            var known = observed?.Length == 64 && observed.All(char.IsAsciiHexDigit);
            bool before = known && string.Equals(observed, step.BeforeDigest, StringComparison.OrdinalIgnoreCase);
            bool desired = known && string.Equals(observed, step.DesiredDigest, StringComparison.OrdinalIgnoreCase);
            var result = (known, before, desired) switch
            {
                (false, _, _) => RecoveryDisposition.Unknown,
                (true, true, true) => RecoveryDisposition.Both,
                (true, true, false) => RecoveryDisposition.MatchesCaptured,
                (true, false, true) => RecoveryDisposition.MatchesDesired,
                _ => RecoveryDisposition.Diverged,
            };
            rows.Add(new(step.Id, step.Phase, result));
        }

        return rows.AsReadOnly();
    }
}
