// <copyright file="RecoveryAssessmentChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for read-only recovery classification for known, unknown and divergent observations.</summary>
internal static class RecoveryAssessmentChecks
{
    /// <summary>Executes the checks for read-only recovery classification for known, unknown and divergent observations.</summary>
    /// <returns>The number of completed checks.</returns>
    public static int Run()
    {
        int count = 0;
        void Check(bool ok, string label)
        {
            if (!ok)
            {
                throw new InvalidOperationException(label);
            }

            count++;
            Console.WriteLine("PASS " + label);
        }

        var catalog = Catalog.LoadEmbedded();
        var a = new string('a', 64);
        var b = new string('b', 64);
        var c = new string('c', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured) }, catalog).RecordIntent("R001", a);
        RecoveryDisposition Assess(string? value) => RecoveryAssessment.Assess(j, new Dictionary<string, string?>(StringComparer.Ordinal) { { "R001", value } }).Single().Disposition;
        Check(Assess(a) == RecoveryDisposition.MatchesCaptured, "interrupted step matches baseline");
        Check(Assess(b) == RecoveryDisposition.MatchesDesired, "interrupted step matches desired");
        Check(Assess(c) == RecoveryDisposition.Diverged, "interrupted step diverged");
        Check(Assess(value: null) == RecoveryDisposition.Unknown, "missing observation unknown");
        Check(Assess("bad") == RecoveryDisposition.Unknown, "invalid observation unknown");
        Check(Assess(b.ToUpperInvariant()) == RecoveryDisposition.MatchesDesired, "digest case insensitive");
        Check(j.RequiresReconciliation && j.Steps[0].Phase == StepPhase.IntentRecorded, "assessment never advances journal");
        var same = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, a, StepPhase.Captured) }, catalog);
        Check(RecoveryAssessment.Assess(same, new Dictionary<string, string?>(StringComparer.Ordinal) { { "R001", a } }).Single().Disposition == RecoveryDisposition.Both, "identical baseline and desired ambiguous");
        Check(RecoveryAssessment.Assess(j, new Dictionary<string, string?>(StringComparer.Ordinal)).Single().Disposition == RecoveryDisposition.Unknown, "absent dictionary key unknown");
        try
        {
            var aliased = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase) { ["r001"] = a };
            _ = RecoveryAssessment.Assess(j, aliased);
            throw new InvalidOperationException("Aliased recovery identity accepted");
        }
        catch (InvalidDataException)
        {
            Check(ok: true, label: "case-aliased recovery observation rejected");
        }

        return count;
    }
}