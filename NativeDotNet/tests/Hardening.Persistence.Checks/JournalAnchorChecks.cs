// <copyright file="JournalAnchorChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for independent anchor validation and pending journal classification.</summary>
internal static class JournalAnchorChecks
{
    /// <summary>Executes the checks for independent anchor validation and pending journal classification.</summary>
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

        void Reject(Action action, string label)
        {
            try
            {
                action();
            }
            catch (InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new InvalidOperationException("Accepted " + label);
        }

        var catalog = Catalog.LoadEmbedded();
        var a = new string('a', 64);
        var b = new string('b', 64);
        var j = RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep("R001", a, b, StepPhase.Captured) }, catalog);
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var original = AuthenticatedJournal.Seal(j, 1, key);
            var anchor = new JournalAnchor(j.OperationId, 1, Convert.ToHexString(SHA256.HashData(original)));
            Check(JournalAnchorValidation.Open(original, anchor, key, catalog).Steps[0].Phase == StepPhase.Captured, "independent anchor matches");
            var observed = new Dictionary<string, string?>(StringComparer.Ordinal) { ["R001"] = b };
            var assessment = RecoveryAssessment.AssessAnchored(original, anchor, key, catalog, observed);
            Check(assessment.Count == 1 && assessment[0].Disposition == RecoveryDisposition.MatchesDesired && assessment[0].Phase == StepPhase.Captured, "anchored assessment reports evidence without advancing journal");
            var alternate = AuthenticatedJournal.Seal(j.RecordIntent("R001", a), 1, key);
            Reject(() => JournalAnchorValidation.Open(alternate, anchor, key, catalog), "same generation different authenticated journal rejected");
            Reject(() => RecoveryAssessment.AssessAnchored(alternate, anchor, key, catalog, observed), "anchored recovery assessment rejects alternate authenticated journal");
            Reject(() => RecoveryAssessment.AssessAnchored(original, anchor with { Generation = 2 }, key, catalog, observed), "anchored recovery assessment rejects stale generation");
            var next = AuthenticatedJournal.Seal(j.RecordIntent("R001", a), 2, key);
            Reject(() => JournalAnchorValidation.Open(next, anchor, key, catalog), "unanchored newer generation rejected");
            var nextAnchor = anchor with { Generation = 2, EnvelopeSha256 = Convert.ToHexString(SHA256.HashData(next)) };
            Reject(() => JournalAnchorValidation.Open(original, nextAnchor, key, catalog), "anchored newer generation rejects rollback");
            Check(JournalAnchorValidation.Open(next, nextAnchor, key, catalog).RequiresReconciliation, "anchored intent stays pending");
            Reject(() => JournalAnchorValidation.Open(original, anchor with { Generation = 2 }, key, catalog), "anchor generation conflict");
            Reject(() => JournalAnchorValidation.Open(original, anchor with { OperationId = Guid.NewGuid() }, key, catalog), "anchor operation conflict");
            Reject(() => JournalAnchorValidation.Open(original, anchor with { EnvelopeSha256 = "bad" }, key, catalog), "invalid anchor digest");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        return count;
    }
}