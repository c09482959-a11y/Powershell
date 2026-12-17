// <copyright file="JournalChecks.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence.Checks;

using Hardening.Domain;
using Hardening.Persistence;

/// <summary>Contains checks for immutable journal transitions and commit prerequisites.</summary>
internal static class JournalChecks
{
    /// <summary>Executes the checks for immutable journal transitions and commit prerequisites.</summary>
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
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException)
            {
                Check(ok: true, label);
                return;
            }

            throw new NotSupportedException("Accepted " + label);
        }

        var catalog = Catalog.LoadEmbedded();
        var a = new string('a', 64);
        var b = new string('b', 64);
        var c = new string('c', 64);
        var registry = new CapturedStep("R001", a, b, StepPhase.Captured);
        var security = new CapturedStep("S001", a, c, StepPhase.Captured);
        RecoveryJournal Create(params CapturedStep[] steps) => RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, steps, catalog);
        var journal = Create(registry, security);
        Check(!journal.RequiresReconciliation && !journal.Committed, "captured journal not committed");
        Reject(() => Create(security, registry), "unsafe mutation ordering");
        Reject(() => Create(registry, registry), "duplicate capture");
        Reject(() => Create(registry with { Id = "R999" }), "unknown capture");
        Reject(() => Create(registry with { BeforeDigest = "bad" }), "invalid digest");
        Reject(() => journal.RecordIntent("S001", a), "out of order intent");
        Reject(() => journal.RecordIntent("R001", c), "baseline drift blocks intent");
        Reject(() => journal.Commit(), "commit before verification");
        Reject(() => journal.RecordVerification("R001", b), "verification without intent");
        var intent = journal.RecordIntent("R001", a);
        Check(intent.RequiresReconciliation && journal.Steps[0].Phase == StepPhase.Captured, "intent immutable and pending");
        Reject(() => intent.RecordIntent("R001", a), "unresolved intent not replayed");
        Reject(() => intent.RecordIntent("S001", a), "unresolved intent blocks next step");
        Reject(() => intent.RecordVerification("R001", c), "wrong observed digest");
        var verified = intent.RecordVerification("R001", b);
        Check(verified.RequiresReconciliation, "verified partial transaction remains pending");
        Reject(() => verified.Commit(), "partial commit blocked");
        var done = verified.RecordIntent("S001", a).RecordVerification("S001", c).Commit();
        Check(done.Committed && !done.RequiresReconciliation, "verified full commit");
        Reject(() => done.RecordIntent("R001", a), "committed journal immutable");
        CheckAlteredCatalog(catalog, a, b, Reject);

        return count;
    }

    /// <summary>Verifies that an altered catalog cannot be admitted using the original claimed SHA-256.</summary>
    /// <param name="catalog">The original admitted control catalog.</param>
    /// <param name="before">The captured prior digest.</param>
    /// <param name="desired">The desired policy digest.</param>
    /// <param name="reject">The checked rejection callback.</param>
    private static void CheckAlteredCatalog(
        IReadOnlyList<CatalogEntry> catalog, string before, string desired, Action<Action, string> reject)
    {
        var altered = catalog.ToArray();
        altered[0] = altered[0] with { Value = "DWORD:2147483647" };
        reject(
            () => RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, new[] { new CapturedStep(altered[0].Id, before, desired, StepPhase.Captured) }, altered),
            "journal rejects altered control value even with matching claimed catalog hash");
    }
}
