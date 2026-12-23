// <copyright file="RecoveryJournalMutationDiagnosticContracts.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Framework.Tests;

using System.Collections;
using Xunit;

/// <summary>Precise fail-closed read-only recovery journal lifecycle contracts.</summary>
public sealed class RecoveryJournalMutationDiagnosticContracts
{
    private static readonly string Prior = new('a', 64);
    private static readonly string Desired = new('b', 64);

    /// <summary>Unbound or mismatched operation identities cannot enter a journal.</summary>
    [Fact]
    public void EmptyOperationIdentityFailsWithExactDiagnostic()
    {
        var error = Assert.Throws<InvalidDataException>(() =>
            RecoveryJournal.Capture(Guid.Empty, Catalog.ExpectedHash, ValidSteps(), Catalog.LoadEmbedded()));
        Assert.Equal("Invalid operation or catalog identity.", error.Message);
    }

    /// <summary>Wrong catalog hashes cannot authorize an alternate recovery population.</summary>
    [Fact]
    public void WrongCatalogDigestFailsWithExactDiagnostic()
    {
        var error = Assert.Throws<InvalidDataException>(() =>
            RecoveryJournal.Capture(Guid.NewGuid(), new string('0', 64), ValidSteps(), Catalog.LoadEmbedded()));
        Assert.Equal("Invalid operation or catalog identity.", error.Message);
    }

    /// <summary>A captured step must be in the Captured phase, never an invented intent phase.</summary>
    [Fact]
    public void InventedIntentCaptureFailsWithExactDiagnostic()
    {
        string id = ValidSteps()[0].Id;
        var error = Assert.Throws<InvalidDataException>(() =>
            RecoveryJournal.Capture(
                Guid.NewGuid(),
                Catalog.ExpectedHash,
                [new CapturedStep(id, Prior, Desired, StepPhase.IntentRecorded)],
                Catalog.LoadEmbedded()));
        Assert.Equal("Invalid captured step.", error.Message);
    }

    /// <summary>Nonhex digest input is not acceptable original-state evidence.</summary>
    [Fact]
    public void InvalidCapturedDigestFailsWithExactDiagnostic()
    {
        string id = ValidSteps()[0].Id;
        var error = Assert.Throws<InvalidDataException>(() =>
            RecoveryJournal.Capture(
                Guid.NewGuid(),
                Catalog.ExpectedHash,
                [new CapturedStep(id, new string('z', 64), Desired, StepPhase.Captured)],
                Catalog.LoadEmbedded()));
        Assert.Equal("Invalid captured step.", error.Message);
    }

    /// <summary>Unknown control identities must not be journaled.</summary>
    [Fact]
    public void UnknownCapturedControlFailsWithExactDiagnostic()
    {
        var error = Assert.Throws<InvalidDataException>(() =>
            RecoveryJournal.Capture(
                Guid.NewGuid(),
                Catalog.ExpectedHash,
                [new CapturedStep("Z999", Prior, Desired, StepPhase.Captured)],
                Catalog.LoadEmbedded()));
        Assert.Equal("Invalid captured step.", error.Message);
    }

    /// <summary>Lower-order policy groups cannot follow higher-order groups.</summary>
    [Fact]
    public void ReversedPolicyGroupOrderFailsWithExactDiagnostic()
    {
        var catalog = Catalog.LoadEmbedded();
        var later = catalog.First(row => string.Equals(row.Kind, "Local", StringComparison.Ordinal));
        var earlier = catalog.First(row => string.Equals(row.Kind, "Registry", StringComparison.Ordinal));
        var input = new[]
        {
            new CapturedStep(later.Id, Prior, Desired, StepPhase.Captured),
            new CapturedStep(earlier.Id, Prior, Desired, StepPhase.Captured),
        };
        var error = Assert.Throws<InvalidDataException>(() =>
            RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, input, catalog));
        Assert.Equal("Unsafe operation ordering.", error.Message);
    }

    /// <summary>Intent is only valid for the next captured step, not an arbitrary later identity.</summary>
    [Fact]
    public void SkippingNextUnverifiedStepFailsWithExactDiagnostic()
    {
        var journal = CaptureTwoSteps();
        var secondId = ValidSteps()[1].Id;
        var error = Assert.Throws<InvalidOperationException>(() => journal.RecordIntent(secondId, Prior));
        Assert.Equal("Unexpected step or unresolved intent.", error.Message);
    }

    /// <summary>Baseline drift prevents journaling policy effects.</summary>
    [Fact]
    public void OriginalDigestDriftFailsWithExactDiagnostic()
    {
        var journal = CaptureTwoSteps();
        var error = Assert.Throws<InvalidOperationException>(() => journal.RecordIntent(ValidSteps()[0].Id, new string('c', 64)));
        Assert.Equal("Baseline drift; reconciliation required.", error.Message);
    }

    /// <summary>Verification without captured intent does not transition a step.</summary>
    [Fact]
    public void VerificationWithoutIntentFailsWithExactDiagnostic()
    {
        var journal = CaptureTwoSteps();
        var error = Assert.Throws<InvalidOperationException>(() => journal.RecordVerification(ValidSteps()[0].Id, Desired));
        Assert.Equal("Verification failed or intent absent.", error.Message);
    }

    /// <summary>Unknown verification IDs are denied with the app's own diagnostic, not LINQ's exception.</summary>
    [Fact]
    public void VerificationOfUnknownStepHasControlledDiagnostic()
    {
        var journal = CaptureTwoSteps();
        var error = Assert.Throws<InvalidOperationException>(() => journal.RecordVerification("Z999", Desired));
        Assert.Equal("Verification failed or intent absent.", error.Message);
    }

    /// <summary>Partial recovery verification is never a committed transaction.</summary>
    [Fact]
    public void CommitBeforeVerificationHasExactDiagnostic()
    {
        var journal = CaptureTwoSteps();
        var error = Assert.Throws<InvalidOperationException>(() => journal.Commit());
        Assert.Equal("Verification incomplete.", error.Message);
    }

    /// <summary>After commitment, intent cannot be replayed, even when its step is already verified.</summary>
    [Fact]
    public void CommittedJournalRejectsAnyFurtherIntentWithExactDiagnostic()
    {
        var committed = FullyCommittedSingle();
        var error = Assert.Throws<InvalidOperationException>(() => committed.RecordIntent(ValidSteps()[0].Id, Prior));
        Assert.Equal("Committed journal is immutable.", error.Message);
    }

    /// <summary>After commitment, duplicate verification cannot change the journal.</summary>
    [Fact]
    public void CommittedJournalRejectsDuplicateVerificationWithExactDiagnostic()
    {
        var committed = FullyCommittedSingle();
        var error = Assert.Throws<InvalidOperationException>(() => committed.RecordVerification(ValidSteps()[0].Id, Desired));
        Assert.Equal("Committed journal is immutable.", error.Message);
    }

    /// <summary>Wrong catalog Count is rejected before the attacker-controlled iterator is read.</summary>
    [Fact]
    public void InvalidDeclaredCatalogPopulationNeverEnumerates()
    {
        var source = new DishonestShortCatalog();
        var error = Assert.Throws<InvalidDataException>(() => RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), source));
        Assert.Equal("Recovery capture catalog does not match the admitted embedded resource.", error.Message);
        Assert.Equal(0, source.Enumerated);
    }

    private static RecoveryJournal CaptureTwoSteps() =>
        RecoveryJournal.Capture(Guid.NewGuid(), Catalog.ExpectedHash, ValidSteps(), Catalog.LoadEmbedded());

    private static RecoveryJournal FullyCommittedSingle()
    {
        CapturedStep row = ValidSteps()[0];
        return RecoveryJournal.Capture(
            Guid.NewGuid(), Catalog.ExpectedHash, [row], Catalog.LoadEmbedded())
            .RecordIntent(row.Id, Prior)
            .RecordVerification(row.Id, Desired)
            .Commit();
    }

    private static CapturedStep[] ValidSteps() =>
        Catalog.LoadEmbedded().Take(2)
            .Select(row => new CapturedStep(row.Id, Prior, Desired, StepPhase.Captured))
            .ToArray();

    private sealed class DishonestShortCatalog : IReadOnlyList<CatalogEntry>
    {
        public int Enumerated { get; private set; }

        public int Count => 1;

        public CatalogEntry this[int index] => throw new NotSupportedException();

        public IEnumerator<CatalogEntry> GetEnumerator() => this.Generate().GetEnumerator();

        IEnumerator IEnumerable.GetEnumerator() => this.GetEnumerator();

        private IEnumerable<CatalogEntry> Generate()
        {
            var rows = Catalog.LoadEmbedded();
            for (int index = 0; index < 100_000; index++)
            {
                this.Enumerated++;
                yield return rows[index % rows.Count];
            }
        }
    }
}
