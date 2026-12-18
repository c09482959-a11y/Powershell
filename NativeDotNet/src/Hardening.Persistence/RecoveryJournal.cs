// <copyright file="RecoveryJournal.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Collections.ObjectModel;

/// <summary>Represents immutable recorded recovery-step evidence, not authorization to modify policy.</summary>
public sealed record RecoveryJournal
{
    private static readonly IReadOnlyList<CatalogEntry> AdmittedCatalog = Catalog.LoadEmbedded();

    private RecoveryJournal(Guid operationId, string catalogHash, IEnumerable<CapturedStep> steps, bool committed)
    {
        this.OperationId = operationId;
        this.CatalogHash = catalogHash;
        this.Steps = new ReadOnlyCollection<CapturedStep>(steps.ToArray());
        this.Committed = committed;
    }

    /// <summary>Gets the recorded operation identifier.</summary>
    public Guid OperationId { get; }

    /// <summary>Gets the recorded catalog hash.</summary>
    public string CatalogHash { get; }

    /// <summary>Gets the ordered captured step records.</summary>
    public IReadOnlyList<CapturedStep> Steps { get; }

    /// <summary>Gets a value indicating whether the journal records a commit.</summary>
    public bool Committed { get; }

    /// <summary>Gets a value indicating whether the recorded phases require reconciliation.</summary>
    public bool RequiresReconciliation => !this.Committed && this.Steps.Any(s => s.Phase != StepPhase.Captured);

    /// <summary>Constructs a journal from validated captured-step records.</summary>
    /// <param name="operationId">The operation identifier.</param>
    /// <param name="catalogHash">The recorded catalog hash.</param>
    /// <param name="steps">The captured step records.</param>
    /// <param name="catalog">The catalog used for validation.</param>
    /// <returns>The initial captured journal.</returns>
    public static RecoveryJournal Capture(Guid operationId, string catalogHash, IEnumerable<CapturedStep?> steps, IReadOnlyList<CatalogEntry> catalog)
    {
        ArgumentNullException.ThrowIfNull(catalogHash);
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(steps);
        if (operationId == Guid.Empty || !catalogHash.Equals(Catalog.ExpectedHash, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Invalid operation or catalog identity.");
        }

        var admitted = ValidateAdmittedCatalog(catalog);
        var byId = admitted.ToDictionary(r => r.Id, StringComparer.Ordinal);
        var list = steps.Select(step => step ?? throw new InvalidDataException("Invalid capture population.")).ToArray();
        ValidateCapturePopulation(list, admitted.Length);
        int previous = -1;
        foreach (var step in list)
        {
            if (!byId.TryGetValue(step.Id, out var row) || step.Phase != StepPhase.Captured || !Digest(step.BeforeDigest) || !Digest(step.DesiredDigest))
            {
                throw new InvalidDataException("Invalid captured step.");
            }

            var order = Order(row);
            if (order < previous)
            {
                throw new InvalidDataException("Unsafe operation ordering.");
            }

            previous = order;
        }

        return new(operationId, catalogHash, list, committed: false);
    }

    /// <summary>Records intent for the next eligible step in the journal representation.</summary>
    /// <param name="id">The step identifier.</param>
    /// <param name="currentBeforeDigest">The observed prior digest.</param>
    /// <returns>The updated journal representation.</returns>
    public RecoveryJournal RecordIntent(string id, string currentBeforeDigest)
    {
        if (this.Committed)
        {
            throw new InvalidOperationException("Committed journal is immutable.");
        }

        var next = this.Steps.FirstOrDefault(s => s.Phase != StepPhase.Verified);
        if (next is null || !string.Equals(next.Id, id, StringComparison.Ordinal) || next.Phase != StepPhase.Captured)
        {
            throw new InvalidOperationException("Unexpected step or unresolved intent.");
        }

        if (!next.BeforeDigest.Equals(currentBeforeDigest, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Baseline drift; reconciliation required.");
        }

        return this.Replace(id, StepPhase.IntentRecorded);
    }

    /// <summary>Records verification of a step with previously recorded intent.</summary>
    /// <param name="id">The step identifier.</param>
    /// <param name="observedDigest">The observed digest.</param>
    /// <returns>The updated journal representation.</returns>
    public RecoveryJournal RecordVerification(string id, string observedDigest)
    {
        if (this.Committed)
        {
            throw new InvalidOperationException("Committed journal is immutable.");
        }

        var step = this.Steps.SingleOrDefault(s => string.Equals(s.Id, id, StringComparison.Ordinal));
        if (step is null || step.Phase != StepPhase.IntentRecorded || !step.DesiredDigest.Equals(observedDigest, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Verification failed or intent absent.");
        }

        return this.Replace(id, StepPhase.Verified);
    }

    /// <summary>Records commitment when all recorded steps are verified.</summary>
    /// <returns>The committed journal representation.</returns>
    public RecoveryJournal Commit()
    {
        if (this.Committed || this.Steps.Any(s => s.Phase != StepPhase.Verified))
        {
            throw new InvalidOperationException("Verification incomplete.");
        }

        return new(this.OperationId, this.CatalogHash, this.Steps, committed: true);
    }

    private static bool Digest(string value) => value.Length == 64 && value.All(char.IsAsciiHexDigit);

    private static int Order(CatalogEntry row) => row.Kind switch { "Registry" => 0, "Security" => 1, "Audit" => 2, "Local" => 3, _ => throw new InvalidDataException("Unknown control kind.") };

    /// <summary>Validates captured step identity shape and population before accepting recovery evidence.</summary>
    /// <param name="steps">The captured records to validate.</param>
    /// <param name="catalogCount">The maximum admitted control population.</param>
    private static void ValidateCapturePopulation(CapturedStep[] steps, int catalogCount)
    {
        if (steps.Length == 0 || steps.Length > catalogCount ||
            steps.Any(step => string.IsNullOrWhiteSpace(step.Id)) ||
            steps.Select(step => step.Id).Distinct(StringComparer.Ordinal).Take(steps.Length + 1).Count() != steps.Length)
        {
            throw new InvalidDataException("Invalid capture population.");
        }
    }

    /// <summary>Requires the exact admitted embedded control identities and values before accepting a recovery capture.</summary>
    /// <param name="catalog">The caller-supplied reference catalog.</param>
    private static CatalogEntry[] ValidateAdmittedCatalog(IReadOnlyList<CatalogEntry?> catalog)
    {
        var rows = catalog.Select(row => row ?? throw new InvalidDataException("Recovery capture catalog does not match the admitted embedded resource.")).ToArray();
        if (rows.Length != AdmittedCatalog.Count ||
            !rows.OrderBy(row => row.Id, StringComparer.Ordinal).SequenceEqual(
                AdmittedCatalog.OrderBy(row => row.Id, StringComparer.Ordinal)))
        {
            throw new InvalidDataException("Recovery capture catalog does not match the admitted embedded resource.");
        }

        return rows;
    }

    private RecoveryJournal Replace(string id, StepPhase phase) => new(this.OperationId, this.CatalogHash, this.Steps.Select(s => string.Equals(s.Id, id, StringComparison.Ordinal) ? s with { Phase = phase } : s), committed: false);
}
