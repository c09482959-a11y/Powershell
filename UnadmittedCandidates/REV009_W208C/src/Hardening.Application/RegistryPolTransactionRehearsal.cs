// <copyright file="RegistryPolTransactionRehearsal.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

using System.Security.Cryptography;
using Hardening.Domain;
using Hardening.Persistence;
using Hardening.Windows;

/// <summary>
/// Constructs deterministic in-memory policy candidates and per-control recovery
/// journal captures for engineering tests. It never performs policy writes.
/// </summary>
public sealed class RegistryPolTransactionRehearsal
{
    private const int MaximumObservedBytes = 16 * 1024 * 1024;

    private readonly byte[] capturedPolicy;
    private readonly byte[] finalCandidate;

    private RegistryPolTransactionRehearsal(byte[] capturedPolicy, byte[] finalCandidate, RecoveryJournal capturedJournal)
    {
        this.capturedPolicy = (byte[])capturedPolicy.Clone();
        this.finalCandidate = (byte[])finalCandidate.Clone();
        this.CapturedJournal = capturedJournal;
    }

    /// <summary>Gets the captured-only journal for independent, non-authoritative phase simulation.</summary>
    public RecoveryJournal CapturedJournal { get; }

    /// <summary>Gets a value indicating whether this rehearsal authorizes policy execution; always false.</summary>
    public bool ExecutionAuthorized { get; } = false;

    /// <summary>Constructs a capture for each selected original catalog control in admitted order.</summary>
    /// <param name="existing">Untrusted original Registry.pol bytes; never read from the host by this method.</param>
    /// <param name="selected">Exact admitted registry entries within a single policy scope.</param>
    /// <param name="scope">Computer or User policy scope.</param>
    /// <param name="operationId">Caller-provided nonempty correlation identity, not authentication.</param>
    /// <returns>Only an in-memory candidate and captured recovery evidence.</returns>
    public static RegistryPolTransactionRehearsal Create(
        byte[] existing,
        IReadOnlyList<CatalogEntry> selected,
        string scope,
        Guid operationId)
    {
        ArgumentNullException.ThrowIfNull(existing);
        ArgumentNullException.ThrowIfNull(selected);
        if (operationId == Guid.Empty)
        {
            throw new InvalidDataException("Missing operation correlation identity.");
        }

        // Full selection validation happens before any simulated transition.
        _ = RegistryPolCandidateEncoder.Encode(selected, scope);
        var starting = (byte[])existing.Clone();
        var current = (byte[])starting.Clone();
        var captures = new List<CapturedStep>(selected.Count);
        foreach (var row in selected)
        {
            var next = RegistryPolPreservationInspector.ComposeCandidate(current, [row], scope);
            captures.Add(new(
                row.Id,
                Convert.ToHexString(SHA256.HashData(current)),
                Convert.ToHexString(SHA256.HashData(next)),
                StepPhase.Captured));
            current = next;
        }

        if (!RegistryPolPreservationInspector.Inspect(starting, current, selected, scope).StructurallyPreserves)
        {
            throw new InvalidDataException("Full proposal violates original unmanaged policy preservation.");
        }

        var journal = RecoveryJournal.Capture(operationId, Catalog.ExpectedHash, captures, Catalog.LoadEmbedded());
        return new(starting, current, journal);
    }

    /// <summary>Returns a defensive copy of the final proposed policy bytes.</summary>
    /// <returns>Untrusted in-memory candidate bytes, not a deployment payload.</returns>
    public byte[] CopyFinalCandidate() => (byte[])this.finalCandidate.Clone();

    /// <summary>Copies the exact in-memory captured policy bytes for read-only recovery evidence.</summary>
    /// <returns>A defensive copy, not a trusted or durably stored recovery backup.</returns>
    public byte[] CopyCapturedPolicy() => (byte[])this.capturedPolicy.Clone();

    /// <summary>
    /// Classifies untrusted observed policy bytes against the captured, proposed,
    /// or journal-recorded intermediate byte sequences without authorizing changes.
    /// </summary>
    /// <param name="observed">Caller-supplied observed bytes, possibly absent or changing externally.</param>
    /// <returns>Only an in-memory diagnostic classification, never restoration authority.</returns>
    public RegistryPolObservedState InspectObservedPolicy(byte[]? observed)
    {
        if (observed is null || observed.Length > MaximumObservedBytes)
        {
            return RegistryPolObservedState.Unknown;
        }

        // Snapshot once to avoid inconsistent comparisons if the caller mutates their buffer.
        var snapshot = (byte[])observed.Clone();
        bool captured = snapshot.AsSpan().SequenceEqual(this.capturedPolicy);
        bool proposed = snapshot.AsSpan().SequenceEqual(this.finalCandidate);
        if (captured && proposed)
        {
            return RegistryPolObservedState.MatchesBoth;
        }

        if (captured)
        {
            return RegistryPolObservedState.MatchesCaptured;
        }

        if (proposed)
        {
            return RegistryPolObservedState.MatchesProposed;
        }

        string digest = Convert.ToHexString(SHA256.HashData(snapshot));
        bool intermediate = this.CapturedJournal.Steps
            .Take(this.CapturedJournal.Steps.Count - 1)
            .Any(step => string.Equals(step.DesiredDigest, digest, StringComparison.OrdinalIgnoreCase));
        return intermediate ? RegistryPolObservedState.MatchesIntermediate : RegistryPolObservedState.Diverged;
    }
}
