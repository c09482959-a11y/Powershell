// <copyright file="ManagedIdJournal.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>A bounded, non-authorizing representation of minimal application-owned policy state.</summary>
/// <param name="OperationId">The operation identity, not a replay-resistance credential.</param>
/// <param name="Sequence">The proposed protected journal sequence, not a freshness proof.</param>
/// <param name="Phase">Idle, Prepared, Incomplete, or Committed.</param>
/// <param name="ManagedIds">All application-managed canonical identities.</param>
/// <param name="RequestedIds">The currently intended managed policy scope, if any.</param>
public sealed record ManagedIdJournal(
    Guid OperationId,
    long Sequence,
    string Phase,
    IReadOnlyList<string> ManagedIds,
    IReadOnlyList<string> RequestedIds);
