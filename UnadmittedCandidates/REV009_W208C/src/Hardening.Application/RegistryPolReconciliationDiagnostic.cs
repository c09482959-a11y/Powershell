// <copyright file="RegistryPolReconciliationDiagnostic.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Application;

/// <summary>
/// Reports a non-authoritative recovery observation. Even a reported match cannot
/// prove independent anchor custody, actual host policy writes or trusted recovery.
/// </summary>
/// <param name="Status">The reported diagnostic classification.</param>
/// <param name="Observed">The observed policy state.</param>
/// <param name="VerifiedPrefixLength">The count of journal steps reported verified.</param>
/// <param name="ReportedCommitted">Whether the authenticated journal reports a commit.</param>
/// <param name="JournalRequiresReconciliation">Whether recorded journal phases indicate unresolved progress.</param>
public sealed record RegistryPolReconciliationDiagnostic(
    RegistryPolReconciliationStatus Status,
    RegistryPolObservedState Observed,
    int VerifiedPrefixLength,
    bool ReportedCommitted,
    bool JournalRequiresReconciliation)
{
    /// <summary>Gets a value indicating whether these diagnostics authorize policy mutation; always false.</summary>
    public bool ExecutionAuthorized { get; } = false;
}
