// <copyright file="IsolatedPreferenceOrphanInventoryReport.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Security;

/// <summary>
/// Snapshot-like evidence of incomplete encrypted settings writes in disposable
/// test-output directories. Not durable generation custody or an authorization.
/// </summary>
/// <param name="DirectoryAccepted">Whether the disposable test directory passed bounded admission.</param>
/// <param name="CommittedFilePresent">Whether a committed envelope name was observed.</param>
/// <param name="PendingFileCount">Number of bounded orphan names observed.</param>
/// <param name="ManualRecoveryRequired">Whether only independent manual recovery is permitted.</param>
/// <param name="PersistenceAuthorized">Always false; no persistence authority is granted.</param>
/// <param name="Status">Bounded fail-closed summary of observed objects.</param>
public sealed record IsolatedPreferenceOrphanInventoryReport(
    bool DirectoryAccepted,
    bool CommittedFilePresent,
    int PendingFileCount,
    bool ManualRecoveryRequired,
    bool PersistenceAuthorized,
    string Status);
