// <copyright file="LegacyOperationJournalHistorySummary.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>
/// An untrusted historical sequence summary. Successful inspection is not a
/// protected journal checkpoint, proof of completeness, or execution authority.
/// </summary>
/// <param name="Latest">Last structurally valid historical snapshot.</param>
/// <param name="VerifiedRecordCount">Number of supplied snapshots inspected.</param>
/// <param name="ReportsCompletion">Whether the last untrusted snapshot reports completion.</param>
/// <param name="ReportsBlocked">Whether the last untrusted snapshot reports a blocked state.</param>
public sealed record LegacyOperationJournalHistorySummary(
    LegacyOperationJournalSummary Latest,
    int VerifiedRecordCount,
    bool ReportsCompletion,
    bool ReportsBlocked);
