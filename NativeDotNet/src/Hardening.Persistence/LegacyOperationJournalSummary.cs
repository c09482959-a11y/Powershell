// <copyright file="LegacyOperationJournalSummary.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

using System.Globalization;
using System.Text;
using System.Text.Json;

/// <summary>Non-authorizing historical journal metadata. No stored original policy values.</summary>
/// <param name="OperationId">Historical operation identity, not a replay credential.</param>
/// <param name="Operation">Historical named Apply or ResetToWindowsDefaults action.</param>
/// <param name="Phase">Recorded historical state, not an authenticated current state.</param>
/// <param name="PolicyIds">Validated original catalog identities from this single record.</param>
/// <param name="CompletedPolicyCount">Recorded count, not a verified OS effect.</param>
/// <param name="Sequence">Recorded sequence, not authenticated anti-replay evidence.</param>
/// <param name="UpdatedUtc">Untrusted historical journal UTC time.</param>
/// <param name="CatalogHash">Catalog digest recorded in an unauthenticated legacy journal.</param>
public sealed record LegacyOperationJournalSummary(
    Guid OperationId,
    string Operation,
    string Phase,
    IReadOnlyList<string> PolicyIds,
    int CompletedPolicyCount,
    long Sequence,
    DateTimeOffset UpdatedUtc,
    string CatalogHash)
{
    /// <summary>Gets a value indicating whether the unauthenticated snapshot reports completion; not proof of completion.</summary>
    public bool ReportsCompletion => string.Equals(this.Phase, "Completed", StringComparison.Ordinal);

    /// <summary>Gets a value indicating whether the incomplete or blocked history requires independent recovery review.</summary>
    public bool RequiresLegacyRecoveryReview => this.Phase is "Applying" or "Verifying" or "Blocked";
}
