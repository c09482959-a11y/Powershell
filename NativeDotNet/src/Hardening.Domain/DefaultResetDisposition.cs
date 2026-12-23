// <copyright file="DefaultResetDisposition.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Records the exact evidence status of one candidate Windows-default reset without authorizing mutation.</summary>
/// <param name="Control">The original canonical control identity.</param>
/// <param name="Status">The independent reset-qualification disposition.</param>
/// <param name="Reason">Why a reset is not currently approved.</param>
/// <param name="VerifiedDefaultPolicyState">Verified native policy default, or null until independently established.</param>
/// <param name="VerifiedDefaultEffectiveState">Verified effective default, or null until independently established.</param>
/// <param name="CanReset">Whether all policy-specific reset qualification gates have passed.</param>
public sealed record DefaultResetDisposition(
    CatalogEntry Control,
    string Status,
    string Reason,
    string? VerifiedDefaultPolicyState,
    string? VerifiedDefaultEffectiveState,
    bool CanReset);
