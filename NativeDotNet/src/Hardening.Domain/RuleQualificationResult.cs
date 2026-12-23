// <copyright file="RuleQualificationResult.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>Describes an individual control's current independently evidenced selection eligibility.</summary>
/// <param name="Status">The visible qualification classification.</param>
/// <param name="Reason">The evidence or qualification gap preventing selection.</param>
/// <param name="CanSelect">Whether independently admitted qualification permits selection.</param>
public sealed record RuleQualificationResult(string Status, string Reason, bool CanSelect);
