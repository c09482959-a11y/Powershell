// <copyright file="RecoveryAssessmentRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Persistence;

/// <summary>Represents the assessment result for one recorded recovery step.</summary>
/// <param name="Id">The catalog entry identifier.</param>
/// <param name="Phase">The recorded step phase.</param>
/// <param name="Disposition">The reported recovery assessment disposition.</param>
public sealed record RecoveryAssessmentRow(string Id, StepPhase Phase, RecoveryDisposition Disposition);
