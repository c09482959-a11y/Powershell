// <copyright file="RegistryPolPreservationAssessment.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Structural evidence only; a passing report is never permission to write policy.</summary>
/// <param name="StructurallyPreserves">Whether known records and all unmanaged records are preserved exactly.</param>
/// <param name="Blockers">Detected differences and the mandatory trust-boundary blocker.</param>
public sealed record RegistryPolPreservationAssessment(bool StructurallyPreserves, IReadOnlyList<string> Blockers);
