// <copyright file="CodeIntegrityCopiedEventDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>A numeric count comparison of two untrusted copied event sources, never evidence of enforcement.</summary>
/// <param name="EventId">Untrusted copied numeric event identifier.</param>
/// <param name="PreviousCount">Number of copied occurrences in the first source.</param>
/// <param name="NextCount">Number of copied occurrences in the second source.</param>
/// <param name="Disposition">Added, Removed, CountChanged or SameCopiedCount; no temporal meaning.</param>
public sealed record CodeIntegrityCopiedEventDeltaRow(
    int EventId, int PreviousCount, int NextCount, string Disposition);
