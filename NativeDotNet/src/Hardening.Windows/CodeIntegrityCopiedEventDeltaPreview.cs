// <copyright file="CodeIntegrityCopiedEventDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Untrusted, source-only Code Integrity event count differences without authenticated provenance or coverage.</summary>
/// <param name="Rows">Bounded numeric event-ID rows, sorted ascending and with no copied event payloads.</param>
public sealed record CodeIntegrityCopiedEventDeltaPreview(IReadOnlyList<CodeIntegrityCopiedEventDeltaRow> Rows)
{
    /// <summary>Gets a value indicating whether policy changes are permitted; always false.</summary>
    public bool MayApply { get; }

    /// <summary>Gets a value indicating whether copied source authenticity is verified; always false.</summary>
    public bool SourceIndependentlyVerified { get; }

    /// <summary>Gets a value indicating whether effective host enforcement is known; always false.</summary>
    public bool EffectiveEnforcementKnown { get; }

    /// <summary>Gets a value indicating whether complete comparable event windows are known; always false.</summary>
    public bool ComparableTimeWindowsKnown { get; }
}
