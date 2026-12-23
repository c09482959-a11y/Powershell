// <copyright file="CodeIntegrityCopiedEventDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Untrusted, source-only Code Integrity event count differences without authenticated provenance or coverage.</summary>
/// <param name="Rows">Bounded numeric event-ID rows, sorted ascending and with no copied event payloads.</param>
public sealed record CodeIntegrityCopiedEventDeltaPreview(IReadOnlyList<CodeIntegrityCopiedEventDeltaRow> Rows)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether policy changes are permitted; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether copied source authenticity is verified; always false.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether effective host enforcement is known; always false.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether complete comparable event windows are known; always false.</summary>
    public bool ComparableTimeWindowsKnown => this.unqualifiedSourceAdmission.IsQualified;
}
