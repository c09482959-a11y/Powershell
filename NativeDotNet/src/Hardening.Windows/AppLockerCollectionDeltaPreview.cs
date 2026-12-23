// <copyright file="AppLockerCollectionDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Bounded copied-source collection differences with no effective-policy claim.</summary>
/// <param name="Rows">Copied source metadata only; rule conditions are not interpreted.</param>
public sealed record AppLockerCollectionDeltaPreview(IReadOnlyList<AppLockerCollectionDeltaRow> Rows)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether source permits policy deployment; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether source provenance was independently established; always false.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether effective installed enforcement was established; always false.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether opaque rule condition equivalence was established; always false.</summary>
    public bool RuleSemanticsCompared => this.unqualifiedSourceAdmission.IsQualified;
}
