// <copyright file="AppLockerRuleDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Copied AppLocker rule identity differences, without authenticated policy semantics.</summary>
/// <param name="Rows">Bounded source-rule changes, not observed operating-system actions.</param>
/// <param name="CollectionModesChanged">Whether copied collection presence or requested mode differs.</param>
public sealed record AppLockerRuleDeltaPreview(IReadOnlyList<AppLockerRuleDeltaRow> Rows, bool CollectionModesChanged)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether this comparison authorizes policy modification; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether source provenance was independently verified; always false.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether installed enforcement state was established; always false.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether opaque rule conditions were interpreted; always false.</summary>
    public bool RuleSemanticsFullyCompared => this.unqualifiedSourceAdmission.IsQualified;
}
