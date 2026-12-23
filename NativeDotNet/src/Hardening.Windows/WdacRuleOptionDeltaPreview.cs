// <copyright file="WdacRuleOptionDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Read-only copied WDAC option occurrence comparison, not policy approval.</summary>
/// <param name="Rows">Bounded lexical option count differences.</param>
public sealed record WdacRuleOptionDeltaPreview(IReadOnlyList<WdacRuleOptionDeltaRow> Rows)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether this comparison may deploy policy; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether source publisher provenance was proven; always false.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether installed Windows policy was measured; always false.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether WDAC rule semantics were fully compared; always false.</summary>
    public bool RuleSemanticsFullyCompared => this.unqualifiedSourceAdmission.IsQualified;
}
