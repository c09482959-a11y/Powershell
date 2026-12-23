// <copyright file="WdacSourceDeltaPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Comparison of two bounded copied sources; no verification, effective state or deployment authority.</summary>
/// <param name="Rows">ID-aligned copied rule differences, with unchanged source identities retained.</param>
/// <param name="PolicyIdChanged">Whether copied optional PolicyID text differs between inputs.</param>
/// <param name="BasePolicyIdChanged">Whether copied optional BasePolicyID text differs.</param>
/// <param name="VersionChanged">Whether copied optional VersionEx text differs.</param>
public sealed record WdacSourceDeltaPreview(IReadOnlyList<WdacSourceDeltaRow> Rows, bool PolicyIdChanged, bool BasePolicyIdChanged, bool VersionChanged)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether copied WDAC source comparison authorizes Apply or Reset; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Copied sources are not independently authenticated.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveEnforcementKnown is true; Comparison of copied XML does not determine effective Windows policy state.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether RuleSemanticsFullyCompared is true; Signer conditions and rule XML semantics are intentionally not interpreted.</summary>
    public bool RuleSemanticsFullyCompared => this.unqualifiedSourceAdmission.IsQualified;
}
