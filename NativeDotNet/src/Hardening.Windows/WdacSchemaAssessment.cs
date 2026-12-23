// <copyright file="WdacSchemaAssessment.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

// Non-authorizing bounded, in-memory copied WDAC XML and XSD evidence.
namespace Hardening.Windows;

/// <summary>Bounded read-only validation of copied WDAC XML against supplied XSD; never deployment authority.</summary>
/// <param name="XmlSha256">The copied, non-authorizing XmlSha256 source value; does not establish effective Windows policy.</param>
/// <param name="XsdSha256">The copied, non-authorizing XsdSha256 source value; does not establish effective Windows policy.</param>
/// <param name="SourceConforms">The copied, non-authorizing SourceConforms source value; does not establish effective Windows policy.</param>
/// <param name="Errors">The copied, non-authorizing Errors source value; does not establish effective Windows policy.</param>
/// <param name="Warnings">The copied, non-authorizing Warnings source value; does not establish effective Windows policy.</param>
public sealed record WdacSchemaAssessment(
    string XmlSha256, string XsdSha256, bool SourceConforms, int Errors, int Warnings)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether the inspected source authorizes policy changes; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether the copied source has authenticated publisher provenance; always false.</summary>
    public bool SourceAuthenticated => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether the effective host App Control policy has been determined; always false.</summary>
    public bool EffectivePolicyKnown => this.unqualifiedSourceAdmission.IsQualified;
}
