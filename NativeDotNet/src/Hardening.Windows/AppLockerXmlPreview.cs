// <copyright file="AppLockerXmlPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Bounded copied-source inventory. No authorization or compliance assertions.</summary>
/// <param name="SourceVersion">Original source format version.</param>
/// <param name="Collections">Immutable copied-source rule collection counts.</param>
/// <param name="UnreviewedPolicyExtensions">Opaque top-level source extension containers.</param>
public sealed record AppLockerXmlPreview(string SourceVersion, IReadOnlyList<AppLockerXmlCollectionPreview> Collections, int UnreviewedPolicyExtensions)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether copied AppLocker source authorizes policy deployment; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveEnforcementKnown is true; No copied XML parser establishes effective policy enforcement.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Source trust and signature are independent of XML structure.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets or initializes SourceRules; Bounded source-order copied rule identities; never applied or effective host rules.</summary>
    public IReadOnlyList<AppLockerXmlRuleSourceEntry> SourceRules { get; init; } =
        Array.Empty<AppLockerXmlRuleSourceEntry>();
}
