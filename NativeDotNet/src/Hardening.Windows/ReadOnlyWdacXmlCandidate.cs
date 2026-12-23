// <copyright file="ReadOnlyWdacXmlCandidate.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Untrusted Windows App Control source identity and bounded source counts, never enforcement.</summary>
/// <param name="PolicyId">Optional source PolicyID normalized to a GUID.</param>
/// <param name="BasePolicyId">Optional source BasePolicyID normalized to a GUID.</param>
/// <param name="Version">Optional source version text, not an installed policy version.</param>
/// <param name="AllowRules">Number of source Allow rule nodes.</param>
/// <param name="DenyRules">Number of source Deny rule nodes.</param>
/// <param name="FileAttributes">Number of source FileAttrib nodes.</param>
/// <param name="Signers">Number of source Signer nodes.</param>
/// <param name="RuleOptions">Number of source Rule Option nodes.</param>
public sealed record ReadOnlyWdacXmlCandidate(string? PolicyId, string? BasePolicyId, string? Version, int AllowRules, int DenyRules, int FileAttributes, int Signers, int RuleOptions)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether copied WDAC source inspection authorizes policy deployment; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; XML parsing does not establish the provenance of an external source.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveEnforcementKnown is true; Inspecting source does not determine effective enforcement.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets or initializes SourceFileRules; Bounded source-order WDAC file rule identities, without deployment or live-state authority.</summary>
    public IReadOnlyList<WdacFileRuleSourceEntry> SourceFileRules { get; init; } =
        Array.Empty<WdacFileRuleSourceEntry>();

    /// <summary>Gets or initializes SourceSignerDefinitions; Bounded copied Signers/Signer IDs; no signature or certificate verification.</summary>
    public IReadOnlyList<WdacSignerSourceEntry> SourceSignerDefinitions { get; init; } =
        Array.Empty<WdacSignerSourceEntry>();

    /// <summary>Gets or initializes SourceSignerReferences; Bounded copied SignerId references anywhere in known SiPolicy namespace nodes.</summary>
    public IReadOnlyList<WdacSignerSourceReference> SourceSignerReferences { get; init; } =
        Array.Empty<WdacSignerSourceReference>();

    /// <summary>Gets or initializes SourceRuleOptions; Bounded copied nested Rules/Rule/Option text. No effective applicability is asserted.</summary>
    public IReadOnlyList<WdacRuleOptionSourceEntry> SourceRuleOptions { get; init; } =
        Array.Empty<WdacRuleOptionSourceEntry>();
}
