// <copyright file="MicrosoftBaselineRuleLedger.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Explicit source record census, not authoritatively admitted baseline policy.</summary>
/// <param name="ArchiveSha256">The copied, non-authorizing ArchiveSha256 source value; does not establish effective Windows policy.</param>
/// <param name="ClaimedRelease">The copied, non-authorizing ClaimedRelease source value; does not establish effective Windows policy.</param>
/// <param name="Files">The copied, non-authorizing Files source value; does not establish effective Windows policy.</param>
/// <param name="Rules">The copied, non-authorizing Rules source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineRuleLedger(
    string ArchiveSha256,
    string ClaimedRelease,
    IReadOnlyList<MicrosoftBaselineZipSource> Files,
    IReadOnlyList<MicrosoftBaselineSourceRule> Rules)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Parsing and a matching expected hash cannot authenticate Microsoft's publisher.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether MayApply is true; The typed ledger is not a host Apply/Reset transaction.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveHostComplianceMeasured is true; Copied baseline source records cannot determine effective host compliance.</summary>
    public bool EffectiveHostComplianceMeasured => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets original INF headers retained as evidence, excluded from security-policy counts.</summary>
    public int SourceMetadataRecords => this.Rules.Count(x => x.IsSourceMetadata);

    /// <summary>Gets rule candidates, not approved mappings or measured host compliance.</summary>
    public int PolicyCandidateRecords => this.Rules.Count(x => !x.IsSourceMetadata);
}
