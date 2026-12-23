// <copyright file="DisaStigXccdfSnapshot.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Read-only bounded source data, separate from applicability and trust evaluation.</summary>
/// <param name="BenchmarkId">Copied source-only BenchmarkId value; not effective Windows policy or deployment authority.</param>
/// <param name="Version">Copied source-only Version value; not effective Windows policy or deployment authority.</param>
/// <param name="SourceStatusDate">Copied source-only SourceStatusDate value; not effective Windows policy or deployment authority.</param>
/// <param name="Rules">Copied source-only Rules value; not effective Windows policy or deployment authority.</param>
/// <param name="Profiles">Copied source-only Profiles value; not effective Windows policy or deployment authority.</param>
public sealed record DisaStigXccdfSnapshot(string BenchmarkId, string Version, string? SourceStatusDate, IReadOnlyList<DisaStigSourceRule> Rules, IReadOnlyList<DisaStigSourceProfile> Profiles)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether copied DISA source authorizes policy deployment or modification; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveEnforcementKnown is true; No copied-source reader establishes live enforcement.</summary>
    public bool EffectiveEnforcementKnown => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Source identity and official artifact checks must be independently verified.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;
}
