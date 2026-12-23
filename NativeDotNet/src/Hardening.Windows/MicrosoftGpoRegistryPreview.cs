// <copyright file="MicrosoftGpoRegistryPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Source-format parse evidence; no independent source admission or mutation authority.</summary>
/// <param name="Records">Immutable source-order policy values, including unqualified records.</param>
public sealed record MicrosoftGpoRegistryPreview(IReadOnlyList<MicrosoftGpoRegistryCandidate> Records)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether Windows policies may be applied; always false.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether the source has independently been admitted; always false.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;
}
