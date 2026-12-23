// <copyright file="MicrosoftGpoSecurityInfPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Read-only source inventory including records that cannot be mapped safely.</summary>
/// <param name="Records">Source-order, immutable native parsed security INF records.</param>
public sealed record MicrosoftGpoSecurityInfPreview(IReadOnlyList<MicrosoftGpoSecurityInfCandidate> Records)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether MayApply is true; Source-format parsing never grants Windows security policy mutation authority.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Independent source authenticity is a separate gate; parsing never verifies it.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;
}
