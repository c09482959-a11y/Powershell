// <copyright file="MicrosoftGpoAuditPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Only a read-only candidate inventory, never actual Windows audit compliance.</summary>
/// <param name="Records">Bounded source-order audit rules.</param>
public sealed record MicrosoftGpoAuditPreview(IReadOnlyList<MicrosoftGpoAuditCandidate> Records)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Gets immutable source admission state; never verified by parsing alone.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether MayApply is true; Gets immutable authority state; audit import cannot apply policy.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;
}
