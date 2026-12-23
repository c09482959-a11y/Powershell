// <copyright file="MicrosoftBaselineZipPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>Source provenance and actual native format parser results; never a policy admission.</summary>
/// <param name="ArchiveSha256">The copied, non-authorizing ArchiveSha256 source value; does not establish effective Windows policy.</param>
/// <param name="ClaimedRelease">The copied, non-authorizing ClaimedRelease source value; does not establish effective Windows policy.</param>
/// <param name="ArchiveEntries">The copied, non-authorizing ArchiveEntries source value; does not establish effective Windows policy.</param>
/// <param name="UnclassifiedEntries">The copied, non-authorizing UnclassifiedEntries source value; does not establish effective Windows policy.</param>
/// <param name="Sources">The copied, non-authorizing Sources source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineZipPreview(
    string ArchiveSha256,
    string ClaimedRelease,
    int ArchiveEntries,
    int UnclassifiedEntries,
    IReadOnlyList<MicrosoftBaselineZipSource> Sources)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets a value indicating whether ClaimedHashMatched is true; Equal hash verifies caller's declared expected bytes, not publisher authenticity.</summary>
    public bool ClaimedHashMatched { get; } = true;

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; Hash equality does not independently verify publisher authenticity or applicability.</summary>
    public bool SourceIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether MayApply is true; No baseline ZIP inspection grants Apply/Reset authority.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveHostComplianceMeasured is true; Inspection of package source does not measure current/effective Windows policy.</summary>
    public bool EffectiveHostComplianceMeasured => this.unqualifiedSourceAdmission.IsQualified;
}
