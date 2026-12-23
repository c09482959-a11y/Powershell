// <copyright file="MicrosoftBaselineRegistryObservation.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>
/// Source-bound partial registry observations, not effective Group Policy, compliance,
/// authorized baseline mapping or permission to edit the Windows registry.
/// </summary>
/// <param name="ArchiveSha256">The copied, non-authorizing ArchiveSha256 source value; does not establish effective Windows policy.</param>
/// <param name="ClaimedRelease">The copied, non-authorizing ClaimedRelease source value; does not establish effective Windows policy.</param>
/// <param name="ObservationOrigin">The copied, non-authorizing ObservationOrigin source value; does not establish effective Windows policy.</param>
/// <param name="WindowsBuild">The copied, non-authorizing WindowsBuild source value; does not establish effective Windows policy.</param>
/// <param name="Rows">The copied, non-authorizing Rows source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineRegistryObservation(
    string ArchiveSha256,
    string ClaimedRelease,
    string ObservationOrigin,
    int WindowsBuild,
    IReadOnlyList<MicrosoftBaselineRegistryObservationRow> Rows)
{
    private readonly Hardening.Domain.UnqualifiedSourceAdmission unqualifiedSourceAdmission =
        Hardening.Domain.UnqualifiedSourceAdmission.Denied;

    /// <summary>Gets immutable, original source candidate matches; not compliance.</summary>
    public int MatchingUnapprovedSourceValues =>
        this.Rows.Count(x => string.Equals(x.Status, "ObservedMatchesUnapprovedSourceCandidate", StringComparison.Ordinal));

    /// <summary>Gets observed source-only mismatches, not proven noncompliance.</summary>
    public int DifferingUnapprovedSourceValues =>
        this.Rows.Count(x => string.Equals(x.Status, "ObservedDiffersFromUnapprovedSourceCandidate", StringComparison.Ordinal));

    /// <summary>Gets actual missing values are not the same as policy defaults.</summary>
    public int AbsentValues => this.Rows.Count(x => string.Equals(x.Status, "ObservedNotPresent", StringComparison.Ordinal));

    /// <summary>Gets failed or disallowed observations are not successes.</summary>
    public int UnreadableValues => this.Rows.Count(x => string.Equals(x.Status, "ObservedUnknown", StringComparison.Ordinal));

    /// <summary>Gets a value indicating whether MayApply is true; Even byte-equal registry values do not grant Apply or Reset authority.</summary>
    public bool MayApply => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether EffectiveHostComplianceMeasured is true; Current registry state alone is not resultant/effective-policy compliance.</summary>
    public bool EffectiveHostComplianceMeasured => this.unqualifiedSourceAdmission.IsQualified;

    /// <summary>Gets a value indicating whether BaselinePublisherIndependentlyVerified is true; An expected SHA-256 is not authentic Microsoft publisher attestation.</summary>
    public bool BaselinePublisherIndependentlyVerified => this.unqualifiedSourceAdmission.IsQualified;
}
