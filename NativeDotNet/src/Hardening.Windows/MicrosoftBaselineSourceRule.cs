// <copyright file="MicrosoftBaselineSourceRule.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>One typed, unapproved Microsoft GPO setting bound to its original copied source.</summary>
/// <param name="StableIdentity">The copied, non-authorizing StableIdentity source value; does not establish effective Windows policy.</param>
/// <param name="OriginalIdentity">The copied, non-authorizing OriginalIdentity source value; does not establish effective Windows policy.</param>
/// <param name="Value">The copied, non-authorizing Value source value; does not establish effective Windows policy.</param>
/// <param name="TentativeCatalogId">The copied, non-authorizing TentativeCatalogId source value; does not establish effective Windows policy.</param>
/// <param name="CandidateDisposition">The copied, non-authorizing CandidateDisposition source value; does not establish effective Windows policy.</param>
/// <param name="Format">The copied, non-authorizing Format source value; does not establish effective Windows policy.</param>
/// <param name="Scope">The copied, non-authorizing Scope source value; does not establish effective Windows policy.</param>
/// <param name="GpoId">The copied, non-authorizing GpoId source value; does not establish effective Windows policy.</param>
/// <param name="ArchiveMember">The copied, non-authorizing ArchiveMember source value; does not establish effective Windows policy.</param>
/// <param name="MemberSha256">The copied, non-authorizing MemberSha256 source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineSourceRule(
    string StableIdentity,
    string OriginalIdentity,
    string Value,
    string? TentativeCatalogId,
    string CandidateDisposition,
    string Format,
    string Scope,
    string GpoId,
    string ArchiveMember,
    string MemberSha256)
{
    /// <summary>Gets a value indicating whether IsSourceMetadata is true; Original INF Unicode/Version headers are metadata, never actionable security settings.</summary>
    public bool IsSourceMetadata => string.Equals(this.Format, "SecurityInf", StringComparison.Ordinal) &&
        (this.OriginalIdentity.StartsWith("Unicode/", StringComparison.OrdinalIgnoreCase) ||
         this.OriginalIdentity.StartsWith("Version/", StringComparison.OrdinalIgnoreCase));
}
