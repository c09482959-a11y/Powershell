// <copyright file="MicrosoftBaselineRegistryObservationRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// One non-authorizing read of the 64-bit Computer registry for an exact canonical catalog
/// entry found in an unapproved archived Microsoft baseline, or an explicit refusal.
/// </summary>
/// <param name="StableIdentity">The copied, non-authorizing StableIdentity source value; does not establish effective Windows policy.</param>
/// <param name="ArchiveMember">The copied, non-authorizing ArchiveMember source value; does not establish effective Windows policy.</param>
/// <param name="GpoId">The copied, non-authorizing GpoId source value; does not establish effective Windows policy.</param>
/// <param name="Scope">The copied, non-authorizing Scope source value; does not establish effective Windows policy.</param>
/// <param name="TentativeCatalogId">The copied, non-authorizing TentativeCatalogId source value; does not establish effective Windows policy.</param>
/// <param name="SourceDisposition">The copied, non-authorizing SourceDisposition source value; does not establish effective Windows policy.</param>
/// <param name="Status">The copied, non-authorizing Status source value; does not establish effective Windows policy.</param>
/// <param name="ReadAttempted">The copied, non-authorizing ReadAttempted source value; does not establish effective Windows policy.</param>
/// <param name="ObservedValueSha256">The copied, non-authorizing ObservedValueSha256 source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineRegistryObservationRow(
    string StableIdentity,
    string ArchiveMember,
    string GpoId,
    string Scope,
    string? TentativeCatalogId,
    string SourceDisposition,
    string Status,
    bool ReadAttempted,
    string? ObservedValueSha256);
