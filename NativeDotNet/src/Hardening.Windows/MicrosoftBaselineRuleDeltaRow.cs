// <copyright file="MicrosoftBaselineRuleDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>One original-policy identity across two copied Microsoft release archives.</summary>
/// <param name="StableIdentity">The copied, non-authorizing StableIdentity source value; does not establish effective Windows policy.</param>
/// <param name="Disposition">The copied, non-authorizing Disposition source value; does not establish effective Windows policy.</param>
/// <param name="PreviousValue">The copied, non-authorizing PreviousValue source value; does not establish effective Windows policy.</param>
/// <param name="CurrentValue">The copied, non-authorizing CurrentValue source value; does not establish effective Windows policy.</param>
/// <param name="PreviousSourceCount">The copied, non-authorizing PreviousSourceCount source value; does not establish effective Windows policy.</param>
/// <param name="CurrentSourceCount">The copied, non-authorizing CurrentSourceCount source value; does not establish effective Windows policy.</param>
/// <param name="PreviousCatalogCandidate">The copied, non-authorizing PreviousCatalogCandidate source value; does not establish effective Windows policy.</param>
/// <param name="CurrentCatalogCandidate">The copied, non-authorizing CurrentCatalogCandidate source value; does not establish effective Windows policy.</param>
/// <param name="MetadataOnly">The copied, non-authorizing MetadataOnly source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineRuleDeltaRow(
    string StableIdentity,
    string Disposition,
    string? PreviousValue,
    string? CurrentValue,
    int PreviousSourceCount,
    int CurrentSourceCount,
    string? PreviousCatalogCandidate,
    string? CurrentCatalogCandidate,
    bool MetadataOnly);
