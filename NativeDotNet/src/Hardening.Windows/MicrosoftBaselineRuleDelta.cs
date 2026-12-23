// <copyright file="MicrosoftBaselineRuleDelta.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

using System.Collections.ObjectModel;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

/// <summary>Read-only typed source comparison, not an approved OS-policy transition.</summary>
/// <param name="PreviousArchiveSha256">The copied, non-authorizing PreviousArchiveSha256 source value; does not establish effective Windows policy.</param>
/// <param name="CurrentArchiveSha256">The copied, non-authorizing CurrentArchiveSha256 source value; does not establish effective Windows policy.</param>
/// <param name="Rows">The copied, non-authorizing Rows source value; does not establish effective Windows policy.</param>
public sealed record MicrosoftBaselineRuleDelta(
    string PreviousArchiveSha256,
    string CurrentArchiveSha256,
    IReadOnlyList<MicrosoftBaselineRuleDeltaRow> Rows)
{
    /// <summary>Gets a value indicating whether MayApply is true; Never a permission to change Windows security controls.</summary>
    public bool MayApply { get; }

    /// <summary>Gets a value indicating whether SourceIndependentlyVerified is true; A comparison of unverified copied sources cannot authorize a baseline.</summary>
    public bool SourceIndependentlyVerified { get; }

    /// <summary>Gets a value indicating whether EffectiveHostComplianceMeasured is true; The source delta does not observe the effective host policy state.</summary>
    public bool EffectiveHostComplianceMeasured { get; }
}
