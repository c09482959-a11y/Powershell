// <copyright file="BaselineImportPreview.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>A read-only normalized source inventory; no compliance, apply, or reset is authorized.</summary>
/// <param name="Source">Source family name.</param>
/// <param name="Version">Claimed source version, not authenticated.</param>
/// <param name="ClaimedSourceSha256">Claimed external-source hash, not independently verified.</param>
/// <param name="Rules">Bounded, independently reviewable input population.</param>
/// <param name="TentativeMatches">Number of candidate one-to-one matches, not approved mappings.</param>
/// <param name="Unmapped">Number of absent, unknown, or scope-mismatched candidates.</param>
/// <param name="Conflicted">Number of source rules involved in ambiguous mappings.</param>
/// <param name="SourceIndependentlyVerified">Always false until authoritative source admission.</param>
/// <param name="MayApply">Always false; this parser grants no mutation authority.</param>
public sealed record BaselineImportPreview(
    string Source,
    string Version,
    string ClaimedSourceSha256,
    IReadOnlyList<BaselineImportRule> Rules,
    int TentativeMatches,
    int Unmapped,
    int Conflicted,
    bool SourceIndependentlyVerified,
    bool MayApply);
