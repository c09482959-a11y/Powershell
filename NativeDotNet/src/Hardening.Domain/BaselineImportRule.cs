// <copyright file="BaselineImportRule.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Domain;

/// <summary>An untrusted source rule and its explicit nonauthorizing tentative mapping.</summary>
/// <param name="RuleId">Source-specific identifier, retained without rewriting.</param>
/// <param name="LocalId">Optional proposed original catalog identifier.</param>
/// <param name="Scope">Declared source policy scope.</param>
/// <param name="DesiredValue">Source-provided value, not an authorized desired setting.</param>
/// <param name="SourceReference">Source item reference for later independent review.</param>
/// <param name="Disposition">Explicit candidate, missing, or conflict disposition.</param>
public sealed record BaselineImportRule(
    string RuleId,
    string? LocalId,
    string Scope,
    string DesiredValue,
    string SourceReference,
    string Disposition);
