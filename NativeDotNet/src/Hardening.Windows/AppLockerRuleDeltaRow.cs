// <copyright file="AppLockerRuleDeltaRow.cs" company="Windows Security Hardening">
// Copyright (c) Windows Security Hardening. All rights reserved.
// </copyright>

namespace Hardening.Windows;

/// <summary>One copied source identity and metadata delta, not a validated effective policy rule.</summary>
/// <param name="RuleId">Normalized copied source GUID.</param>
/// <param name="PreviousCollection">Old copied collection, if present.</param>
/// <param name="NextCollection">New copied collection, if present.</param>
/// <param name="PreviousKind">Old copied rule element kind.</param>
/// <param name="NextKind">New copied rule element kind.</param>
/// <param name="PreviousAction">Old copied Allow/Deny request.</param>
/// <param name="NextAction">New copied Allow/Deny request.</param>
/// <param name="Disposition">Lexical metadata difference; rule conditions remain unreviewed.</param>
public sealed record AppLockerRuleDeltaRow(
    string RuleId,
    string? PreviousCollection,
    string? NextCollection,
    string? PreviousKind,
    string? NextKind,
    string? PreviousAction,
    string? NextAction,
    string Disposition);
